// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.managed

import android.content.Context
import android.content.RestrictionsManager
import android.os.Bundle
import android.util.Log
import io.github.x0x0segfault.farero.net.ProxyConfig
import io.github.x0x0segfault.farero.net.ProxyType
import io.github.x0x0segfault.farero.net.SinkConfig
import io.github.x0x0segfault.farero.net.SinkType
import io.github.x0x0segfault.farero.net.TlsFactory
import io.github.x0x0segfault.farero.store.AlertMode
import io.github.x0x0segfault.farero.store.EventStore
import io.github.x0x0segfault.farero.store.Settings
import io.github.x0x0segfault.farero.wire.SinkFormat
import io.github.x0x0segfault.farero.work.Work

/**
 * Managed configuration: the settings an MDM pushes (keys in res/xml/app_restrictions.xml,
 * guide in docs/MDM.md). A key that is not set keeps what the user chose in the app. With
 * lock_settings, the app shows the server and log switches as managed and read-only.
 */
object ManagedConfig {
    private const val TAG = "FareroManaged"
    private const val KEY_LAST = "managed_sink_json"

    data class Parsed(
        val sink: SinkConfig?,
        val sinkError: String?,
        val networkLogging: Boolean?,
        val appScan: Boolean?,
        val alertMode: AlertMode?,
        val locked: Boolean,
    ) {
        val empty get() = sink == null && sinkError == null && networkLogging == null && appScan == null && alertMode == null && !locked
    }

    /** Pure mapping from the MDM values to Farero settings; no Android calls, unit-tested. */
    fun parse(values: Map<String, Any?>): Parsed {
        fun str(k: String) = (values[k] as? String)?.trim()?.takeIf { it.isNotEmpty() }
        fun int(k: String) = (values[k] as? Int) ?: str(k)?.toIntOrNull()
        fun bool(k: String) = values[k] as? Boolean

        var sink: SinkConfig? = null
        var sinkError: String? = null
        val type = when (str("siem_type")?.lowercase()) {
            "syslog_tls" -> SinkType.SYSLOG_TLS
            "https" -> SinkType.HTTPS
            null -> null
            else -> { sinkError = "unknown siem_type"; null }
        }
        if (type != null) {
            val format = str("siem_format")?.let { f -> SinkFormat.entries.firstOrNull { it.name == f.uppercase() } }
                ?: if (type == SinkType.SYSLOG_TLS) SinkFormat.SYSLOG_RFC5424 else SinkFormat.NDJSON
            val proxyType = when (str("proxy_type")?.lowercase()) {
                "http" -> ProxyType.HTTP
                "socks5" -> ProxyType.SOCKS5
                else -> null
            }
            val proxy = proxyType?.let { ProxyConfig(it, str("proxy_host").orEmpty(), int("proxy_port") ?: 0) }
            val candidate = SinkConfig(
                type = type,
                format = format,
                url = str("siem_url"),
                host = str("siem_host"),
                port = int("siem_port"),
                token = str("siem_token"),
                pinnedCaPem = str("siem_ca_pem"),
                proxy = proxy,
                clientCertP12 = str("client_cert_p12"),
                clientCertPassword = str("client_cert_password"),
            )
            if (candidate.isValid()) sink = candidate else sinkError = "incomplete server settings"
        }
        return Parsed(
            sink = sink,
            sinkError = sinkError,
            networkLogging = bool("network_logging"),
            appScan = bool("app_scan"),
            alertMode = str("alert_mode")?.let { m -> AlertMode.entries.firstOrNull { it.name == m.uppercase() } },
            locked = bool("lock_settings") == true,
        )
    }

    /** Reads the MDM values and applies them. Safe to call often; only changes are written. */
    fun apply(context: Context): Parsed {
        val rm = context.getSystemService(RestrictionsManager::class.java)
        val bundle = runCatching { rm?.applicationRestrictions }.getOrNull() ?: Bundle()
        val parsed = parse(bundle.keySet().associateWith { @Suppress("DEPRECATION") bundle.get(it) })
        val settings = Settings(context)
        settings.managedLocked = parsed.locked
        parsed.networkLogging?.let { settings.networkLogging = it }
        parsed.appScan?.let { settings.appScan = it }
        parsed.alertMode?.let { settings.alertMode = it }
        parsed.sinkError?.let { Log.w(TAG, "managed server settings ignored: $it") }
        parsed.sink?.let { sink ->
            val tlsOk = runCatching {
                TlsFactory.trustManager(sink.pinnedCaPem)
                TlsFactory.keyManagers(sink.clientCertP12, sink.clientCertPassword)
            }.onFailure { Log.w(TAG, "managed TLS settings ignored: ${it.message}") }.isSuccess
            if (tlsOk) {
                val store = EventStore.get(context)
                val json = EventStore.json.encodeToString(SinkConfig.serializer(), sink)
                if (store.getState(KEY_LAST) != json) {
                    store.saveSinkConfig(json)
                    store.putState(KEY_LAST, json)
                    store.clearForwardBlocked()
                    Work.enqueueForward(context)
                    Log.i(TAG, "server settings from the MDM applied")
                }
            }
        }
        settings.managedServer = parsed.sink != null
        return parsed
    }
}
