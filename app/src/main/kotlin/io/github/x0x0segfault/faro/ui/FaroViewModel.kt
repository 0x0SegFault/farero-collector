// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.faro.ui

import android.app.Application
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.github.x0x0segfault.faro.FaroAdminReceiver
import io.github.x0x0segfault.faro.R
import io.github.x0x0segfault.faro.net.SinkConfig
import io.github.x0x0segfault.faro.net.TlsFactory
import io.github.x0x0segfault.faro.store.AlertRow
import io.github.x0x0segfault.faro.store.EventStore
import io.github.x0x0segfault.faro.store.FaroEventRow
import io.github.x0x0segfault.faro.store.Settings
import io.github.x0x0segfault.faro.vpn.AlwaysOnVpn
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class FaroUiState(
    val consentGiven: Boolean = false,
    val isDeviceOwner: Boolean = false,
    val appLock: Boolean = true,
    val secureScreen: Boolean = true,
    val sinkConfigured: Boolean = false,
    val pending: Long = 0,
    val total: Long = 0,
    val alerts: List<AlertRow> = emptyList(),
    val events: List<FaroEventRow> = emptyList(),
    val vpnApps: List<AlwaysOnVpn.VpnApp> = emptyList(),
    val alwaysOnVpn: String? = null,
    /** Short result line for the last user action (e.g. why the VPN could not be set). */
    val message: String? = null,
)

/** Holds UI state backed by the encrypted store and the device-owner status. */
class FaroViewModel(app: Application) : AndroidViewModel(app) {

    private val settings = Settings(app)
    private val _state = MutableStateFlow(FaroUiState(appLock = settings.appLock, secureScreen = settings.secureScreen))
    val state: StateFlow<FaroUiState> = _state.asStateFlow()

    init { refresh() }

    fun refresh() = viewModelScope.launch {
        val ctx = getApplication<Application>()
        val snapshot = withContext(Dispatchers.IO) {
            val store = EventStore.get(ctx)
            FaroUiState(
                consentGiven = settings.consentGiven,
                isDeviceOwner = isDeviceOwner(ctx),
                appLock = settings.appLock,
                secureScreen = settings.secureScreen,
                sinkConfigured = store.loadSinkConfigJson()?.let {
                    runCatching { EventStore.json.decodeFromString(SinkConfig.serializer(), it).isValid() }
                        .getOrDefault(false)
                } ?: false,
                pending = store.pendingCount(),
                total = store.totalCount(),
                alerts = store.recentAlerts(100),
                events = store.recentEvents(200),
                vpnApps = AlwaysOnVpn.installedVpnApps(ctx),
                alwaysOnVpn = AlwaysOnVpn.current(ctx),
                message = _state.value.message,
            )
        }
        _state.value = snapshot
    }

    /** Sets or clears ([packageName] null) the Device Owner always-on VPN. */
    fun applyVpn(packageName: String?, lockdown: Boolean) = viewModelScope.launch {
        val ctx = getApplication<Application>()
        val error = withContext(Dispatchers.IO) { AlwaysOnVpn.apply(ctx, packageName, lockdown) }
        _state.value = _state.value.copy(
            message = error?.let { ctx.getString(io.github.x0x0segfault.faro.R.string.vpn_failed, it) }
                ?: ctx.getString(io.github.x0x0segfault.faro.R.string.vpn_saved),
        )
        refresh()
    }

    fun giveConsent() {
        settings.consentGiven = true
        enableLoggingIfOwner()
        refresh()
    }

    fun setAppLock(on: Boolean) { settings.appLock = on; refresh() }
    fun setSecureScreen(on: Boolean) { settings.secureScreen = on; refresh() }

    /**
     * Validates and saves the server config. The pinned CA and the mTLS certificate are
     * loaded once here, so a wrong file or password is reported now, not later in a worker.
     * [onResult] gets true when the config was saved.
     */
    fun saveSink(config: SinkConfig, onResult: (Boolean) -> Unit = {}) = viewModelScope.launch {
        val ctx = getApplication<Application>()
        val problem = withContext(Dispatchers.IO) {
            if (!config.isValid()) {
                ctx.getString(R.string.sink_invalid)
            } else {
                runCatching {
                    TlsFactory.trustManager(config.pinnedCaPem)
                    TlsFactory.keyManagers(config.clientCertP12, config.clientCertPassword)
                }.exceptionOrNull()?.let {
                    ctx.getString(R.string.sink_bad_tls, it.message ?: it.javaClass.simpleName)
                }
            }
        }
        if (problem == null) {
            withContext(Dispatchers.IO) {
                EventStore.get(ctx).saveSinkConfig(EventStore.json.encodeToString(SinkConfig.serializer(), config))
            }
        }
        _state.value = _state.value.copy(message = problem ?: ctx.getString(R.string.sink_saved))
        refresh()
        onResult(problem == null)
    }

    fun clearSink() = viewModelScope.launch {
        withContext(Dispatchers.IO) { EventStore.get(getApplication()).clearSinkConfig() }
        refresh()
    }

    fun currentSink(onLoaded: (SinkConfig?) -> Unit) = viewModelScope.launch {
        val cfg = withContext(Dispatchers.IO) {
            EventStore.get(getApplication()).loadSinkConfigJson()?.let {
                runCatching { EventStore.json.decodeFromString(SinkConfig.serializer(), it) }.getOrNull()
            }
        }
        onLoaded(cfg)
    }

    private fun enableLoggingIfOwner() {
        val ctx = getApplication<Application>()
        val dpm = ctx.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
        val admin = ComponentName(ctx, FaroAdminReceiver::class.java)
        if (dpm.isDeviceOwnerApp(ctx.packageName)) {
            runCatching { dpm.setSecurityLoggingEnabled(admin, true) }
        }
    }

    private fun isDeviceOwner(ctx: Context): Boolean {
        val dpm = ctx.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
        return dpm.isDeviceOwnerApp(ctx.packageName)
    }
}
