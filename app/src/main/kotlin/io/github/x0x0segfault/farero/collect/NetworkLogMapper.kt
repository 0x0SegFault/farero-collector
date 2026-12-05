// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.collect

import android.app.admin.ConnectEvent
import android.app.admin.DnsEvent
import android.app.admin.NetworkEvent
import io.github.x0x0segfault.farero.inventory.NetLog
import io.github.x0x0segfault.farero.model.FareroEvent
import java.time.Instant

/** Maps a Device Owner network-log event to DNS_QUERY or NETWORK_CONNECT. */
object NetworkLogMapper {

    fun map(e: NetworkEvent, deviceId: String, collectorVersion: String): FareroEvent? {
        val ts = Instant.ofEpochMilli(e.timestamp).toString()
        val pkg = e.packageName?.takeIf { it.isNotBlank() }
        return when (e) {
            is DnsEvent -> NetLog.dns(
                ts, e.id, deviceId, collectorVersion, pkg, e.hostname,
                e.inetAddresses.mapNotNull { it.hostAddress }, e.totalResolvedAddressCount,
            )
            is ConnectEvent -> NetLog.connect(ts, e.id, deviceId, collectorVersion, pkg, e.inetAddress?.hostAddress, e.port)
            else -> null
        }
    }
}
