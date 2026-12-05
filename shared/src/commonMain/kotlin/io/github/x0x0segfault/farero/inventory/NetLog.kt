// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.inventory

import io.github.x0x0segfault.farero.model.FareroEvent

/** Builds the network-log events (DNS_QUERY, NETWORK_CONNECT) from plain values. */
object NetLog {

    fun dns(
        timestamp: String, eventId: Long, deviceId: String, collectorVersion: String,
        packageName: String?, hostname: String?, ips: List<String>, total: Int,
    ) = FareroEvent(
        timestamp = timestamp, eventId = eventId, tag = "DNS_QUERY", category = "network",
        source = "network_log", deviceId = deviceId, collectorVersion = collectorVersion,
        packageName = packageName, dnsQuery = hostname?.trim()?.lowercase()?.removeSuffix("."),
        resolvedIps = ips.ifEmpty { null }, resolvedCount = total,
    )

    fun connect(
        timestamp: String, eventId: Long, deviceId: String, collectorVersion: String,
        packageName: String?, ip: String?, port: Int,
    ) = FareroEvent(
        timestamp = timestamp, eventId = eventId, tag = "NETWORK_CONNECT", category = "network",
        source = "network_log", deviceId = deviceId, collectorVersion = collectorVersion,
        packageName = packageName, dstIp = ip?.removePrefix("/"), dstPort = port,
    )

    fun dataUsage(
        timestamp: String, eventId: Long, deviceId: String, packageName: String?, uid: Int,
        networkType: String, rx: Long, tx: Long, periodStart: String, periodEnd: String,
    ) = FareroEvent(
        timestamp = timestamp, eventId = eventId, tag = "APP_DATA_USAGE", category = "network",
        source = "net_stats", deviceId = deviceId, packageName = packageName, uid = uid,
        networkType = networkType, rxBytes = rx, txBytes = tx, periodStart = periodStart, periodEnd = periodEnd,
    )
}
