// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.collect

import android.app.usage.NetworkStats
import android.app.usage.NetworkStatsManager
import android.content.Context
import android.net.ConnectivityManager
import io.github.x0x0segfault.farero.inventory.NetLog
import io.github.x0x0segfault.farero.model.FareroEvent
import java.time.Instant

/**
 * Data use per app per day (Wi-Fi and mobile), from NetworkStatsManager. A Device Owner may
 * read it for every app. A hidden app that uploads a lot is a classic spyware sign.
 */
object DataUsageReader {

    /** Events for the days [fromEpoch, toEpoch) in whole UTC days. Empty without access. */
    fun read(context: Context, deviceId: String, fromEpoch: Long, toEpoch: Long, firstEventId: Long): List<FareroEvent> {
        val nsm = context.getSystemService(NetworkStatsManager::class.java)
        val pm = context.packageManager
        val out = ArrayList<FareroEvent>()
        var id = firstEventId
        var day = fromEpoch
        while (day + DAY <= toEpoch) {
            for ((type, name) in TYPES) {
                val perUid = HashMap<Int, LongArray>()
                val stats = runCatching { nsm.querySummary(type, null, day * 1000, (day + DAY) * 1000) }.getOrNull() ?: continue
                stats.use { s ->
                    val b = NetworkStats.Bucket()
                    while (s.hasNextBucket()) {
                        s.getNextBucket(b)
                        val acc = perUid.getOrPut(b.uid) { LongArray(2) }
                        acc[0] += b.rxBytes; acc[1] += b.txBytes
                    }
                }
                for ((uid, rt) in perUid.toSortedMap()) {
                    if (rt[0] + rt[1] == 0L) continue
                    val pkg = runCatching { pm.getPackagesForUid(uid)?.sorted()?.joinToString(",") }.getOrNull()
                    out += NetLog.dataUsage(
                        Instant.ofEpochSecond(day + DAY).toString(), id++, deviceId, pkg, uid, name,
                        rt[0], rt[1], Instant.ofEpochSecond(day).toString(), Instant.ofEpochSecond(day + DAY).toString(),
                    )
                }
            }
            day += DAY
        }
        return out
    }

    private const val DAY = 86_400L

    @Suppress("DEPRECATION")
    private val TYPES = listOf(ConnectivityManager.TYPE_WIFI to "wifi", ConnectivityManager.TYPE_MOBILE to "mobile")
}
