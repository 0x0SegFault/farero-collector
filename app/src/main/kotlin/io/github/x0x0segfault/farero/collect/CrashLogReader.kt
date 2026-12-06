// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.collect

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.os.DropBoxManager
import io.github.x0x0segfault.farero.hunt.CaptureParser
import io.github.x0x0segfault.farero.hunt.CrashText
import io.github.x0x0segfault.farero.model.FareroEvent
import io.github.x0x0segfault.farero.store.EventStore
import kotlinx.datetime.TimeZone
import java.time.Instant

/**
 * Reads the crash records that Android keeps in its DropBox (native crashes with their
 * tombstone, app and system crashes) and makes one SYSTEM_CRASH event per new record.
 *
 * Android gives this only to an app with READ_LOGS, READ_DROPBOX_DATA (Android 14+) and usage
 * access. They need a computer (adb) once:
 *   adb shell pm grant <package> android.permission.READ_LOGS
 *   adb shell pm grant <package> android.permission.READ_DROPBOX_DATA
 *   adb shell appops set <package> GET_USAGE_STATS allow
 * Without them Farero reads nothing here, and says so on the Status screen.
 *
 * DropBox keeps records for a few days. The first read takes all that are there, so crashes
 * from before Farero had the right are also checked.
 */
object CrashLogReader {

    /** At most this many records per tag per read: a crash loop cannot fill the store. */
    private const val MAX_PER_TAG = 200
    private const val KEY_CURSOR = "dropbox_crash_cursor_v1"

    fun granted(context: Context): Boolean =
        context.checkSelfPermission(Manifest.permission.READ_LOGS) == PackageManager.PERMISSION_GRANTED

    /** True when the right is there and DropBox answers (usage access is also needed). */
    fun works(context: Context): Boolean = granted(context) && runCatching {
        context.getSystemService(DropBoxManager::class.java).getNextEntry("SYSTEM_BOOT", 0L)?.close()
        true
    }.getOrDefault(false)

    fun read(context: Context, store: EventStore, deviceId: String, firstEventId: Long): List<FareroEvent> {
        if (!granted(context)) return emptyList()
        val dbm = context.getSystemService(DropBoxManager::class.java) ?: return emptyList()
        val parser = CaptureParser(context.assets.open("farero-parsers.json").bufferedReader().use { it.readText() })
        val zone = TimeZone.currentSystemDefault()
        val vulns = runCatching { io.github.x0x0segfault.farero.hunt.CaptureReader.vulns(context) }.getOrNull()
        val patch = android.os.Build.VERSION.SECURITY_PATCH
        val release = android.os.Build.VERSION.RELEASE
        val since = store.getState(KEY_CURSOR)?.toLongOrNull() ?: 0L
        var newest = since
        var id = firstEventId
        val out = ArrayList<FareroEvent>()
        for (tag in CrashText.TAGS.sorted()) {
            var cursor = since
            var n = 0
            while (n++ < MAX_PER_TAG) {
                // Without usage access this throws a SecurityException: nothing is saved, and
                // the next scan tries again.
                val e = dbm.getNextEntry(tag, cursor) ?: break
                e.use {
                    cursor = it.timeMillis
                    val time = Instant.ofEpochMilli(it.timeMillis).toString()
                    val e = if (tag in CrashText.KERNEL_TAGS) {
                        // The panic is near the end of the kernel log: read more of it.
                        CrashText.kernel(tag, time, it.getText(CrashText.MAX_CHARS * 4).orEmpty(), deviceId, id++)
                    } else {
                        CrashText.event(parser, tag, time, it.getText(CrashText.MAX_CHARS).orEmpty(), deviceId, id++, zone)
                    }
                    if (e != null) out += vulns?.enrichCrash(e, patch, release, vulns.vendorsOf(if (android.os.Build.VERSION.SDK_INT >= 31) android.os.Build.SOC_MANUFACTURER else null, null, android.os.Build.MANUFACTURER)) ?: e
                }
            }
            newest = maxOf(newest, cursor)
        }
        store.putState(KEY_CURSOR, newest.toString())
        return out.sortedBy { it.timestamp }
    }
}
