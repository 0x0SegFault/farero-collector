// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.hunt

import io.github.x0x0segfault.farero.model.FareroEvent
import kotlinx.datetime.TimeZone

/**
 * Turns one crash record of the Android DropBox (the phone's crash store) into a
 * SYSTEM_CRASH event. A native crash record holds a tombstone: it goes through the same
 * parser as the crash files of a bug report, so the triage fields (memory error, MTE fault,
 * stopped by another process, null pointer) are the same live and in Hunt. A Java crash
 * record gives the process and the exception.
 */
object CrashText {
    val NATIVE_TAGS = setOf("SYSTEM_TOMBSTONE", "data_app_native_crash", "system_app_native_crash", "system_server_native_crash")
    val JAVA_TAGS = setOf("data_app_crash", "system_app_crash", "system_server_crash", "system_server_watchdog")
    /** The kernel log kept from before a restart: a kernel crash if it shows a panic or an Oops. */
    val KERNEL_TAGS = setOf("SYSTEM_LAST_KMSG")
    val TAGS = NATIVE_TAGS + JAVA_TAGS + KERNEL_TAGS

    private val KERNEL_CRASH = Regex("""(Kernel panic - not syncing: .*|Internal error: Oops.*|Unable to handle kernel .*|BUG: (?:KASAN|KFENCE): .*|kernel BUG at .*)$""")
    private val KERNEL_MEMORY = Regex("""BUG: KASAN|BUG: KFENCE|use-after-free|slab-out-of-bounds|out-of-bounds|double-free""")

    /** A kernel crash event from a last kernel log, or null when the log shows no crash. */
    fun kernel(tag: String, time: String, text: String, deviceId: String, eventId: Long): FareroEvent? {
        val lines = text.takeLast(MAX_CHARS * 4).lines()
        val cause = lines.firstNotNullOfOrNull { KERNEL_CRASH.find(it)?.groupValues?.get(1) } ?: return null
        return FareroEvent(
            timestamp = time, eventId = eventId, tag = "SYSTEM_CRASH", category = "system", source = "dropbox",
            deviceId = deviceId, crashTag = tag, processName = "kernel", systemProcess = true,
            crashCause = cause.take(300), crashKilled = false, crashMte = false,
            crashMemoryError = lines.any { KERNEL_MEMORY.containsMatchIn(it) },
            crashNullDeref = lines.any { it.contains("Unable to handle kernel NULL pointer dereference") },
        )
    }

    /** Most crash records are a few KB. Read at most this much of one. */
    const val MAX_CHARS = 64 * 1024

    private val HEADER = Regex("^([A-Za-z][A-Za-z -]*): (.*)$")

    fun event(
        parser: CaptureParser, tag: String, time: String, text: String,
        deviceId: String, eventId: Long, zone: TimeZone?,
    ): FareroEvent {
        // A record starts with "Key: value" lines (Process, PID, UID, Build...), then a blank line.
        val lines = text.take(MAX_CHARS).lines()
        val header = HashMap<String, String>()
        var i = 0
        while (i < lines.size) {
            val m = HEADER.find(lines[i]) ?: break
            header.putIfAbsent(m.groupValues[1], m.groupValues[2].trim())
            i++
        }
        val body = lines.drop(i).dropWhile { it.isBlank() }
        val process = header["Process"]?.substringBefore(' ')
        val uid = header["UID"]?.toIntOrNull()
        val base = FareroEvent(
            timestamp = time, eventId = eventId, tag = "SYSTEM_CRASH", category = "system", source = "dropbox",
            deviceId = deviceId, crashTag = tag, processName = process, uid = uid,
            systemProcess = uid?.let { it < 10_000 } ?: tag.startsWith("system_"),
        )
        if (tag in NATIVE_TAGS) {
            val t = parser.parseTombstone(body.asSequence(), zone) ?: return base
            return base.copy(
                processName = t.processName ?: process, uid = t.uid ?: uid,
                systemProcess = if (t.uid != null) t.systemProcess else base.systemProcess,
                crashSignal = t.crashSignal, crashCode = t.crashCode, crashCause = t.crashCause, crashAbort = t.crashAbort,
                crashFrame = t.crashFrame, crashMemoryError = t.crashMemoryError, crashMte = t.crashMte,
                crashKilled = t.crashKilled, crashNullDeref = t.crashNullDeref,
            )
        }
        // A Java crash: the first body line is the exception. It is never a signal from another process.
        val exception = body.firstOrNull { it.isNotBlank() }?.trim()?.take(300)
        return base.copy(
            crashCause = exception, crashKilled = false, crashMemoryError = false, crashMte = false,
            crashNullDeref = exception?.contains("NullPointerException") == true,
        )
    }
}
