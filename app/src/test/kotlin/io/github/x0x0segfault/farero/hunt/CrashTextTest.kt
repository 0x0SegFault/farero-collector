// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.hunt

import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.File

/** DropBox crash records go through the bug-report tombstone parser: same fields live and in Hunt. */
class CrashTextTest {
    private val parser = CaptureParser(File("src/main/assets/farero-parsers.json").readText())

    private val tombstone = """
        Build: example/sdk_phone64/emu64:15/AP3A/1:userdebug/test-keys
        Hardware: ranchu
        Kernel: Linux version 6.6

        *** *** *** *** *** *** *** *** *** *** *** *** *** *** *** ***
        Build fingerprint: 'example/sdk_phone64/emu64:15/AP3A/1:userdebug/test-keys'
        Timestamp: 2026-12-06 10:00:00.000000000+0000
        pid: 812, tid: 830, name: binder:812_2  >>> media.swcodec <<<
        uid: 1046
        signal 11 (SIGSEGV), code 9 (SEGV_MTESERR), fault addr 0x0b00007a3c0f1000
        Cause: [MTE]: Use After Free, 0 bytes into a 32-byte allocation
            #00 pc 000000000004a2b0  /system/lib64/libexample.so (Decoder::read+48) (BuildId: abc)
    """.trimIndent()

    @Test fun nativeRecordGetsTheTriageFields() {
        val e = CrashText.event(parser, "SYSTEM_TOMBSTONE", "2026-12-06T10:00:01Z", tombstone, "d", 1, null)
        assertEquals("dropbox", e.source)
        assertEquals("SYSTEM_TOMBSTONE", e.crashTag)
        assertEquals("media.swcodec", e.processName)
        assertEquals(1046, e.uid)
        assertEquals(true, e.systemProcess)
        assertEquals(true, e.crashMte)
        assertEquals(true, e.crashMemoryError)
        assertEquals(false, e.crashKilled)
        assertEquals("2026-12-06T10:00:01Z", e.timestamp)
        assertEquals(CaptureFindings.CrashKind.MTE, CaptureFindings.crashKind(e))
    }

    @Test fun killedNativeRecord() {
        val text = tombstone.replace("signal 11 (SIGSEGV), code 9 (SEGV_MTESERR), fault addr 0x0b00007a3c0f1000", "signal 11 (SIGSEGV), code 0 (SI_USER from pid 4321, uid 0), fault addr --------")
            .replace(Regex("Cause: .*\n"), "")
        val e = CrashText.event(parser, "SYSTEM_TOMBSTONE", "2026-12-06T10:00:01Z", text, "d", 1, null)
        assertEquals(true, e.crashKilled)
        assertEquals(false, e.crashMemoryError)
        assertEquals(CaptureFindings.CrashKind.KILLED, CaptureFindings.crashKind(e))
    }

    @Test fun javaRecordGivesProcessAndException() {
        val text = "Process: com.example.notes\nPID: 4242\nUID: 10150\nFlags: 0x20c8bf44\n\n" +
            "java.lang.NullPointerException: Attempt to invoke virtual method on a null object reference\n\tat com.example.Notes.open(Notes.java:12)\n"
        val e = CrashText.event(parser, "data_app_crash", "2026-12-06T10:00:01Z", text, "d", 1, null)
        assertEquals("com.example.notes", e.processName)
        assertEquals(10150, e.uid)
        assertEquals(false, e.systemProcess)
        assertEquals(true, e.crashNullDeref)
        assertEquals(CaptureFindings.CrashKind.NULL_POINTER, CaptureFindings.crashKind(e))
    }
}
