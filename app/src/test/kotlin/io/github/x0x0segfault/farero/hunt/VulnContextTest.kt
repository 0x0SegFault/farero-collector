// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.hunt

import io.github.x0x0segfault.farero.model.FareroEvent
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** Same cases as farero-detect tests/test_vulnctx.py, on the real farero-vulns.json. */
class VulnContextTest {
    private val ctx = VulnContext(File("src/main/assets/farero-vulns.json").readText())

    private fun ev(tag: String, patch: String? = null, release: String? = null, process: String? = null) = FareroEvent(
        timestamp = "2026-01-01T00:00:00Z", eventId = 1, tag = tag, category = "system", deviceId = "d",
        securityPatch = patch, androidRelease = release, processName = process, crashMemoryError = true)

    @Test fun oldPatchMissesExploitedFixesAndTheMediaCrashMatches() {
        val out = ctx.enrich(listOf(ev("DEVICE_POSTURE", "2025-01-05", "14"), ev("SYSTEM_CRASH", process = "media.swcodec")))
        assertEquals(true, out[0].exploitedFixesMissing)
        // CVE-2025-27363 (FreeType, out-of-bounds write, fixed 2025-05-01 for Android 13 and 14).
        assertTrue(out[0].exploitedFixesMissingCves!!.contains("CVE-2025-27363") || out[0].exploitedFixesMissingCount!! > 10)
        assertEquals(true, out[1].crashMissingFix)
    }

    @Test fun currentPatchMissesNothing() {
        val out = ctx.enrich(listOf(ev("DEVICE_POSTURE", "2099-01-01", "16"), ev("SYSTEM_CRASH", process = "media.swcodec")))
        assertEquals(false, out[0].exploitedFixesMissing)
        assertEquals(false, out[1].crashMissingFix)
    }

    @Test fun anAppCrashOutsideTheKnownPartsDoesNotMatch() {
        val out = ctx.enrich(listOf(ev("DEVICE_POSTURE", "2020-01-01", "14"), ev("SYSTEM_CRASH", process = "com.example.game")))
        assertEquals(false, out[1].crashMissingFix)
    }
}
