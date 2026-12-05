// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.faro.match

import io.github.x0x0segfault.faro.model.FaroEvent
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Checks the bundled on-device rules (assets/faro-rules.json, exported from faro-detect by
 * scripts/export_device_rules.py). It parses as the app parses it, and each rule fires on
 * the event it is for. A hand edit that drops a case (for example the "_globally" variant
 * of the unknown-sources restriction) fails here.
 */
class DeviceRulesAssetTest {

    private val rules: RuleSet = Json { ignoreUnknownKeys = true }
        .decodeFromString(RuleSet.serializer(), File("src/main/assets/faro-rules.json").readText())

    private fun ev(tag: String, edit: FaroEvent.() -> FaroEvent = { this }) =
        FaroEvent(timestamp = "2026-12-05T10:00:00.000Z", eventId = 1, tag = tag, category = "admin", deviceId = "d").edit()

    private fun firing(e: FaroEvent) = SigmaMatcher(rules).onEvent(e, 0).map { it.ruleId }

    @Test fun ruleSetHasTheFourDeviceRulesAndItsSource() {
        assertEquals(
            setOf(
                "faro_cert_authority_installed", "faro_verified_boot_not_green",
                "faro_unknown_sources_restriction_removed", "faro_keyguard_bruteforce",
            ),
            rules.rules.map { it.id }.toSet(),
        )
        assertTrue("source_ref names the faro-detect commit", rules.sourceRef!!.startsWith("faro-detect@"))
    }

    @Test fun unknownSourcesFiresForBothRestrictionNames() {
        for (r in listOf("no_install_unknown_sources", "no_install_unknown_sources_globally")) {
            assertEquals(r, listOf("faro_unknown_sources_restriction_removed"),
                firing(ev("USER_RESTRICTION_REMOVED") { copy(restriction = r) }))
        }
        assertTrue(firing(ev("USER_RESTRICTION_REMOVED") { copy(restriction = "no_camera") }).isEmpty())
    }

    @Test fun caInstallAndBootRulesFire() {
        assertEquals(listOf("faro_cert_authority_installed"),
            firing(ev("CERT_AUTHORITY_INSTALLED") { copy(outcome = "success") }))
        assertEquals(listOf("faro_verified_boot_not_green"),
            firing(ev("OS_STARTUP") { copy(verifiedBootState = "orange") }))
        assertTrue(firing(ev("OS_STARTUP") { copy(verifiedBootState = "green") }).isEmpty())
    }

    @Test fun bruteForceIsACorrelationOfFiveInFiveMinutes() {
        val r = rules.rules.single { it.id == "faro_keyguard_bruteforce" }
        assertEquals(5, r.correlation!!.gte)
        assertEquals(300, r.correlation!!.timespanSeconds)
        assertEquals("device_id", r.correlation!!.groupBy)
    }
}
