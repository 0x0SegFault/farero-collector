// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.match

import io.github.x0x0segfault.farero.model.FareroEvent
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Checks the bundled on-device rules (assets/farero-rules.json, exported from farero-detect by
 * scripts/export_device_rules.py). It parses as the app parses it, and each rule fires on
 * the event it is for. A hand edit that drops a case (for example the "_globally" variant
 * of the unknown-sources restriction) fails here.
 */
class DeviceRulesAssetTest {

    private val rules: RuleSet = Json { ignoreUnknownKeys = true }
        .decodeFromString(RuleSet.serializer(), File("src/main/assets/farero-rules.json").readText())

    private fun ev(tag: String, edit: FareroEvent.() -> FareroEvent = { this }) =
        FareroEvent(timestamp = "2026-12-05T10:00:00.000Z", eventId = 1, tag = tag, category = "admin", deviceId = "d").edit()

    private fun firing(e: FareroEvent) = SigmaMatcher(rules).onEvent(e, 0).map { it.ruleId }

    @Test fun ruleSetHasTheFourDeviceRulesAndItsSource() {
        assertEquals(
            setOf(
                "farero_cert_authority_installed", "farero_verified_boot_not_green",
                "farero_unknown_sources_restriction_removed", "farero_keyguard_bruteforce",
            ),
            rules.rules.map { it.id }.toSet(),
        )
        assertTrue("source_ref names the farero-detect commit", rules.sourceRef!!.startsWith("farero-detect@"))
    }

    @Test fun unknownSourcesFiresForBothRestrictionNames() {
        for (r in listOf("no_install_unknown_sources", "no_install_unknown_sources_globally")) {
            assertEquals(r, listOf("farero_unknown_sources_restriction_removed"),
                firing(ev("USER_RESTRICTION_REMOVED") { copy(restriction = r) }))
        }
        assertTrue(firing(ev("USER_RESTRICTION_REMOVED") { copy(restriction = "no_camera") }).isEmpty())
    }

    @Test fun caInstallAndBootRulesFire() {
        assertEquals(listOf("farero_cert_authority_installed"),
            firing(ev("CERT_AUTHORITY_INSTALLED") { copy(outcome = "success") }))
        assertEquals(listOf("farero_verified_boot_not_green"),
            firing(ev("OS_STARTUP") { copy(verifiedBootState = "orange") }))
        assertTrue(firing(ev("OS_STARTUP") { copy(verifiedBootState = "green") }).isEmpty())
    }

    @Test fun bruteForceIsACorrelationOfFiveInFiveMinutes() {
        val r = rules.rules.single { it.id == "farero_keyguard_bruteforce" }
        assertEquals(5, r.correlation!!.gte)
        assertEquals(300, r.correlation!!.timespanSeconds)
        assertEquals("device_id", r.correlation!!.groupBy)
    }
}
