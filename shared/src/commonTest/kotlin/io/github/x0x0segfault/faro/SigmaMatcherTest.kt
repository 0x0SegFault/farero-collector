package io.github.x0x0segfault.faro

import io.github.x0x0segfault.faro.match.Correlation
import io.github.x0x0segfault.faro.match.RuleDef
import io.github.x0x0segfault.faro.match.RuleSet
import io.github.x0x0segfault.faro.match.SigmaMatcher
import io.github.x0x0segfault.faro.model.FaroEvent
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.assertFalse

private fun ev(tag: String, device: String = "d1", extra: FaroEvent.() -> FaroEvent = { this }) =
    FaroEvent(
        timestamp = "2026-12-04T00:00:00Z",
        eventId = 1,
        tag = tag,
        category = "admin",
        deviceId = device,
    ).extra()

class SigmaMatcherTest {

    private val ruleSet = RuleSet(
        version = "test",
        rules = listOf(
            RuleDef(id = "ca", level = "high", tag = "CERT_AUTHORITY_INSTALLED",
                equals = mapOf("outcome" to "success")),
            RuleDef(id = "unknown_sources", tag = "USER_RESTRICTION_REMOVED",
                inList = mapOf("restriction" to listOf("no_install_unknown_sources",
                    "no_install_unknown_sources_globally"))),
            RuleDef(id = "boot", level = "high", tag = "OS_STARTUP",
                notEquals = mapOf("verified_boot_state" to "green")),
            RuleDef(id = "bruteforce", tag = "KEYGUARD_DISMISS_AUTH_ATTEMPT",
                equals = mapOf("outcome" to "failure"),
                correlation = Correlation(groupBy = "device_id", timespanSeconds = 300, gte = 5)),
        ),
    )
    private val matcher get() = SigmaMatcher(ruleSet)

    @Test fun caInstallSuccessFires() {
        val hits = matcher.onEvent(ev("CERT_AUTHORITY_INSTALLED") { copy(outcome = "success") }, 0)
        assertEquals(listOf("ca"), hits.map { it.ruleId })
    }

    @Test fun caInstallFailureDoesNotFire() {
        val hits = matcher.onEvent(ev("CERT_AUTHORITY_INSTALLED") { copy(outcome = "failure") }, 0)
        assertTrue(hits.isEmpty())
    }

    @Test fun unknownSourcesRemovedFires() {
        val hits = matcher.onEvent(
            ev("USER_RESTRICTION_REMOVED") { copy(restriction = "no_install_unknown_sources") }, 0)
        assertEquals(listOf("unknown_sources"), hits.map { it.ruleId })
    }

    @Test fun greenBootDoesNotFire() {
        val hits = matcher.onEvent(ev("OS_STARTUP") { copy(verifiedBootState = "green") }, 0)
        assertFalse(hits.any { it.ruleId == "boot" })
    }

    @Test fun orangeBootFires() {
        val hits = matcher.onEvent(ev("OS_STARTUP") { copy(verifiedBootState = "orange") }, 0)
        assertEquals(listOf("boot"), hits.map { it.ruleId })
    }

    @Test fun bruteForceFiresOnFifthFailureInWindow() {
        val m = matcher
        var lastHits = emptyList<SigmaMatcher.Hit>()
        // 5 failures across 4 minutes (within the 5-minute window), same device.
        for (i in 0 until 5) {
            lastHits = m.onEvent(ev("KEYGUARD_DISMISS_AUTH_ATTEMPT") { copy(outcome = "failure") },
                nowEpochSeconds = (i * 60).toLong())
        }
        assertTrue(lastHits.any { it.ruleId == "bruteforce" }, "5th failure should trip the rule")
    }

    @Test fun bruteForceDoesNotFireWhenSpreadBeyondWindow() {
        val m = matcher
        var lastHits = emptyList<SigmaMatcher.Hit>()
        // 5 failures 2 minutes apart => window never holds 5 at once.
        for (i in 0 until 5) {
            lastHits = m.onEvent(ev("KEYGUARD_DISMISS_AUTH_ATTEMPT") { copy(outcome = "failure") },
                nowEpochSeconds = (i * 120).toLong())
        }
        assertFalse(lastHits.any { it.ruleId == "bruteforce" })
    }
}
