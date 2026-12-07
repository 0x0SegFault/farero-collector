package io.github.x0x0segfault.farero

import io.github.x0x0segfault.farero.match.Correlation
import io.github.x0x0segfault.farero.match.RuleDef
import io.github.x0x0segfault.farero.match.RuleSet
import io.github.x0x0segfault.farero.match.SigmaMatcher
import io.github.x0x0segfault.farero.model.FareroEvent
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.assertFalse

private fun ev(tag: String, device: String = "d1", extra: FareroEvent.() -> FareroEvent = { this }) =
    FareroEvent(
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
            RuleDef(id = "fake_name", tag = "APP_INVENTORY",
                inList = mapOf("app_label" to listOf("Signal")),
                notIn = mapOf("package_name" to listOf("org.thoughtcrime.securesms"))),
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

    @Test fun notInFiltersTheRealPackage() {
        val fake = matcher.onEvent(ev("APP_INVENTORY") { copy(appLabel = "Signal", packageName = "com.example.signal") }, 0)
        assertEquals(listOf("fake_name"), fake.map { it.ruleId })
        val real = matcher.onEvent(ev("APP_INVENTORY") { copy(appLabel = "Signal", packageName = "org.thoughtcrime.securesms") }, 0)
        assertTrue(real.isEmpty())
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

    @Test fun bruteForceFiresOncePerBurstNotOncePerExtraFailure() {
        val m = matcher
        var hits = 0
        // 10 failures, 20 s apart: all inside one 5-minute window.
        for (i in 0 until 10) {
            hits += m.onEvent(ev("KEYGUARD_DISMISS_AUTH_ATTEMPT") { copy(outcome = "failure") },
                nowEpochSeconds = (i * 20).toLong()).count { it.ruleId == "bruteforce" }
        }
        assertEquals(2, hits, "10 failures = two full bursts of 5, so exactly 2 alerts")
    }

    @Test fun burstSplitAcrossTwoBatchesIsCaughtAfterWarmUp() {
        val fail = { t: Long -> ev("KEYGUARD_DISMISS_AUTH_ATTEMPT") { copy(outcome = "failure") } to t }
        // Batch 1 had 3 failures (no alert then). A new run warms up with them, then batch 2
        // brings 2 more inside the window: the 5th failure must alert.
        val m = matcher
        listOf(fail(0), fail(30), fail(60)).forEach { (e, t) -> m.warmUp(e, t) }
        val hits = listOf(fail(90), fail(120)).flatMap { (e, t) -> m.onEvent(e, t) }
        assertEquals(listOf("bruteforce"), hits.map { it.ruleId })
        assertEquals(setOf("KEYGUARD_DISMISS_AUTH_ATTEMPT"), m.correlationTags)
        assertEquals(300, m.longestWindowSeconds)
    }

    @Test fun warmUpAloneNeverAlerts() {
        val m = matcher
        // warmUp has no return value by design: it cannot raise an alert. A later single
        // failure after a full warm-up burst starts a new count (no duplicate alert).
        for (i in 0 until 5) m.warmUp(ev("KEYGUARD_DISMISS_AUTH_ATTEMPT") { copy(outcome = "failure") }, i.toLong())
        val hits = m.onEvent(ev("KEYGUARD_DISMISS_AUTH_ATTEMPT") { copy(outcome = "failure") }, 10)
        assertTrue(hits.isEmpty())
    }

    @Test fun bruteForceCountsPerDevice() {
        val m = matcher
        var hits = 0
        // 3 failures on each of two devices: neither reaches 5.
        for (i in 0 until 6) {
            val device = if (i % 2 == 0) "d1" else "d2"
            hits += m.onEvent(ev("KEYGUARD_DISMISS_AUTH_ATTEMPT", device) { copy(outcome = "failure") },
                nowEpochSeconds = i.toLong()).count { it.ruleId == "bruteforce" }
        }
        assertEquals(0, hits)
    }

    private val sequence = RuleSet(version = "test", rules = listOf(
        RuleDef(id = "seq", level = "high", tag = "APP_INVENTORY", equals = mapOf("change" to "changed"), isTrue = listOf("accessibility_service"),
            correlation = Correlation(type = "temporal_ordered", groupBy = "package_name", timespanSeconds = 3600, steps = listOf(
                RuleDef(id = "seq.step1", tag = "APP_INVENTORY", equals = mapOf("change" to "new")),
                RuleDef(id = "seq.step2", tag = "APP_INVENTORY", equals = mapOf("change" to "changed"), isTrue = listOf("accessibility_service")),
            ))),
    ))
    private fun app(pkg: String, change: String, a11y: Boolean = false) =
        ev("APP_INVENTORY") { copy(packageName = pkg, change = change, accessibilityService = a11y) }

    @Test fun sequenceFiresWhenTheStepsComeInOrder() {
        val m = SigmaMatcher(sequence)
        val hits = listOf(app("com.example.a", "new") to 0L, app("com.example.a", "changed", a11y = true) to 600L)
            .flatMap { (e, t) -> m.onCaptureEvent(e, t) }.map { it.ruleId }
        assertEquals(listOf("seq"), hits)
    }

    @Test fun sequenceDoesNotFireOutOfOrderTooSlowOrOnAnotherApp() {
        val wrongOrder = SigmaMatcher(sequence)
        assertTrue(listOf(app("com.example.a", "changed", a11y = true) to 0L, app("com.example.a", "new") to 60L)
            .flatMap { (e, t) -> wrongOrder.onCaptureEvent(e, t) }.isEmpty())
        val tooSlow = SigmaMatcher(sequence)
        assertTrue(listOf(app("com.example.a", "new") to 0L, app("com.example.a", "changed", a11y = true) to 7200L)
            .flatMap { (e, t) -> tooSlow.onCaptureEvent(e, t) }.isEmpty())
        val otherApp = SigmaMatcher(sequence)
        assertTrue(listOf(app("com.example.a", "new") to 0L, app("com.example.b", "changed", a11y = true) to 60L)
            .flatMap { (e, t) -> otherApp.onCaptureEvent(e, t) }.isEmpty())
    }

    @Test fun sequenceFiresOncePerChain() {
        val m = SigmaMatcher(sequence)
        val hits = listOf(app("com.example.a", "new") to 0L, app("com.example.a", "changed", a11y = true) to 60L,
            app("com.example.a", "changed", a11y = true) to 120L).flatMap { (e, t) -> m.onCaptureEvent(e, t) }
        assertEquals(1, hits.size)
        assertEquals(setOf("APP_INVENTORY"), m.correlationTags)
    }

    @Test fun fileEventsAreCountedAtTheirOwnTime() {
        val fail = ev("KEYGUARD_DISMISS_AUTH_ATTEMPT") { copy(outcome = "failure") }
        // Five failures 10 minutes apart: not a burst.
        val spread = SigmaMatcher(ruleSet)
        assertTrue((0 until 5).flatMap { spread.onCaptureEvent(fail, it * 600L) }.none { it.ruleId == "bruteforce" })
        // Five failures in 4 minutes: one alert.
        val burst = SigmaMatcher(ruleSet)
        assertEquals(1, (0 until 5).flatMap { burst.onCaptureEvent(fail, it * 60L) }.count { it.ruleId == "bruteforce" })
        // No time: simple rules only, never a window rule.
        val noTime = SigmaMatcher(ruleSet)
        assertTrue((0 until 5).flatMap { noTime.onCaptureEvent(fail, null) }.isEmpty())
        assertEquals(listOf("ca"), noTime.onCaptureEvent(ev("CERT_AUTHORITY_INSTALLED") { copy(outcome = "success") }, null).map { it.ruleId })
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
