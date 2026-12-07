// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero

import io.github.x0x0segfault.farero.hunt.CaptureFindings
import io.github.x0x0segfault.farero.match.Correlation
import io.github.x0x0segfault.farero.match.IocPack
import io.github.x0x0segfault.farero.match.RuleDef
import io.github.x0x0segfault.farero.model.FareroEvent
import kotlin.test.Test
import kotlin.test.assertEquals

class CaptureCheckedTest {
    private val rules = listOf(
        RuleDef(id = "admin", tag = "APP_INVENTORY"),
        RuleDef(id = "browser", tag = "APP_INVENTORY", equals = mapOf("change" to "new")),
        RuleDef(id = "sms", tag = "APP_OP_USED"),
        RuleDef(id = "dns", tag = "DNS_QUERY"),
        RuleDef(id = "brute", tag = "KEYGUARD_DISMISS_AUTH_ATTEMPT",
            correlation = Correlation(groupBy = "device_id", timespanSeconds = 300, gte = 5)),
    )
    private val pack = IocPack(
        lists = mapOf(
            "a" to IocPack.IocList("package", mapOf("com.example.x" to "X", "com.example.y" to "Y")),
            "b" to IocPack.IocList("domain", mapOf("example.org" to "X")),
            "c" to IocPack.IocList("ip", emptyMap()),
        ),
        attribution = listOf(IocPack.Attribution("Test feed")),
    )
    private fun ev(tag: String, admin: Boolean? = null) = FareroEvent(
        timestamp = "2026-01-01T00:00:00Z", eventId = 1, tag = tag, category = "package", deviceId = "d", deviceAdmin = admin,
    )

    @Test
    fun rules_that_need_time_or_a_live_log_do_not_apply_to_a_capture() {
        val c = CaptureFindings.checked(rules, pack, listOf("My MISP"), emptyList())
        assertEquals(5, c.rules)
        assertEquals(2, c.applied) // admin and sms; not browser (new app), dns and brute (live logs)
        val apps = c.ruleTypes.first { it.type == CaptureFindings.RuleType.APPS }
        assertEquals(2, apps.total)
        assertEquals(1, apps.applied)
    }

    @Test
    fun an_archive_with_an_intrusion_log_counts_the_rules_of_both() {
        val events = listOf(ev("APP_INVENTORY").copy(source = "androidqf"), ev("DNS_QUERY").copy(source = "intrusion_log"))
        val c = CaptureFindings.checked(rules, pack, emptyList(), events)
        assertEquals(false, c.intrusion)
        assertEquals(true, c.withIntrusionLog)
        assertEquals(4, c.applied) // admin, sms, dns and brute
        val alone = CaptureFindings.checked(rules, pack, emptyList(), listOf(events[1]))
        assertEquals(true, alone.intrusion)
        assertEquals(false, alone.withIntrusionLog)
        assertEquals(2, alone.applied) // dns and brute
    }

    @Test
    fun a_burst_of_failed_unlocks_in_a_log_gives_one_flag() {
        fun fail(t: String) = ev("KEYGUARD_DISMISS_AUTH_ATTEMPT").copy(timestamp = t, source = "intrusion_log", outcome = "failure")
        // Five in two minutes, then five more hours apart; the file is not in time order.
        val events = (listOf("10:00:00", "10:00:30", "10:01:00", "10:01:30", "10:02:00") +
            listOf("13:00:00", "16:00:00", "19:00:00", "22:00:00", "23:00:00")).map { fail("2026-01-02T${it}Z") }.reversed()
        val flags = CaptureFindings.flags(io.github.x0x0segfault.farero.match.SigmaMatcher(
            io.github.x0x0segfault.farero.match.RuleSet("t", rules = rules.filter { it.id == "brute" }.map { it.copy(equals = mapOf("outcome" to "failure")) })), events)
        assertEquals(listOf("brute"), flags.map { it.ruleId })
        assertEquals("2026-01-02T10:02:00Z", flags.single().time)
        val s = CaptureFindings.summarize("intrusion_log", events, flags, "self")
        assertEquals("2026-01-02T23:00:00Z", s.capturedAt)
    }

    @Test
    fun indicators_are_counted_by_type_and_sources_are_joined() {
        val c = CaptureFindings.checked(rules, pack, listOf("My MISP"), emptyList())
        assertEquals(mapOf("package" to 2, "domain" to 1), c.indicatorTypes)
        assertEquals(3, c.indicators)
        assertEquals(listOf("Test feed", "My MISP"), c.sources)
    }

    @Test
    fun data_parts_count_what_the_capture_held() {
        val events = listOf(ev("APP_INVENTORY", admin = true), ev("APP_INVENTORY"), ev("APP_OP_USED"), ev("DEVICE_POSTURE"))
        val seen = CaptureFindings.checked(rules, pack, emptyList(), events).seen
        assertEquals(2, seen[CaptureFindings.DataPart.APPS])
        assertEquals(1, seen[CaptureFindings.DataPart.DEVICE_ADMINS])
        assertEquals(1, seen[CaptureFindings.DataPart.PRIVATE_DATA])
        assertEquals(0, seen[CaptureFindings.DataPart.CRASHES])
    }

    @Test fun crashesGroupByProcessLatestFirst() {
        fun crash(p: String, t: String) = io.github.x0x0segfault.farero.model.FareroEvent(
            timestamp = t, eventId = 1, tag = "SYSTEM_CRASH", category = "system", source = "bugreport",
            deviceId = "d", crashTag = "tombstone", processName = p)
        val groups = io.github.x0x0segfault.farero.hunt.CaptureFindings.crashGroups(listOf(
            crash("cnss-daemon", "2026-01-01T00:00:00Z"), crash("media.extractor", "2026-01-03T00:00:00Z"),
            crash("cnss-daemon", "2026-01-02T00:00:00Z")))
        kotlin.test.assertEquals(listOf("media.extractor", "cnss-daemon"), groups.map { it.what })
        kotlin.test.assertEquals(2, groups[1].count)
        kotlin.test.assertEquals("2026-01-02T00:00:00Z", groups[1].last.timestamp)
    }

    @Test fun crashGroupKeepsTheMostSeriousKind() {
        val f = io.github.x0x0segfault.farero.hunt.CaptureFindings
        fun crash(t: String, mem: Boolean? = null, killed: Boolean? = null, nul: Boolean? = null) = io.github.x0x0segfault.farero.model.FareroEvent(
            timestamp = t, eventId = 1, tag = "SYSTEM_CRASH", category = "system", source = "dropbox",
            deviceId = "d", processName = "media.swcodec", crashMemoryError = mem, crashKilled = killed, crashNullDeref = nul)
        val g = f.crashGroups(listOf(crash("2026-01-01T00:00:00Z", mem = true), crash("2026-01-02T00:00:00Z", killed = true))).single()
        // The last crash was a kill, but an earlier one was a memory error: show the memory error.
        kotlin.test.assertEquals(io.github.x0x0segfault.farero.hunt.CaptureFindings.CrashKind.MEMORY_ERROR, g.kind)
        kotlin.test.assertTrue(f.attackSurface(g.last))
        kotlin.test.assertEquals(io.github.x0x0segfault.farero.hunt.CaptureFindings.CrashKind.NULL_POINTER, f.crashKind(crash("2026-01-01T00:00:00Z", nul = true)))
        kotlin.test.assertEquals(io.github.x0x0segfault.farero.hunt.CaptureFindings.CrashKind.UNKNOWN, f.crashKind(crash("2026-01-01T00:00:00Z")))
    }
}
