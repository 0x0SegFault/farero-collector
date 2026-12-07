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

    @Test fun repeated_hits_of_one_rule_on_one_process_give_one_flag() {
        fun f(rule: String, who: String?, t: String, level: String = "low", list: String? = null, detail: String? = null) =
            CaptureFindings.Flag(rule, level, detail, who, t, "SYSTEM_CRASH", iocList = list)
        val months = (1..9).map { f("mem", "/vendor/bin/example_daemon", "2026-0$it-01T00:00:00Z", level = "medium") }
        val flags = months + listOf(
            f("crash", "/vendor/bin/example_daemon", "2026-01-01T00:00:00Z"),
            f("crash", "com.example.nfc", "2026-02-01T00:00:00Z"),
            f("crash", "com.example.nfc", "2026-03-01T00:00:00Z"),
            f("pkg", "com.example.spy", "2026-01-05T00:00:00Z", level = "high", list = "farero_stalkerware_pkg", detail = "ExampleSpy"),
        )
        val s = CaptureFindings.summarize("bugreport", emptyList(), flags.shuffled(kotlin.random.Random(1)))
        assertEquals(4, s.flags.size)
        assertEquals(13, s.hits)
        // Most serious first; in a level, a hit that repeats for months comes last.
        assertEquals(listOf("pkg", "mem", "crash", "crash"), s.flags.map { it.ruleId })
        val mem = s.flags[1]
        assertEquals(9, mem.count)
        assertEquals("2026-01-01T00:00:00Z", mem.first)
        assertEquals("2026-09-01T00:00:00Z", mem.time)
        kotlin.test.assertTrue(mem.recurring)
        kotlin.test.assertFalse(s.flags[2].recurring)
        assertEquals(listOf("pkg" to 1, "mem" to 9, "crash" to 3), s.byRule.map { it.ruleId to it.hits })
        assertEquals(2, s.byRule.last().subjects)
        assertEquals(listOf("com.example.spy", "/vendor/bin/example_daemon", "com.example.nfc"), s.bySubject.map { it.subject })
        assertEquals(listOf("mem", "crash"), s.bySubject[1].rules)
        assertEquals(listOf(CaptureFindings.IndicatorTotal("farero_stalkerware_pkg", 1, listOf("ExampleSpy"))), s.byIndicator)
    }

    @Test fun the_indicator_list_of_a_rule_is_kept_on_its_flag() {
        val rule = RuleDef(id = "pkg", tag = "APP_INVENTORY", ioc = mapOf("package_name" to io.github.x0x0segfault.farero.match.IocRef("a")))
        val m = io.github.x0x0segfault.farero.match.SigmaMatcher(io.github.x0x0segfault.farero.match.RuleSet("t", rules = listOf(rule)), pack)
        val flag = CaptureFindings.flags(m, listOf(ev("APP_INVENTORY").copy(packageName = "com.example.x"))).single()
        assertEquals("a", flag.iocList)
        assertEquals("X", flag.detail)
    }

    @Test fun a_long_abort_message_keeps_its_first_line() {
        val long = "TimeCheck timeout for IAudioPolicyService::example\\12Timeout ms 5000\\12" + "#00 pc 0000 /system/lib64/libexample.so ".repeat(50)
        assertEquals("TimeCheck timeout for IAudioPolicyService::example …", CaptureFindings.short(long))
        assertEquals("Scudo ERROR: corrupted chunk header", CaptureFindings.short("Scudo ERROR: corrupted chunk header"))
        assertEquals(CaptureFindings.ABORT_MAX + 2, CaptureFindings.short("x".repeat(500)).length)
    }

    @Test fun crash_causes_match_without_their_addresses() {
        fun crash(addr: String) = FareroEvent(timestamp = "2026-01-01T00:00:00Z", eventId = 1, tag = "SYSTEM_CRASH", category = "system",
            deviceId = "d", processName = "/vendor/bin/example_daemon", crashSignal = "SIGABRT",
            crashAbort = "Scudo ERROR: corrupted chunk header at address $addr")
        assertEquals(CaptureFindings.crashCause(crash("0x200007769f584d90")), CaptureFindings.crashCause(crash("0x2000077174a2110")))
        assertEquals("SIGABRT · \"Scudo ERROR: corrupted chunk header at address 0x…\"", CaptureFindings.crashCause(crash("0x2000077174a2110")))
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
