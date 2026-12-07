// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero

import io.github.x0x0segfault.farero.inventory.AppInfo
import io.github.x0x0segfault.farero.inventory.Inventory
import io.github.x0x0segfault.farero.inventory.NetLog
import io.github.x0x0segfault.farero.inventory.Posture
import io.github.x0x0segfault.farero.match.IocIndex
import io.github.x0x0segfault.farero.match.IocPack
import io.github.x0x0segfault.farero.match.IocRef
import io.github.x0x0segfault.farero.match.RuleDef
import io.github.x0x0segfault.farero.match.RuleSet
import io.github.x0x0segfault.farero.match.SigmaMatcher
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class IocAndInventoryTest {

    private val pack = IocPack(
        lists = mapOf(
            "farero_stalkerware_domain" to IocPack.IocList("domain", mapOf("thetruthspy.com" to "TheTruthSpy", "*.Spy.Example." to "X")),
            "farero_stalkerware_cert_sha1" to IocPack.IocList("cert_sha1", mapOf("31:a6:ec" to "TheTruthSpy")),
            "farero_stalkerware_ip" to IocPack.IocList("ip", mapOf("203.0.113.7" to "Y")),
        ),
    )
    private val index = IocIndex(pack)

    @Test fun domainMatchesItselfAndSubdomainsOnly() {
        assertEquals("TheTruthSpy", index.match("farero_stalkerware_domain", "thetruthspy.com", "domain"))
        assertEquals("TheTruthSpy", index.match("farero_stalkerware_domain", "API.TheTruthSpy.com.", "domain"))
        assertEquals("X", index.match("farero_stalkerware_domain", "a.b.spy.example", "domain"))
        assertNull(index.match("farero_stalkerware_domain", "notthetruthspy.com", "domain"))
        assertNull(index.match("farero_stalkerware_domain", "com", "domain"))
        assertNull(index.match("farero_stalkerware_domain", "api.thetruthspy.com", "exact"))
        // The DNS monitor blocks with this call: any list of type domain.
        assertEquals("X", index.matchType("domain", "c2.spy.example", "domain"))
        assertNull(index.matchType("domain", "example.org", "domain"))
    }

    @Test fun certsAreNormalised() {
        assertEquals("TheTruthSpy", index.match("farero_stalkerware_cert_sha1", "31A6EC", "exact"))
    }

    private val rules = RuleSet(
        version = "t",
        rules = listOf(
            RuleDef(id = "dns", level = "high", tag = "DNS_QUERY",
                ioc = mapOf("dns_query" to IocRef("farero_stalkerware_domain", "domain"))),
            RuleDef(id = "ip_in_answer", level = "high", tag = "DNS_QUERY",
                ioc = mapOf("resolved_ips" to IocRef("farero_stalkerware_ip"))),
            RuleDef(id = "hidden_a11y", level = "medium", tag = "APP_INVENTORY",
                isTrue = listOf("accessibility_service"), isFalse = listOf("launcher_visible", "system_app")),
            RuleDef(id = "sideloaded_admin", level = "medium", tag = "APP_INVENTORY",
                isTrue = listOf("device_admin"), isNull = listOf("installer_package")),
            RuleDef(id = "suffix", tag = "DNS_QUERY", endswith = mapOf("dns_query" to listOf(".ONION"))),
        ),
    )
    private val matcher = SigmaMatcher(rules, pack)

    private fun dns(host: String, ips: List<String> = emptyList()) =
        NetLog.dns("2026-12-05T10:00:00Z", 1, "d", "0.2.0", "com.evil", host, ips, ips.size)

    @Test fun dnsRuleNamesTheFamily() {
        val hits = matcher.onEvent(dns("upload.thetruthspy.com"), 0)
        assertEquals(listOf(SigmaMatcher.Hit("dns", "high", "TheTruthSpy")), hits)
        assertTrue(matcher.onEvent(dns("example.org"), 0).isEmpty())
    }

    @Test fun listFieldMatchesAnyElement() {
        assertEquals(listOf("ip_in_answer"), matcher.onEvent(dns("cdn.example.org", listOf("192.0.2.1", "203.0.113.7")), 0).map { it.ruleId })
    }

    @Test fun stringModifiersIgnoreCase() {
        assertEquals(listOf("suffix"), matcher.onEvent(dns("abc.onion"), 0).map { it.ruleId })
    }

    private val spy = AppInfo(
        packageName = "com.systemservice", installer = null, systemApp = false,
        launcherVisible = false, accessibilityService = true, deviceAdmin = true,
    )

    @Test fun booleansAndAbsentFields() {
        val e = Inventory.event(spy, "new", "d", "2026-12-05T10:00:00Z", 1)
        assertEquals(setOf("hidden_a11y", "sideloaded_admin"), matcher.onEvent(e, 0).map { it.ruleId }.toSet())
        val store = Inventory.event(spy.copy(installer = "org.fdroid.fdroid", launcherVisible = true), "new", "d", "t", 2)
        assertTrue(matcher.onEvent(store, 0).isEmpty())
    }

    @Test fun inventoryDiffSendsOnlyChanges() {
        val a = AppInfo("a.app", label = "A", versionCode = 1)
        val b = AppInfo("b.app", versionCode = 1)
        val first = Inventory.diff(null, listOf(b, a), "d", "t", 100)
        assertEquals(listOf("a.app" to "baseline", "b.app" to "baseline"), first.map { it.packageName to it.change })
        assertEquals(listOf(100L, 101L), first.map { it.eventId })

        val c = AppInfo("c.app")
        val next = Inventory.diff(
            mapOf("a.app" to a, "b.app" to b),
            listOf(a.copy(label = "A (fr)"), b.copy(versionCode = 2), c), "d", "t", 200,
        )
        assertEquals(listOf("b.app" to "changed", "c.app" to "new"), next.map { it.packageName to it.change })

        val gone = Inventory.diff(mapOf("a.app" to a), emptyList(), "d", "t", 300)
        assertEquals(listOf("a.app" to "removed"), gone.map { it.packageName to it.change })
    }

    @Test fun aSavedListFromAnOlderVersionIsNotAChange() {
        val old = AppInfo("a.app", versionCode = 1)
        val now = old.copy(overlay = true, vpnService = false, hceService = false, defaultSmsApp = false, initiatingPackage = "com.android.shell")
        assertTrue(Inventory.diff(mapOf("a.app" to old), listOf(now), "d", "t", 1).isEmpty())
        // A known value that changes is a change.
        val later = now.copy(defaultSmsApp = true)
        assertEquals(listOf("changed"), Inventory.diff(mapOf("a.app" to now), listOf(later), "d", "t", 2).map { it.change })
    }

    @Test fun postureOnlyOnChange() {
        val p = Posture(adbEnabled = false, developerOptions = false, securityPatch = "2026-11-05", userCaCount = 0, autoTime = true, lockSecure = true)
        assertEquals("DEVICE_POSTURE", Inventory.postureEvent(null, p, "d", "t", 1)?.tag)
        assertNull(Inventory.postureEvent(p, p, "d", "t", 1))
        assertEquals(true, Inventory.postureEvent(p, p.copy(adbEnabled = true), "d", "t", 1)?.adbEnabled)
    }

    @Test fun sensitivePermissionNames() {
        assertEquals("READ_SMS", Inventory.shortSensitive("android.permission.READ_SMS"))
        assertNull(Inventory.shortSensitive("android.permission.INTERNET"))
        assertNull(Inventory.shortSensitive("com.vendor.permission.READ_SMS"))
    }

    @Test
    fun ownAppRaisesNoAlertButOthersDo() {
        val self = Inventory.event(AppInfo("io.github.x0x0segfault.farero", deviceAdmin = true), "new", "d", "t", 1)
        val other = Inventory.event(AppInfo("com.example.sync", deviceAdmin = true), "new", "d", "t", 2)
        assertTrue(Inventory.isOwnApp(self, "io.github.x0x0segfault.farero"))
        assertFalse(Inventory.isOwnApp(other, "io.github.x0x0segfault.farero"))
    }
}
