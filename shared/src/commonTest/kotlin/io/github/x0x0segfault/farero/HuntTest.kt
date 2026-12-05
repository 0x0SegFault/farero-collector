// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero

import io.github.x0x0segfault.farero.hunt.Hunt
import io.github.x0x0segfault.farero.hunt.Hunt.Reason
import io.github.x0x0segfault.farero.inventory.AppInfo
import io.github.x0x0segfault.farero.match.IocIndex
import io.github.x0x0segfault.farero.match.IocPack
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class HuntTest {
    private val iocs = IocIndex(
        IocPack(
            lists = mapOf(
                "farero_stalkerware_pkg" to IocPack.IocList("package", mapOf("com.thetruth" to "TheTruthSpy")),
                "farero_stalkerware_cert_sha1" to IocPack.IocList("cert_sha1", mapOf("AA11" to "mSpy")),
                "farero_stalkerware_domain" to IocPack.IocList("domain", mapOf("thetruthspy.com" to "TheTruthSpy")),
            ),
        ),
    )

    private val storeApp = AppInfo("org.signal", installer = "org.fdroid.fdroid", permissions = listOf("CAMERA", "RECORD_AUDIO"))
    private val spy = AppInfo(
        "com.android.sys.update", installer = "com.google.android.packageinstaller", launcherVisible = false,
        accessibilityService = true, deviceAdmin = true, notificationListener = true,
        permissions = listOf("READ_SMS", "RECORD_AUDIO", "ACCESS_FINE_LOCATION", "READ_CALL_LOG"),
    )

    @Test fun storeAppWithOnlyPermissionsIsNotListed() {
        assertNull(Hunt.assess(storeApp, iocs))
    }

    @Test fun hiddenSideloadedAppWithPowersComesFirst() {
        val list = Hunt.appsToCheck(listOf(storeApp, spy, AppInfo("com.kbd", installer = "com.android.vending", inputMethod = true)), iocs)
        assertEquals(listOf("com.android.sys.update", "com.kbd"), list.map { it.app.packageName })
        assertTrue(Reason.NOT_FROM_STORE in list[0].reasons, "a file-manager install is not a store")
        assertTrue(Reason.HIDDEN_ICON in list[0].reasons)
    }

    @Test fun iocMatchByCertificateEvenForSystemApp() {
        val renamed = AppInfo("com.vendor.helper", systemApp = true, certSha1 = "aa11", installer = null)
        val f = Hunt.assess(renamed, iocs)!!
        assertEquals("mSpy", f.family)
        assertEquals(Reason.KNOWN_STALKERWARE, f.reasons.first())
        assertNull(Hunt.assess(AppInfo("com.android.systemui", systemApp = true, accessibilityService = true), iocs))
    }

    @Test fun selfIsNeverListed() {
        val me = AppInfo("io.github.x0x0segfault.farero", installer = null, deviceAdmin = true)
        assertTrue(Hunt.appsToCheck(listOf(me), iocs, selfPackage = me.packageName).isEmpty())
    }

    @Test fun domainsKnownThenNewThenCount() {
        val now = 1_000_000L
        val ranked = Hunt.rankDomains(
            listOf(
                Hunt.DomainStat("a", "cdn.example.org", 900, now - 900_000, now),
                Hunt.DomainStat("b", "fresh.example.net", 2, now - 100, now),
                Hunt.DomainStat("c", "api.thetruthspy.com", 5, now - 900_000, now),
            ),
            iocs, recentSince = now - 86_400,
        )
        assertEquals(listOf("api.thetruthspy.com", "fresh.example.net", "cdn.example.org"), ranked.map { it.domain })
        assertEquals("TheTruthSpy", ranked[0].family)
    }

    @Test fun uploads() {
        val mb = 1024L * 1024
        val top = Hunt.rankUploads(listOf(Hunt.Upload("x", 50 * mb, 1 * mb), Hunt.Upload("y", 5 * mb, 500 * mb), Hunt.Upload("z", 0, 9)))
        assertEquals(listOf("x", "y"), top.map { it.packageName })
        assertTrue(Hunt.sendsMoreThanReceives(top[0]))
        assertTrue(!Hunt.sendsMoreThanReceives(top[1]))
    }
}
