// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.match

import io.github.x0x0segfault.farero.model.FareroEvent
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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

    @Test fun ruleSetHasTheDeviceRulesAndItsSource() {
        assertEquals(
            setOf(
                "farero_cert_authority_installed", "farero_verified_boot_not_green",
                "farero_unknown_sources_restriction_removed", "farero_keyguard_bruteforce",
                "farero_pkg_install_stalkerware", "farero_process_known_bad_apk",
                "farero_dns_stalkerware_domain", "farero_connect_stalkerware_ip",
                "farero_app_stalkerware_package", "farero_app_stalkerware_cert",
                "farero_app_hidden_accessibility", "farero_app_sideloaded_admin", "farero_posture_adb_enabled",
                "farero_posture_patch_outdated", "farero_crash_tombstone_system",
                "farero_posture_user_ca", "farero_posture_proxy_set", "farero_posture_other_device_owner",
                "farero_crash_memory_attack_surface", "farero_crash_mte_fault", "farero_crash_memory_system", "farero_crash_burst",
                "farero_app_adb_installed_accessibility", "farero_app_adb_installed_notification",
                "farero_posture_exploited_fix_missing", "farero_crash_memory_missing_fix",
                "farero_input_usb_keyboard", "farero_input_bluetooth_keyboard", "farero_bluetooth_connect_burst",
                "farero_app_sideloaded_sms_receiver", "farero_app_sideloaded_call_receiver", "farero_app_sideloaded_install_apps",
                "farero_removed_stalkerware", "farero_removed_feed_package", "farero_posture_boot_not_green", "farero_app_root_manager",
                "farero_dns_feed_domain", "farero_connect_feed_ip", "farero_dns_feed_resolved_ip",
                "farero_app_feed_package", "farero_app_feed_cert_sha1", "farero_app_feed_cert_sha256",
                "farero_process_feed_apk",
            "farero_app_installed_by_browser", "farero_restart_burst", "farero_key_integrity_violation",
            "farero_crypto_self_test_failed", "farero_logging_stopped",
            "farero_appop_sideloaded_mic_camera", "farero_appop_background_mic_camera", "farero_crash_system_server", "farero_appop_sideloaded_sms",
            "farero_app_known_bad_apk", "farero_app_feed_apk",
            "farero_app_sideloaded_overlay_accessibility", "farero_app_sideloaded_hce", "farero_app_sideloaded_vpn",
            "farero_app_sideloaded_default_sms", "farero_app_installer_spoofed", "farero_app_impersonation",
            "farero_usb_emulated_version", "farero_usb_exploit_chain_device", "farero_usb_device_connected",
            "farero_security_log_gap", "farero_bluetooth_bonded_keyboard",
            "farero_seq_unknown_sources_then_install", "farero_seq_new_app_gets_accessibility",
            "farero_seq_new_app_gets_device_admin",
            "farero_sms_link_bad_domain", "farero_sms_link_feed_domain",
            ),
            rules.rules.map { it.id }.toSet(),
        )
        assertTrue("source_ref names the farero-detect commit", rules.sourceRef!!.startsWith("farero-detect@"))
    }

    // --- with the real IOC pack (Echap stalkerware indicators) --------------------

    private val iocs: IocPack = Json { ignoreUnknownKeys = true }
        .decodeFromString(IocPack.serializer(), File("src/main/assets/farero-iocs.json").readText())

    private fun entry(list: String) = iocs.lists.getValue(list).entries.entries.first()

    private fun withIocs(e: FareroEvent, pack: IocPack = iocs) = SigmaMatcher(rules, pack).onEvent(e, 0)

    @Test fun iocPackHasEchapDataAndAttribution() {
        assertTrue(iocs.lists.getValue("farero_stalkerware_domain").entries.size > 100)
        assertTrue(iocs.lists.getValue("farero_stalkerware_pkg").entries.size > 100)
        assertEquals("CC-BY-4.0", iocs.attribution.single().license)
    }

    @Test fun subdomainOfAKnownStalkerwareDomainIsFlaggedWithItsFamily() {
        val (domain, family) = entry("farero_stalkerware_domain")
        val hits = withIocs(FareroEvent(timestamp = "t", eventId = 1, tag = "DNS_QUERY", category = "network",
            deviceId = "d", dnsQuery = "api.$domain"))
        assertEquals(listOf(SigmaMatcher.Hit("farero_dns_stalkerware_domain", "high", family)), hits)
    }

    @Test fun knownStalkerwarePackageAndCertificateInTheAppScan() {
        val (pkg, _) = entry("farero_stalkerware_pkg")
        val (cert, _) = entry("farero_stalkerware_cert_sha1")
        val e = FareroEvent(timestamp = "t", eventId = 1, tag = "APP_INVENTORY", category = "package", deviceId = "d",
            change = "new", packageName = pkg, signingCertSha1 = cert.lowercase(), systemApp = false, launcherVisible = true)
        val ids = withIocs(e).map { it.ruleId }.toSet()
        assertTrue(ids.toString(), "farero_app_stalkerware_package" in ids && "farero_app_stalkerware_cert" in ids)
        assertTrue("a removed app is not flagged again", withIocs(e.copy(change = "removed")).isEmpty())
    }

    @Test fun feedListsFireWhenAFeedFillsThem() {
        val feed = IocPack(lists = mapOf("farero_feed_domain" to IocPack.IocList("domain", mapOf("c2.example.com" to "X (My MISP)"))))
        val e = FareroEvent(timestamp = "t", eventId = 1, tag = "DNS_QUERY", category = "network", deviceId = "d", dnsQuery = "a.c2.example.com")
        assertTrue(withIocs(e).isEmpty())
        assertEquals(listOf(SigmaMatcher.Hit("farero_dns_feed_domain", "high", "X (My MISP)")), withIocs(e, iocs.merge(feed)))
    }

    @Test fun hiddenAppWithAccessibilityFromTheScan() {
        val e = FareroEvent(timestamp = "t", eventId = 1, tag = "APP_INVENTORY", category = "package", deviceId = "d",
            change = "new", packageName = "com.unknown.helper", systemApp = false, launcherVisible = false,
            accessibilityService = true, deviceAdmin = true)
        assertEquals(setOf("farero_app_hidden_accessibility", "farero_app_sideloaded_admin"), withIocs(e).map { it.ruleId }.toSet())
    }

    @Test fun fakeNameAndFakedStoreFire() {
        fun app(pkg: String, label: String?, installer: String?, initiating: String? = null) = FareroEvent(
            timestamp = "t", eventId = 1, tag = "APP_INVENTORY", category = "package", deviceId = "d", change = "new",
            packageName = pkg, appLabel = label, installerPackage = installer, initiatingPackage = initiating, systemApp = false)
        assertEquals(listOf("farero_app_impersonation"), withIocs(app("com.example.signal", "Signal", null)).map { it.ruleId })
        assertTrue(withIocs(app("org.thoughtcrime.securesms", "Signal", null)).isEmpty())
        assertEquals(listOf("farero_app_installer_spoofed"),
            withIocs(app("com.example.sync", null, "com.android.vending", "com.android.shell")).map { it.ruleId })
        assertTrue(withIocs(app("com.example.maps", null, "com.android.vending", "com.android.vending")).isEmpty())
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

    @Test fun appFromABrowserFires() {
        val fromChrome = ev("APP_INVENTORY") { copy(source = "app_inventory", change = "new", installerPackage = "com.android.chrome", packageName = "com.example.x") }
        assertTrue("farero_app_installed_by_browser" in firing(fromChrome))
        val fromStore = fromChrome.copy(installerPackage = "org.fdroid.fdroid")
        assertFalse("farero_app_installed_by_browser" in firing(fromStore))
    }

    @Test fun threeStartsInHalfAnHourFire() {
        val m = SigmaMatcher(rules)
        val start = ev("OS_STARTUP") { copy(category = "system", verifiedBootState = "green") }
        val hits = listOf(0L, 600L, 1_200L).flatMap { t -> m.onEvent(start, t).map { it.ruleId } }
        assertEquals(1, hits.count { it == "farero_restart_burst" })
    }

    @Test fun crashOfTheCryptoSelfTestFires() {
        assertTrue("farero_crypto_self_test_failed" in firing(ev("CRYPTO_SELF_TEST_COMPLETED") { copy(outcome = "failure") }))
        assertFalse("farero_crypto_self_test_failed" in firing(ev("CRYPTO_SELF_TEST_COMPLETED") { copy(outcome = "success") }))
    }

    @Test fun postureInterceptionAndOwnerRulesFire() {
        val e = ev("DEVICE_POSTURE") {
            copy(category = "system", source = "posture", userCaPresent = true, httpProxySet = true, deviceOwnerOther = true)
        }
        val ids = firing(e)
        assertTrue(ids.toString(), "farero_posture_user_ca" in ids)
        assertTrue(ids.toString(), "farero_posture_proxy_set" in ids)
        assertTrue(ids.toString(), "farero_posture_other_device_owner" in ids)
        val clean = ev("DEVICE_POSTURE") { copy(userCaPresent = false, httpProxySet = false, deviceOwnerOther = false) }
        assertFalse(firing(clean).any { it in setOf("farero_posture_user_ca", "farero_posture_proxy_set", "farero_posture_other_device_owner") })
    }

    @Test fun sequenceRulesFromTheAssetRunInOrder() {
        val m = SigmaMatcher(rules)
        fun at(e: FareroEvent, t: Long) = m.onCaptureEvent(e, t).map { it.ruleId }
        val hits = at(ev("USER_RESTRICTION_REMOVED") { copy(restriction = "no_install_unknown_sources") }, 0) +
            at(ev("PACKAGE_INSTALLED") { copy(packageName = "com.example.helperapp") }, 240) +
            at(ev("APP_INVENTORY") { copy(change = "new", packageName = "com.example.helperapp", installerPackage = "com.google.android.packageinstaller", systemApp = false) }, 300) +
            at(ev("APP_INVENTORY") { copy(change = "changed", packageName = "com.example.helperapp", installerPackage = "com.google.android.packageinstaller", systemApp = false, accessibilityService = true, deviceAdmin = true) }, 540)
        assertTrue(hits.toString(), hits.containsAll(listOf("farero_seq_unknown_sources_then_install",
            "farero_seq_new_app_gets_accessibility", "farero_seq_new_app_gets_device_admin")))
        // From a store: no sequence.
        val store = SigmaMatcher(rules)
        val quiet = store.onCaptureEvent(ev("APP_INVENTORY") { copy(change = "new", packageName = "com.example.reader", installerPackage = "com.android.vending", systemApp = false) }, 0) +
            store.onCaptureEvent(ev("APP_INVENTORY") { copy(change = "changed", packageName = "com.example.reader", installerPackage = "com.android.vending", systemApp = false, accessibilityService = true) }, 60)
        assertFalse(quiet.toString(), quiet.any { it.ruleId.startsWith("farero_seq_") })
    }
}
