// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.hunt

import io.github.x0x0segfault.farero.match.IocPack
import io.github.x0x0segfault.farero.match.RuleSet
import io.github.x0x0segfault.farero.match.SigmaMatcher
import io.github.x0x0segfault.farero.model.FareroEvent
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** Reads a self-written Android backup (adb backup format, zlib, pax tar) with 4 messages. */
class AndroidBackupTest {
    private val file = File("src/test/resources/hunt/sms-example.ab")

    private fun events(): List<FareroEvent> {
        val out = ArrayList<FareroEvent>()
        file.inputStream().use { s -> AndroidBackup.readMessages(s) { out += SmsBackup.events(it, "sms_backup", out.size + 1L) } }
        return out
    }

    @Test fun readsTheLinksOfSmsAndMmsOnly() {
        assertTrue(AndroidBackup.isBackup(file.readBytes().copyOf(16)))
        val ev = events()
        assertEquals(
            listOf("parcel.c2.example.com", "www.example.org", "bank-check.example.net", "example.com"),
            ev.map { it.linkDomain },
        )
        assertEquals(listOf("received", "sent", "sent", "received"), ev.map { it.smsDirection })
    }

    @Test(expected = AndroidBackup.Encrypted::class)
    fun aBackupWithAPasswordIsRefused() {
        File("src/test/resources/hunt/sms-example-password.ab").inputStream().use { AndroidBackup.readMessages(it) {} }
    }

    @Test fun linkRulesFireOnListedDomainsAndSubdomains() {
        val json = Json { ignoreUnknownKeys = true }
        val rules = json.decodeFromString(RuleSet.serializer(), File("src/main/assets/farero-rules.json").readText())
        val pack = IocPack(lists = mapOf(
            "farero_stalkerware_domain" to IocPack.IocList("domain", mapOf("c2.example.com" to "ExampleSpy")),
            "farero_feed_domain" to IocPack.IocList("domain", mapOf("bank-check.example.net" to "My feed")),
        ))
        val flags = CaptureFindings.flags(SigmaMatcher(rules, pack), events())
        assertEquals(
            listOf("farero_sms_link_bad_domain" to "parcel.c2.example.com", "farero_sms_link_feed_domain" to "bank-check.example.net"),
            flags.map { it.ruleId to it.packageName },
        )
        val checked = CaptureFindings.checked(rules.rules, pack, emptyList(), events())
        assertTrue(checked.smsBackup)
        assertEquals(2, checked.applied)
    }
}
