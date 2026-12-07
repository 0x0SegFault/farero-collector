// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero

import io.github.x0x0segfault.farero.hunt.SmsBackup
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class SmsBackupTest {
    @Test fun findsHttpWwwAndBareLinks() {
        assertEquals(
            listOf("https://parcel.c2.example.com/track?id=1", "www.Example.org/p/2", "bank-check.example.net/login"),
            SmsBackup.links("Parcel: https://parcel.c2.example.com/track?id=1. Photo www.Example.org/p/2 and bank-check.example.net/login!"),
        )
        // No path: not taken (too many false links such as "e.g." or a file name).
        assertEquals(emptyList(), SmsBackup.links("See you at 6, e.g. at example.com"))
    }

    @Test fun domainIsTheLowerCaseHost() {
        assertEquals("www.example.org", SmsBackup.domainOf("www.Example.org/p/2"))
        assertEquals("c2.example.com", SmsBackup.domainOf("https://user@C2.example.com.:8443/a"))
        assertNull(SmsBackup.domainOf("https://localhost/x"))
    }

    @Test fun eventsKeepOnlyLinksTimeAndDirection() {
        val json = """[{"address":"+15555550100","body":"Go https://c2.example.com/a","date":"1767348000000","type":"1"},
            {"address":"+15555550101","body":"no link","date":"1767348060000","type":"2"},
            {"mms_body":"see www.example.org/x","date":"1767348120000","type":"2"}]"""
        val ev = SmsBackup.events(json, "sms_backup")
        assertEquals(2, ev.size)
        assertEquals("SMS_LINK", ev[0].tag)
        assertEquals("c2.example.com", ev[0].linkDomain)
        assertEquals("received", ev[0].smsDirection)
        assertEquals("2026-01-02T10:00:00Z", ev[0].timestamp)
        assertEquals("sent", ev[1].smsDirection)
        // The number and the text are not in the event.
        val all = ev.toString()
        assertEquals(false, "+1555" in all || "Go https" in all)
    }
}
