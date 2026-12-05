// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero

import io.github.x0x0segfault.farero.intel.IocType
import io.github.x0x0segfault.farero.intel.MispParser
import io.github.x0x0segfault.farero.intel.ParsedIocs
import io.github.x0x0segfault.farero.intel.PlainParser
import io.github.x0x0segfault.farero.intel.StixParser
import io.github.x0x0segfault.farero.match.IocIndex
import io.github.x0x0segfault.farero.match.IocPack
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class FeedParsersTest {

    // Shape of an MVT indicator file and of an OpenCTI export. Values are documentation
    // examples (RFC 2606 / RFC 5737), not real infrastructure.
    private val stix = """
    {"type":"bundle","id":"bundle--1","objects":[
      {"type":"malware","id":"malware--1","name":"ExampleSpy","is_family":true},
      {"type":"indicator","id":"indicator--1","pattern_type":"stix","pattern":"[domain-name:value = 'c2.example.com']"},
      {"type":"indicator","id":"indicator--2","pattern":"[app:id = 'com.example.spy'] OR [url:value = 'https://up.example.net/x?y=1']"},
      {"type":"indicator","id":"indicator--3","pattern":"[ipv4-addr:value = '192.0.2.10/32']"},
      {"type":"indicator","id":"indicator--4","pattern":"[file:hashes.'SHA-256' = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa']"},
      {"type":"indicator","id":"indicator--5","pattern":"[x509-certificate:hashes.'SHA-1' = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb']","name":"Signer"},
      {"type":"indicator","id":"indicator--6","pattern":"[ipv4-addr:value = '198.51.100.0/24']"},
      {"type":"indicator","id":"indicator--7","pattern":"[domain-name:value = 'a.example' AND ipv4-addr:value = '192.0.2.1']"},
      {"type":"indicator","id":"indicator--8","revoked":true,"pattern":"[domain-name:value = 'old.example']"},
      {"type":"indicator","id":"indicator--9","valid_until":"2020-01-01T00:00:00Z","pattern":"[domain-name:value = 'expired.example']"},
      {"type":"indicator","id":"indicator--10","pattern_type":"yara","pattern":"rule x {}"},
      {"type":"relationship","id":"r1","relationship_type":"indicates","source_ref":"indicator--1","target_ref":"malware--1"},
      {"type":"relationship","id":"r2","relationship_type":"indicates","source_ref":"indicator--2","target_ref":"malware--1"}
    ]}""".trimIndent()

    @Test fun stixPatternsBecomeTypedIocs() {
        val p = StixParser.parse(stix, nowIso = "2026-12-05T00:00:00Z")
        assertEquals(mapOf("c2.example.com" to "ExampleSpy", "up.example.net" to "ExampleSpy"), p.values[IocType.DOMAIN]?.toMap())
        assertEquals(mapOf("com.example.spy" to "ExampleSpy"), p.values[IocType.PACKAGE]?.toMap())
        assertEquals(setOf("192.0.2.10"), p.values[IocType.IP]?.keys?.toSet())
        assertEquals("A".repeat(64), p.values[IocType.APK_SHA256]?.keys?.single())
        assertEquals("Signer", p.values[IocType.CERT_SHA1]?.values?.single())
        // the /24 range, the AND pattern and the YARA pattern are skipped; revoked/expired dropped
        assertEquals(3, p.skipped)
        assertNull(p.values[IocType.DOMAIN]?.get("old.example"))
        assertNull(p.values[IocType.DOMAIN]?.get("expired.example"))
    }

    @Test fun taxiiEnvelopeObjectsParseToo() {
        val envelope = """{"more":false,"objects":[{"type":"indicator","id":"i","name":"X","pattern":"[domain-name:value = 'Bad.Example.ORG.']"}]}"""
        assertEquals(mapOf("bad.example.org" to "X"), StixParser.parse(envelope).values[IocType.DOMAIN]?.toMap())
    }

    private val mispEvent = """
    {"Event":{"info":"Campaign against journalists","Tag":[{"name":"tlp:clear"},{"name":"misp-galaxy:malpedia=\"ExampleSpy\""}],
      "Attribute":[
        {"type":"domain","value":"c2.example.com","to_ids":true},
        {"type":"ip-dst|port","value":"192.0.2.5|443","to_ids":"1"},
        {"type":"url","value":"hxxps://drop.example.net/a","to_ids":true},
        {"type":"domain","value":"benign.example","to_ids":false},
        {"type":"email-src","value":"x@example.com","to_ids":true},
        {"type":"domain","value":"gone.example","to_ids":true,"deleted":true}
      ],
      "Object":[{"name":"android-app","Attribute":[
        {"object_relation":"appid","type":"text","value":"com.example.spy","to_ids":true},
        {"object_relation":"certificate","type":"x509-fingerprint-sha1","value":"bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb","to_ids":true}
      ]}]}}""".trimIndent()

    @Test fun mispEventWithGalaxyLabel() {
        val p = MispParser.parse(mispEvent)
        assertEquals(mapOf("c2.example.com" to "ExampleSpy", "drop.example.net" to "ExampleSpy"), p.values[IocType.DOMAIN]?.toMap())
        assertEquals(setOf("192.0.2.5"), p.values[IocType.IP]?.keys?.toSet())
        assertEquals(setOf("com.example.spy"), p.values[IocType.PACKAGE]?.keys?.toSet())
        assertEquals(setOf("B".repeat(40)), p.values[IocType.CERT_SHA1]?.keys?.toSet())
        assertEquals(1, p.skipped, "the e-mail address is not a phone IOC")
    }

    @Test fun mispRestSearchAttributes() {
        val rest = """{"response":{"Attribute":[{"type":"hostname","value":"h.example.org","to_ids":true,"Event":{"info":"Op X"}}]}}"""
        assertEquals(mapOf("h.example.org" to "Op X"), MispParser.parse(rest).values[IocType.DOMAIN]?.toMap())
    }

    @Test fun plainListsHostsFileAndCsv() {
        val text = "# comment\n0.0.0.0 ads.example.com\nhttps://x.example.org/path\nspy.example.net,ExampleSpy\nnot a domain\n"
        val p = PlainParser.parse(text, IocType.DOMAIN, defaultLabel = "My list")
        assertEquals(
            mapOf("ads.example.com" to "My list", "x.example.org" to "My list", "spy.example.net" to "ExampleSpy"),
            p.values[IocType.DOMAIN]?.toMap(),
        )
        assertEquals(1, p.skipped)
    }

    @Test fun feedPackMergesWithBuiltInAndNamesTheSource() {
        val builtIn = IocPack(lists = mapOf("farero_stalkerware_domain" to IocPack.IocList("domain", mapOf("thetruthspy.com" to "TheTruthSpy"))))
        val feed = MispParser.parse(mispEvent).toPack("Newsroom MISP")
        val index = IocIndex(builtIn.merge(feed))
        assertEquals("ExampleSpy (Newsroom MISP)", index.match("farero_feed_domain", "api.c2.example.com", "domain"))
        assertEquals("TheTruthSpy", index.matchType("domain", "x.thetruthspy.com", "domain"))
        assertEquals("ExampleSpy (Newsroom MISP)", index.matchType("package", "com.example.spy"))
    }

    @Test fun capLimitsHugeFeeds() {
        val p = ParsedIocs()
        repeat(50) { p.add(IocType.DOMAIN, "d$it.example.com", "") }
        p.cap(10)
        assertEquals(10, p.size)
        assertTrue(p.skipped >= 40)
    }
}
