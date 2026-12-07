// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero

import io.github.x0x0segfault.farero.dns.DnsPacket
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertContentEquals

class DnsPacketTest {

    private fun name(n: String): ByteArray =
        n.split(".").fold(ByteArray(0)) { a, l -> a + byteArrayOf(l.length.toByte()) + l.encodeToByteArray() } + byteArrayOf(0)

    private fun query(host: String, id: Int = 0x1234): ByteArray =
        byteArrayOf((id shr 8).toByte(), id.toByte(), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0) + name(host) + byteArrayOf(0, 1, 0, 1)

    private fun ipv4Udp(dns: ByteArray, srcPort: Int = 40000, dstPort: Int = 53): ByteArray {
        val total = 28 + dns.size
        val p = ByteArray(total)
        p[0] = 0x45; p[2] = (total shr 8).toByte(); p[3] = total.toByte(); p[8] = 64; p[9] = 17
        byteArrayOf(10, 111, 222.toByte(), 2).copyInto(p, 12)
        byteArrayOf(10, 111, 222.toByte(), 1).copyInto(p, 16)
        p[20] = (srcPort shr 8).toByte(); p[21] = srcPort.toByte(); p[22] = (dstPort shr 8).toByte(); p[23] = dstPort.toByte()
        p[24] = ((8 + dns.size) shr 8).toByte(); p[25] = (8 + dns.size).toByte()
        dns.copyInto(p, 28)
        return p
    }

    @Test
    fun readsAQuery() {
        val q = DnsPacket.parseQuery(ipv4Udp(query("C2.Example.COM")))!!
        assertEquals("c2.example.com", q.name)
        assertEquals(1, q.type)
        assertEquals(40000, q.srcPort)
    }

    @Test
    fun ignoresOtherPackets() {
        assertNull(DnsPacket.parseQuery(ipv4Udp(query("a.example"), dstPort = 443)))
        assertNull(DnsPacket.parseQuery(ByteArray(10)))
        val v6 = ipv4Udp(query("a.example")).also { it[0] = 0x60 }
        assertNull(DnsPacket.parseQuery(v6))
    }

    @Test
    fun responseGoesBackToTheApp() {
        val q = DnsPacket.parseQuery(ipv4Udp(query("a.example")))!!
        val r = DnsPacket.response(q, byteArrayOf(1, 2, 3))
        val back = (r[22].toInt() and 0xFF shl 8) or (r[23].toInt() and 0xFF)
        assertEquals(40000, back)
        assertContentEquals(byteArrayOf(10, 111, 222.toByte(), 2), r.copyOfRange(16, 20))
        // A valid IPv4 header sums to 0xFFFF.
        var sum = 0
        for (i in 0 until 20 step 2) sum += ((r[i].toInt() and 0xFF) shl 8) or (r[i + 1].toInt() and 0xFF)
        while (sum ushr 16 != 0) sum = (sum and 0xFFFF) + (sum ushr 16)
        assertEquals(0xFFFF, sum)
    }

    @Test
    fun readsAnswersWithCompression() {
        val q = query("a.example")
        val answerA = byteArrayOf(0xC0.toByte(), 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192.toByte(), 0, 2, 7)
        val answerAAAA = byteArrayOf(0xC0.toByte(), 12, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16) +
            byteArrayOf(0x20, 0x01, 0x0d, 0xb8.toByte()) + ByteArray(11) + byteArrayOf(1)
        val resp = q.copyOf().also { it[2] = 0x81.toByte(); it[3] = 0x80.toByte(); it[7] = 2 } + answerA + answerAAAA
        assertEquals(listOf("192.0.2.7", "2001:db8:0:0:0:0:0:1"), DnsPacket.answers(resp))
    }

    @Test
    fun nxdomainKeepsTheQuestion() {
        val q = query("blocked.example", id = 0xBEEF)
        val r = DnsPacket.nxdomain(q)
        assertEquals(0xBE.toByte(), r[0]); assertEquals(0xEF.toByte(), r[1])
        assertEquals(3, r[3].toInt() and 0x0F)
        assertEquals("blocked.example", DnsPacket.readName(r, 12)?.first)
        assertEquals(q.size, r.size)
    }

    @Test
    fun pointerLoopsStop() {
        val loop = ByteArray(12) + byteArrayOf(0xC0.toByte(), 12)
        assertNull(DnsPacket.readName(loop, 12))
    }
}
