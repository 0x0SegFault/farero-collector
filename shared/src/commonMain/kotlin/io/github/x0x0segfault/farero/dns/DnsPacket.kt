// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.dns

/**
 * The packet work of the local DNS monitor: read a DNS query that an app sent into the VPN
 * (IPv4, UDP, port 53), and build the answer packet that goes back. Also reads the name and
 * the addresses of a DNS message.
 *
 * Formats: RFC 791 (IPv4), RFC 768 (UDP), RFC 1035 (DNS). IPv4 only: the monitor gives
 * Android one IPv4 DNS server, so all lookups arrive as IPv4.
 */
object DnsPacket {

    class Query(
        val srcIp: ByteArray,
        val dstIp: ByteArray,
        val srcPort: Int,
        val dstPort: Int,
        /** The DNS message (the UDP payload). */
        val dns: ByteArray,
        val name: String?,
        val type: Int?,
    )

    private const val UDP = 17
    private const val MAX_NAME = 255
    private const val MAX_JUMPS = 20

    /** A DNS query in an IPv4 UDP packet to port 53, or null. */
    fun parseQuery(p: ByteArray, len: Int = p.size): Query? {
        if (len < 28 || (p[0].toInt() ushr 4) != 4) return null
        val ihl = (p[0].toInt() and 0x0F) * 4
        if (ihl < 20 || len < ihl + 8 || u8(p, 9) != UDP) return null
        val fragment = u16(p, 6) and 0x3FFF // more-fragments bit or an offset
        if (fragment != 0) return null
        val total = minOf(u16(p, 2), len)
        val srcPort = u16(p, ihl)
        val dstPort = u16(p, ihl + 2)
        val udpLen = u16(p, ihl + 4)
        if (dstPort != 53 || udpLen < 8 || ihl + udpLen > total) return null
        val dns = p.copyOfRange(ihl + 8, ihl + udpLen)
        if (dns.size < 12) return null
        val (name, end) = readName(dns, 12) ?: (null to -1)
        val type = if (end > 0 && end + 2 <= dns.size) u16(dns, end) else null
        return Query(p.copyOfRange(12, 16), p.copyOfRange(16, 20), srcPort, dstPort, dns, name, type)
    }

    /** The IPv4 UDP packet that carries [dns] back to the app that sent [q]. */
    fun response(q: Query, dns: ByteArray): ByteArray {
        val total = 20 + 8 + dns.size
        val out = ByteArray(total)
        out[0] = 0x45
        put16(out, 2, total)
        out[8] = 64 // TTL
        out[9] = UDP.toByte()
        q.dstIp.copyInto(out, 12)
        q.srcIp.copyInto(out, 16)
        put16(out, 10, checksum(out, 0, 20))
        put16(out, 20, q.dstPort)
        put16(out, 22, q.srcPort)
        put16(out, 24, 8 + dns.size)
        // UDP checksum 0: "no checksum", allowed for IPv4.
        dns.copyInto(out, 28)
        return out
    }

    /** An answer "this name does not exist" (NXDOMAIN) for a query, to block a domain. */
    fun nxdomain(query: ByteArray): ByteArray {
        val qEnd = readName(query, 12)?.second?.plus(4) ?: 12
        val out = query.copyOfRange(0, minOf(qEnd, query.size))
        out[2] = ((out[2].toInt() and 0x01) or 0x80).toByte() // QR=1, keep RD
        out[3] = 0x83.toByte() // RA=1, RCODE=3
        put16(out, 4, if (qEnd > 12) 1 else 0)
        put16(out, 6, 0); put16(out, 8, 0); put16(out, 10, 0)
        return out
    }

    /** The IPv4 and IPv6 addresses in the answer section of a DNS response. */
    fun answers(dns: ByteArray): List<String> {
        if (dns.size < 12) return emptyList()
        val qd = u16(dns, 4)
        val an = u16(dns, 6)
        var p = 12
        repeat(qd) { p = readName(dns, p)?.second?.plus(4) ?: return emptyList() }
        val out = ArrayList<String>()
        repeat(minOf(an, 100)) {
            val end = readName(dns, p)?.second ?: return out
            if (end + 10 > dns.size) return out
            val type = u16(dns, end)
            val rdLen = u16(dns, end + 8)
            val rd = end + 10
            if (rd + rdLen > dns.size) return out
            when {
                type == 1 && rdLen == 4 -> out += (0 until 4).joinToString(".") { u8(dns, rd + it).toString() }
                type == 28 && rdLen == 16 -> out += ipv6(dns, rd)
            }
            p = rd + rdLen
        }
        return out
    }

    /** (name, offset after the name in the message), following compression pointers. */
    fun readName(b: ByteArray, start: Int): Pair<String, Int>? {
        val labels = ArrayList<String>()
        var p = start
        var end = -1
        var jumps = 0
        var length = 0
        while (true) {
            if (p >= b.size) return null
            val n = u8(b, p)
            when {
                n == 0 -> { if (end < 0) end = p + 1; break }
                n and 0xC0 == 0xC0 -> {
                    if (p + 1 >= b.size || ++jumps > MAX_JUMPS) return null
                    if (end < 0) end = p + 2
                    p = ((n and 0x3F) shl 8) or u8(b, p + 1)
                }
                n and 0xC0 != 0 -> return null
                else -> {
                    if (p + 1 + n > b.size) return null
                    length += n + 1
                    if (length > MAX_NAME) return null
                    labels += b.copyOfRange(p + 1, p + 1 + n).decodeToString().lowercase()
                    p += 1 + n
                }
            }
        }
        return labels.joinToString(".") to end
    }

    private fun ipv6(b: ByteArray, at: Int): String =
        (0 until 8).joinToString(":") { u16(b, at + 2 * it).toString(16) }

    private fun checksum(b: ByteArray, from: Int, len: Int): Int {
        var sum = 0L
        var i = from
        while (i < from + len - 1) { sum += u16(b, i); i += 2 }
        if (len % 2 == 1) sum += u8(b, from + len - 1) shl 8
        while (sum ushr 16 != 0L) sum = (sum and 0xFFFF) + (sum ushr 16)
        return (sum.inv() and 0xFFFF).toInt()
    }

    private fun u8(b: ByteArray, i: Int) = b[i].toInt() and 0xFF
    private fun u16(b: ByteArray, i: Int) = (u8(b, i) shl 8) or u8(b, i + 1)
    private fun put16(b: ByteArray, i: Int, v: Int) { b[i] = (v ushr 8).toByte(); b[i + 1] = v.toByte() }
}
