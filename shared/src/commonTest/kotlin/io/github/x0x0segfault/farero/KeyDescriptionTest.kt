// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero

import io.github.x0x0segfault.farero.attest.KeyDescription
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertContentEquals

/** Builds DER by hand, so the test does not trust the reader it checks. */
internal object DerOut {
    fun len(n: Int): ByteArray = when {
        n < 0x80 -> byteArrayOf(n.toByte())
        n < 0x100 -> byteArrayOf(0x81.toByte(), n.toByte())
        else -> byteArrayOf(0x82.toByte(), (n shr 8).toByte(), n.toByte())
    }
    fun tlv(tag: ByteArray, v: ByteArray) = tag + len(v.size) + v
    fun seq(vararg c: ByteArray) = tlv(byteArrayOf(0x30), c.fold(ByteArray(0)) { a, b -> a + b })
    fun set(vararg c: ByteArray) = tlv(byteArrayOf(0x31), c.fold(ByteArray(0)) { a, b -> a + b })
    fun int(v: Long): ByteArray {
        var bytes = ByteArray(8) { (v shr (56 - 8 * it)).toByte() }
        while (bytes.size > 1 && ((bytes[0] == 0.toByte() && bytes[1] >= 0) || (bytes[0] == (-1).toByte() && bytes[1] < 0))) bytes = bytes.copyOfRange(1, bytes.size)
        return tlv(byteArrayOf(0x02), bytes)
    }
    fun enum(v: Long) = int(v).also { it[0] = 0x0A }
    fun oct(v: ByteArray) = tlv(byteArrayOf(0x04), v)
    fun bool(v: Boolean) = tlv(byteArrayOf(0x01), byteArrayOf(if (v) 0xFF.toByte() else 0))
    /** [n] EXPLICIT, high tag numbers too. */
    fun explicit(n: Int, inner: ByteArray): ByteArray {
        val tag = if (n < 31) byteArrayOf((0xA0 or n).toByte()) else {
            val parts = ArrayList<Byte>()
            var x = n
            parts.add(0, (x and 0x7F).toByte()); x = x shr 7
            while (x > 0) { parts.add(0, ((x and 0x7F) or 0x80).toByte()); x = x shr 7 }
            byteArrayOf(0xBF.toByte()) + parts.toByteArray()
        }
        return tlv(tag, inner)
    }

    fun keyDescription(
        challenge: ByteArray, boot: Long = 0, locked: Boolean = true, level: Long = 1,
        osPatch: Long = 202508, pkg: String = "com.example.app",
    ): ByteArray {
        val appId = seq(set(seq(oct(pkg.encodeToByteArray()), int(42))), set(oct(ByteArray(32) { 7 })))
        val sw = seq(explicit(709, oct(appId)))
        val hw = seq(
            explicit(1, set(int(2))), // purpose: sign, a field the reader skips
            explicit(704, seq(oct(ByteArray(32) { 1 }), bool(locked), enum(boot), oct(ByteArray(32) { 2 }))),
            explicit(705, int(150000)),
            explicit(706, int(osPatch)),
            explicit(718, int(20250805)),
            explicit(719, int(20250805)),
        )
        return seq(int(300), enum(level), int(300), enum(level), oct(challenge), oct(ByteArray(0)), sw, hw)
    }
}

class KeyDescriptionTest {

    @Test
    fun readsTheBootFieldsAndPatchLevels() {
        val r = KeyDescription.parse(DerOut.keyDescription("abc".encodeToByteArray()))
        assertEquals(300, r.version)
        assertEquals(KeyDescription.Level.TEE, r.level)
        assertContentEquals("abc".encodeToByteArray(), r.challenge)
        assertEquals(KeyDescription.Boot.VERIFIED, r.boot)
        assertEquals(true, r.locked)
        assertEquals(150000, r.osVersion)
        assertEquals("2025-08", r.patchText(r.osPatch))
        assertEquals(20250805, r.vendorPatch)
        assertEquals(listOf("com.example.app"), r.packages)
        assertContentEquals(ByteArray(32) { 1 }, r.bootKey)
    }

    @Test
    fun readsTheExtensionWrappedInAnOctetString() {
        val inner = DerOut.keyDescription(ByteArray(0), boot = 2, locked = false, level = 2)
        val r = KeyDescription.parse(DerOut.oct(inner))
        assertEquals(KeyDescription.Boot.UNVERIFIED, r.boot)
        assertEquals(false, r.locked)
        assertEquals(KeyDescription.Level.STRONGBOX, r.keyLevel)
    }

    @Test
    fun aSoftwareRecordHasNoRootOfTrust() {
        val r = KeyDescription.parse(DerOut.seq(DerOut.int(4), DerOut.enum(0), DerOut.int(4), DerOut.enum(0),
            DerOut.oct(ByteArray(1)), DerOut.oct(ByteArray(0)), DerOut.seq(), DerOut.seq()))
        assertEquals(KeyDescription.Level.SOFTWARE, r.level)
        assertNull(r.boot)
        assertNull(r.locked)
    }

    @Test
    fun brokenInputFailsCleanly() {
        val good = DerOut.keyDescription(ByteArray(4))
        assertFailsWith<IllegalArgumentException> { KeyDescription.parse(good.copyOf(good.size - 5)) }
        assertFailsWith<IllegalArgumentException> { KeyDescription.parse(DerOut.oct(ByteArray(3))) }
    }
}
