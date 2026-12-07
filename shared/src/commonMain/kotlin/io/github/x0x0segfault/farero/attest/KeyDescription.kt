// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.attest

/**
 * Reads the Android key attestation record (the KeyDescription extension, OID
 * 1.3.6.1.4.1.11129.2.1.17) of the first certificate in an attestation chain.
 *
 * The secure hardware of the phone writes this record. When the chain ends at a Google root,
 * the record tells the truth about the boot of the phone even if Android itself is hacked:
 * verified boot state, bootloader lock, the key of the system that booted and the patch levels.
 *
 * Format: https://source.android.com/docs/security/features/keystore/attestation
 * Only the fields Farero shows are read. Unknown fields are skipped.
 */
object KeyDescription {

    const val OID = "1.3.6.1.4.1.11129.2.1.17"

    enum class Level { SOFTWARE, TEE, STRONGBOX, UNKNOWN }
    enum class Boot { VERIFIED, SELF_SIGNED, UNVERIFIED, FAILED, UNKNOWN }

    data class Record(
        val version: Int,
        val level: Level,
        val keyLevel: Level,
        val challenge: ByteArray,
        /** Null when the record has no root of trust (software keys). */
        val boot: Boot?,
        val locked: Boolean?,
        val bootKey: ByteArray?,
        val bootHash: ByteArray?,
        /** For example 150000 for Android 15. */
        val osVersion: Int?,
        /** YYYYMM. */
        val osPatch: Int?,
        /** YYYYMMDD (some phones give YYYYMM). */
        val vendorPatch: Int?,
        val bootPatch: Int?,
        val packages: List<String>,
    ) {
        /** The patch level as YYYY-MM, or null. */
        fun patchText(v: Int?): String? = v?.toString()?.let { if (it.length >= 6) it.substring(0, 4) + "-" + it.substring(4, 6) else null }
    }

    private const val TAG_ROOT_OF_TRUST = 704
    private const val TAG_OS_VERSION = 705
    private const val TAG_OS_PATCH = 706
    private const val TAG_APP_ID = 709
    private const val TAG_VENDOR_PATCH = 718
    private const val TAG_BOOT_PATCH = 719

    /**
     * [ext] is the extension value: either the bare KeyDescription SEQUENCE or the OCTET STRING
     * that wraps it (as X509Certificate.getExtensionValue gives it).
     */
    fun parse(raw: ByteArray): Record {
        var ext = raw
        var top = Der.read(ext, 0)
        if (top.tag == Der.OCTET_STRING) {
            ext = top.value(ext)
            top = Der.read(ext, 0)
        }
        require(top.tag == Der.SEQUENCE) { "not a key description" }
        val f = Der.children(ext, top)
        require(f.size >= 8) { "key description too short" }
        val sw = authList(ext, f[6])
        val hw = authList(ext, f[7])
        fun pick(tag: Int) = hw[tag] ?: sw[tag]
        val rot = pick(TAG_ROOT_OF_TRUST)?.let { Der.children(ext, it) }
        return Record(
            version = Der.int(ext, f[0]).toInt(),
            level = level(Der.int(ext, f[1])),
            keyLevel = level(Der.int(ext, f[3])),
            challenge = f[4].value(ext),
            boot = rot?.getOrNull(2)?.let { boot(Der.int(ext, it)) },
            locked = rot?.getOrNull(1)?.let { it.value(ext).firstOrNull()?.let { b -> b.toInt() != 0 } },
            bootKey = rot?.getOrNull(0)?.value(ext),
            bootHash = rot?.getOrNull(3)?.value(ext),
            osVersion = pick(TAG_OS_VERSION)?.let { Der.int(ext, it).toInt() },
            osPatch = pick(TAG_OS_PATCH)?.let { Der.int(ext, it).toInt() },
            vendorPatch = pick(TAG_VENDOR_PATCH)?.let { Der.int(ext, it).toInt() },
            bootPatch = pick(TAG_BOOT_PATCH)?.let { Der.int(ext, it).toInt() },
            packages = (sw[TAG_APP_ID] ?: hw[TAG_APP_ID])?.let { packages(it.value(ext)) }.orEmpty(),
        )
    }

    /** Tag number -> the TLV inside the explicit tag. */
    private fun authList(b: ByteArray, list: Der.Tlv): Map<Int, Der.Tlv> =
        Der.children(b, list).filter { it.tag and Der.CONTEXT != 0 }.associate { Der.tagNumber(it.tag) to Der.read(b, it.start) }

    private fun packages(b: ByteArray): List<String> = runCatching {
        val top = Der.read(b, 0)
        val set = Der.children(b, top).firstOrNull() ?: return emptyList()
        Der.children(b, set).mapNotNull { info -> Der.children(b, info).firstOrNull()?.value(b)?.decodeToString() }
    }.getOrDefault(emptyList())

    private fun level(v: Long) = when (v) { 0L -> Level.SOFTWARE; 1L -> Level.TEE; 2L -> Level.STRONGBOX; else -> Level.UNKNOWN }
    private fun boot(v: Long) = when (v) { 0L -> Boot.VERIFIED; 1L -> Boot.SELF_SIGNED; 2L -> Boot.UNVERIFIED; 3L -> Boot.FAILED; else -> Boot.UNKNOWN }
}

/** A small DER reader: enough for the attestation record. Tags keep their class bits. */
internal object Der {
    const val SEQUENCE = 0x30
    const val OCTET_STRING = 0x04
    const val CONTEXT = 0x80

    /**
     * One element. [tag] is the first tag byte for low tag numbers, or the class bits plus
     * (number shl 8) for high tag numbers. [start] is where the value starts.
     */
    data class Tlv(val tag: Int, val start: Int, val length: Int, val end: Int) {
        fun value(b: ByteArray): ByteArray = b.copyOfRange(start, start + length)
    }

    fun tagNumber(tag: Int): Int = if (tag and 0x1F == 0x1F) tag ushr 8 else tag and 0x1F

    fun read(b: ByteArray, at: Int): Tlv {
        var i = at
        fun next(): Int {
            require(i < b.size) { "element runs past the end" }
            return b[i++].toInt() and 0xFF
        }
        val first = next()
        var tag = first
        if (first and 0x1F == 0x1F) {
            var n = 0
            do {
                val x = next()
                n = (n shl 7) or (x and 0x7F)
                require(n < 1 shl 20) { "tag too big" }
            } while (x and 0x80 != 0)
            tag = (first and 0xE0) or 0x1F or (n shl 8)
        }
        var len = next()
        if (len and 0x80 != 0) {
            val n = len and 0x7F
            require(n in 1..3) { "bad length" }
            len = 0
            repeat(n) { len = (len shl 8) or next() }
        }
        require(i + len <= b.size) { "element runs past the end" }
        return Tlv(tag, i, len, i + len)
    }

    fun children(b: ByteArray, t: Tlv): List<Tlv> {
        val out = ArrayList<Tlv>()
        var i = t.start
        while (i < t.end) {
            val c = read(b, i)
            require(c.end <= t.end) { "child runs past its parent" }
            out += c
            i = c.end
        }
        return out
    }

    fun int(b: ByteArray, t: Tlv): Long {
        require(t.length in 1..8) { "integer size" }
        var v = b[t.start].toLong() // sign
        for (k in 1 until t.length) v = (v shl 8) or (b[t.start + k].toLong() and 0xFF)
        return v
    }
}
