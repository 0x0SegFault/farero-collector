// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.hunt

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.util.zip.InflaterInputStream

/**
 * Reads an Android backup (`adb backup`, `backup.ab`, also inside an AndroidQF archive) as
 * a stream and gives the SMS and MMS files of the telephony provider, as MVT reads them.
 * Format: a text header (ANDROID BACKUP, version, compressed, encryption), then a tar
 * archive, zlib-compressed when the header says 1. Every other file is skipped unread.
 */
object AndroidBackup {
    const val MAGIC = "ANDROID BACKUP"

    /** The backup has a password. Make it again with no password. */
    class Encrypted : Exception("the backup has a password")

    private const val TELEPHONY = "apps/com.android.providers.telephony/d_f/"
    /** One SMS file is a few MB at most; stop a crafted file from filling the memory. */
    private const val MAX_FILE = 64L * 1024 * 1024

    fun isBackup(head: ByteArray): Boolean = head.size >= MAGIC.length && String(head, 0, MAGIC.length, Charsets.US_ASCII) == MAGIC

    /** Calls [onMessages] with the JSON text of each SMS or MMS file. Does not close [input]. */
    fun readMessages(input: InputStream, onMessages: (String) -> Unit) {
        val lines = List(4) { readLine(input) }
        if (lines[0] != MAGIC) throw CaptureReader.NotACapture()
        if (lines[3] != "none") throw Encrypted()
        val tar = if (lines[2] == "1") InflaterInputStream(input) else input
        var longName: String? = null
        val header = ByteArray(512)
        while (readFully(tar, header)) {
            if (header.all { it == 0.toByte() }) break
            val size = octal(header, 124, 12)
            val type = header[156].toInt().toChar()
            val name = longName ?: run {
                val n = text(header, 0, 100)
                val prefix = if (text(header, 257, 5) == "ustar") text(header, 345, 155) else ""
                if (prefix.isEmpty()) n else "$prefix/$n"
            }
            longName = null
            val padded = (size + 511) / 512 * 512
            when {
                // A pax header can hold the real (long) name of the next file.
                type == 'x' && size in 1..65536 -> {
                    val body = ByteArray(padded.toInt()).also { readFully(tar, it) }
                    longName = String(body, 0, size.toInt(), Charsets.UTF_8).lineSequence()
                        .mapNotNull { Regex("""^\d+ path=(.*)$""").find(it)?.groupValues?.get(1) }.firstOrNull()
                }
                type in "0\u0000" && name.startsWith(TELEPHONY) &&
                    (name.endsWith("_sms_backup") || name.endsWith("_mms_backup")) && size <= MAX_FILE -> {
                    val body = ByteArray(size.toInt()).also { readFully(tar, it) }
                    skip(tar, padded - size)
                    runCatching { inflate(body) }.getOrNull()?.let(onMessages)
                }
                else -> skip(tar, padded)
            }
        }
    }

    private fun inflate(data: ByteArray): String {
        val out = ByteArrayOutputStream()
        InflaterInputStream(data.inputStream()).use { z ->
            val buf = ByteArray(8192)
            while (true) {
                val n = z.read(buf)
                if (n < 0) break
                out.write(buf, 0, n)
                if (out.size() > MAX_FILE) error("too big")
            }
        }
        return out.toString(Charsets.UTF_8.name())
    }

    private fun readLine(input: InputStream): String {
        val sb = StringBuilder()
        while (sb.length < 64) {
            val c = input.read()
            if (c < 0 || c == '\n'.code) break
            sb.append(c.toChar())
        }
        return sb.toString()
    }

    private fun readFully(input: InputStream, buf: ByteArray): Boolean {
        var off = 0
        while (off < buf.size) {
            val n = input.read(buf, off, buf.size - off)
            if (n < 0) return false
            off += n
        }
        return true
    }

    private fun skip(input: InputStream, count: Long) {
        var left = count
        val buf = ByteArray(8192)
        while (left > 0) {
            val n = input.read(buf, 0, minOf(buf.size.toLong(), left).toInt())
            if (n < 0) return
            left -= n
        }
    }

    private fun text(b: ByteArray, from: Int, len: Int): String =
        String(b, from, len, Charsets.UTF_8).substringBefore('\u0000').trim()

    private fun octal(b: ByteArray, from: Int, len: Int): Long =
        text(b, from, len).trim().toLongOrNull(8) ?: 0L
}
