// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.hunt

import android.content.Context
import android.net.Uri
import io.github.x0x0segfault.farero.intel.FeedStore
import io.github.x0x0segfault.farero.match.Rules
import io.github.x0x0segfault.farero.store.EventStore
import io.github.x0x0segfault.farero.model.FareroEvent
import kotlinx.datetime.TimeZone
import java.io.BufferedInputStream
import java.io.InputStream
import java.util.zip.ZipInputStream

/**
 * Reads a bug report (.zip or .txt) or an AndroidQF archive (.zip) that the user shared or
 * picked, on the phone, and runs the parsers, rules and indicators on it. Nothing is sent
 * anywhere and the file is not copied: it is read as a stream, twice for a zip (once for the
 * entry names, once for the content), and only the sections the parsers need are kept.
 */
object CaptureReader {

    class Result(
        val format: String,
        val events: List<FareroEvent>,
        val summary: CaptureFindings.Summary,
    )

    class NotACapture : Exception("not a bug report or an AndroidQF archive")

    /** A file next to the bug report (the short .txt summary): it has no app list. */
    class NoAppList : Exception("no app list: pick the .zip bug report")

    /** A bug report text is about 50 to 300 MB. Stop reading after this many characters. */
    private const val MAX_CHARS = 1_500_000_000L

    fun read(context: Context, uri: Uri): Result {
        val parser = CaptureParser(context.assets.open("farero-parsers.json").bufferedReader().use { it.readText() })
        val resolver = context.contentResolver
        fun open(): InputStream = BufferedInputStream(resolver.openInputStream(uri) ?: throw NotACapture())

        val isZip = open().use { s -> val b = ByteArray(2); s.read(b) == 2 && b[0] == 'P'.code.toByte() && b[1] == 'K'.code.toByte() }
        val format: String
        val files = HashMap<String, CaptureParser.FileData>()
        if (!isZip) {
            format = "bugreport"
            val need = parser.needs(format).getValue(CaptureParser.MAIN)
            open().bufferedReader().use { files[CaptureParser.MAIN] = parser.collect(limited(it.lineSequence()), need) }
            if (files[CaptureParser.MAIN]?.head?.none { it.startsWith("== dumpstate") } == true) throw NotACapture()
        } else {
            val names = ArrayList<String>()
            var mainEntryText: String? = null
            ZipInputStream(open()).use { z ->
                generateSequence { z.nextEntry }.forEach { e ->
                    names.add(e.name)
                    if (e.name == "main_entry.txt") mainEntryText = z.readBytes().decodeToString()
                }
            }
            format = CaptureParser.formatOf(names) ?: throw NotACapture()
            val needs = parser.needs(format)
            // Entry name -> the file name the parsers use.
            val wanted: Map<String, String> = if (format == "bugreport") {
                val main = CaptureParser.mainEntry(names, mainEntryText) ?: throw NotACapture()
                // The main text, and the other entries a parser names (crash files).
                names.filter { it != main && parser.needFor(needs, it) != null }.associateWith { it } + (main to CaptureParser.MAIN)
            } else {
                names.filter { it.substringAfterLast('/') in needs }.associateWith { it.substringAfterLast('/') }
            }
            ZipInputStream(open()).use { z ->
                generateSequence { z.nextEntry }.forEach { e ->
                    val file = wanted[e.name] ?: return@forEach
                    // Do not close the reader: that would close the zip stream.
                    val lines = z.bufferedReader().lineSequence()
                    files[file] = parser.collect(limited(lines), parser.needFor(needs, file) ?: return@forEach)
                }
            }
        }
        val events = parser.parse(format, files, deviceId = format, fallbackZone = TimeZone.currentSystemDefault())
        // Never show "nothing found" for a file that held nothing to check.
        if (events.none { it.tag == "APP_INVENTORY" }) throw NoAppList()
        val feeds = runCatching { FeedStore(EventStore.get(context)).all().filter { it.enabled }.map { it.name } }.getOrDefault(emptyList())
        val checked = CaptureFindings.checked(Rules.load(context).rules, Rules.iocs(context), feeds, events)
        val matcher = Rules.matcher(context)
        val flags = events.flatMap { e ->
            matcher.onEvent(e, 0).map { h ->
                CaptureFindings.Flag(h.ruleId, h.level, h.detail, e.packageName, e.timestamp, e.tag)
            }
        }
        return Result(format, events, CaptureFindings.summarize(format, events, flags, context.packageName, checked))
    }

    private fun limited(lines: Sequence<String>): Sequence<String> {
        var chars = 0L
        return lines.takeWhile { chars += it.length + 1; chars < MAX_CHARS }
    }
}
