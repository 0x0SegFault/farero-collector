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
import java.io.Reader
import java.util.zip.ZipInputStream

/**
 * Reads a bug report (.zip or .txt), an AndroidQF archive (.zip, with its intrusion_logs/
 * folder if there is one) or an Android 16 intrusion log that the user shared or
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

    /** What the check does now, for the progress bar. [done] and [total] are bytes or events. */
    data class Progress(val step: Step, val done: Long = 0, val total: Long = 0, val detail: String? = null)

    enum class Step { OPEN, READ, PARSE, RULES }

    /** Counts the bytes read, and reports them at most once per [STEP_BYTES]. */
    private class Counting(input: InputStream, private val report: (Long) -> Unit) : java.io.FilterInputStream(input) {
        private var n = 0L
        private var last = 0L
        private fun add(k: Long) {
            if (k <= 0) return
            n += k
            if (n - last >= STEP_BYTES) { last = n; report(n) }
        }
        override fun read(): Int = super.read().also { if (it >= 0) add(1) }
        override fun read(b: ByteArray, off: Int, len: Int): Int = super.read(b, off, len).also { add(it.toLong()) }
        override fun skip(k: Long): Long = super.skip(k).also { add(it) }
    }

    private const val STEP_BYTES = 1L shl 20

    class NotACapture : Exception("not a bug report or an AndroidQF archive")

    /** A file next to the bug report (the short .txt summary): it has no app list. */
    class NoAppList : Exception("no app list: pick the .zip bug report")

    /** A bug report text is about 50 to 300 MB. Stop reading after this many characters. */
    private const val MAX_CHARS = 1_500_000_000L

    const val INTRUSION = "intrusion_log"
    const val SMS = SmsBackup.SOURCE

    /** An Android backup with no SMS link (or no SMS at all). */
    class NoLinks : Exception("no link in the SMS of this backup")
    private const val INTRUSION_FILE = "intrusion.txt"

    /** True when the zip [entry] starts like an intrusion log file. */
    private fun intrusionEntry(stream: InputStream, entry: String): Boolean = ZipInputStream(stream).use { z ->
        generateSequence { z.nextEntry }.firstOrNull { it.name == entry } ?: return@use false
        CaptureParser.isIntrusionLog(z.bufferedReader().let { r -> generateSequence { r.readLine() }.take(5).toList() })
    }

    /** True for a file in the intrusion_logs/ folder of an AndroidQF archive. */
    internal fun isIntrusionEntry(name: String): Boolean {
        val n = name.replace('\\', '/')
        return n.endsWith(".txt") && (n.startsWith("intrusion_logs/") || "/intrusion_logs/" in n)
    }

    fun read(context: Context, uri: Uri, progress: (Progress) -> Unit = {}): Result {
        val parser = CaptureParser(context.assets.open("farero-parsers.json").bufferedReader().use { it.readText() })
        val resolver = context.contentResolver
        val size = runCatching {
            resolver.query(uri, arrayOf(android.provider.OpenableColumns.SIZE), null, null, null)?.use { c ->
                if (c.moveToFirst() && !c.isNull(0)) c.getLong(0) else 0L
            }
        }.getOrNull() ?: 0L
        var step = Step.OPEN
        var detail: String? = null
        fun open(): InputStream = BufferedInputStream(Counting(resolver.openInputStream(uri) ?: throw NotACapture()) { n ->
            progress(Progress(step, n, size, detail))
        })
        progress(Progress(Step.OPEN, 0, size))

        val head = open().use { s -> ByteArray(16).let { b -> b.copyOf(maxOf(0, s.read(b))) } }
        // An Android backup (adb backup or AndroidQF backup.ab): only the links of its SMS.
        if (AndroidBackup.isBackup(head)) {
            val events = ArrayList<FareroEvent>()
            step = Step.READ
            open().use { s -> AndroidBackup.readMessages(s) { events += SmsBackup.events(it, SMS, firstId = events.size + 1L) } }
            if (events.isEmpty()) throw NoLinks()
            return result(context, SMS, events, progress)
        }
        val isZip = head.size >= 2 && head[0] == 'P'.code.toByte() && head[1] == 'K'.code.toByte()
        val format: String
        val files = HashMap<String, CaptureParser.FileData>()
        val intrusionFiles = HashMap<String, CaptureParser.FileData>()
        val smsEvents = ArrayList<FareroEvent>()
        val firstLines = if (isZip) emptyList() else open().bufferedReader().use { r -> generateSequence { r.readLine() }.take(5).toList() }
        step = Step.READ
        if (!isZip && CaptureParser.isIntrusionLog(firstLines)) {
            // One file of the Android 16 intrusion log.
            format = INTRUSION
            val need = parser.needFor(parser.needs(format), INTRUSION_FILE) ?: throw NotACapture()
            open().bufferedReader().use { files[INTRUSION_FILE] = parser.collect(limited(boundedLines(it)), need) }
        } else if (!isZip) {
            format = "bugreport"
            val need = parser.needs(format).getValue(CaptureParser.MAIN)
            open().bufferedReader().use { files[CaptureParser.MAIN] = parser.collect(limited(boundedLines(it)), need) }
            if (files[CaptureParser.MAIN]?.head?.none { it.startsWith("== dumpstate") } == true) throw NotACapture()
        } else {
            val names = ArrayList<String>()
            var mainEntryText: String? = null
            step = Step.OPEN
            ZipInputStream(open()).use { z ->
                generateSequence { z.nextEntry }.forEach { e ->
                    names.add(e.name)
                    if (e.name == "main_entry.txt") mainEntryText = z.readBytes().decodeToString()
                }
            }
            format = CaptureParser.formatOf(names) ?: if (names.any { it.endsWith(".txt") && intrusionEntry(open(), it) }) INTRUSION else throw NotACapture()
            val needs = parser.needs(format)
            // Entry name -> the file name the parsers use.
            val wanted: Map<String, String> = if (format == "bugreport") {
                val main = CaptureParser.mainEntry(names, mainEntryText) ?: throw NotACapture()
                // The main text, and the other entries a parser names (crash files).
                names.filter { it != main && parser.needFor(needs, it) != null }.associateWith { it } + (main to CaptureParser.MAIN)
            } else if (format == INTRUSION) {
                names.filter { !it.endsWith("/") && parser.needFor(needs, it) != null }.associateWith { it }
            } else {
                names.filter { it.substringAfterLast('/') in needs }.associateWith { it.substringAfterLast('/') }
            }
            // AndroidQF keeps the Android 16 intrusion log, if the phone has one, in intrusion_logs/.
            val intrusionNeeds = parser.needs(INTRUSION)
            val intrusionWanted = if (format == "androidqf") names.filter { isIntrusionEntry(it) && parser.needFor(intrusionNeeds, it) != null }.toSet() else emptySet()
            step = Step.READ
            ZipInputStream(open()).use { z ->
                generateSequence { z.nextEntry }.forEach { e ->
                    detail = e.name.substringAfterLast('/')
                    // AndroidQF with "backup: SMS only" keeps an Android backup: read its SMS links.
                    if (format == "androidqf" && e.name.substringAfterLast('/') == "backup.ab") {
                        runCatching { AndroidBackup.readMessages(z) { smsEvents += SmsBackup.events(it, format, firstId = 1_000_000L + smsEvents.size) } }
                        return@forEach
                    }
                    if (e.name in intrusionWanted) {
                        intrusionFiles[e.name] = parser.collect(limited(boundedLines(z.bufferedReader())), parser.needFor(intrusionNeeds, e.name)!!)
                        return@forEach
                    }
                    val file = wanted[e.name] ?: return@forEach
                    // Do not close the reader: that would close the zip stream.
                    val lines = boundedLines(z.bufferedReader())
                    files[file] = parser.collect(limited(lines), parser.needFor(needs, file) ?: return@forEach)
                }
            }
        }
        progress(Progress(Step.PARSE, size, size))
        val parsed = parser.parse(format, files, deviceId = format, fallbackZone = TimeZone.currentSystemDefault()) +
            if (intrusionFiles.isEmpty()) emptyList() else parser.parse(INTRUSION, intrusionFiles, deviceId = format, fallbackZone = TimeZone.currentSystemDefault())
        // Which exploited bugs the phone lacks the fix of, and crashes in those parts of Android.
        val events = runCatching { vulns(context).enrich(parsed) }.getOrDefault(parsed) + smsEvents
        // Never show "nothing found" for a file that held nothing to check.
        if (format == INTRUSION && events.isEmpty()) throw NotACapture()
        if (format != INTRUSION && events.none { it.tag == "APP_INVENTORY" }) throw NoAppList()
        return result(context, format, events, progress)
    }

    /** Runs the rules and indicators of today on the [events] of a check. */
    fun result(context: Context, format: String, events: List<FareroEvent>, progress: (Progress) -> Unit = {}): Result {
        val feeds = runCatching { FeedStore(EventStore.get(context)).all().filter { it.enabled }.map { it.name } }.getOrDefault(emptyList())
        val checked = CaptureFindings.checked(Rules.load(context).rules, Rules.iocs(context), feeds, events)
        progress(Progress(Step.RULES, 0, events.size.toLong(), "${checked.rules} · ${checked.indicators}"))
        val flags = CaptureFindings.flags(Rules.matcher(context), events) { n, total ->
            progress(Progress(Step.RULES, n.toLong(), total.toLong(), "${checked.rules} · ${checked.indicators}"))
        }
        return Result(format, events, CaptureFindings.summarize(format, events, flags, context.packageName, checked))
    }

    fun vulns(context: Context): VulnContext =
        VulnContext(context.assets.open("farero-vulns.json").bufferedReader().use { it.readText() })

    /** Longer lines are cut here: a crafted file with one huge line cannot fill the memory. */
    private const val MAX_LINE = 256 * 1024

    /** Like lineSequence(), but each line keeps at most [MAX_LINE] characters. */
    internal fun boundedLines(reader: Reader): Sequence<String> = sequence {
        val line = StringBuilder()
        val buf = CharArray(8192)
        while (true) {
            val n = reader.read(buf)
            if (n < 0) break
            for (i in 0 until n) {
                when (val c = buf[i]) {
                    '\n' -> { yield(line.toString()); line.setLength(0) }
                    '\r' -> Unit
                    else -> if (line.length < MAX_LINE) line.append(c)
                }
            }
        }
        if (line.isNotEmpty()) yield(line.toString())
    }

    private fun limited(lines: Sequence<String>): Sequence<String> {
        var chars = 0L
        return lines.takeWhile { chars += it.length + 1; chars < MAX_CHARS }
    }
}
