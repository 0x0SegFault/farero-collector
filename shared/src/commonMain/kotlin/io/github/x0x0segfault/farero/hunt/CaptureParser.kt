// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.hunt

import io.github.x0x0segfault.farero.model.FareroEvent
import kotlinx.datetime.Instant
import kotlinx.datetime.LocalDate
import kotlinx.datetime.LocalDateTime
import kotlinx.datetime.TimeZone
import kotlinx.datetime.daysUntil
import kotlinx.datetime.toInstant
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/**
 * Turns an Android bug report or an AndroidQF archive into Farero events, with the YAML
 * parsers of farero-detect (exported to farero-parsers.json). This is the Kotlin form of
 * farero-detect/scripts/hunt.py; both must give the same events. Spec:
 * farero-detect/parsers/README.md.
 *
 * The caller reads the files (a zip on Android) and gives each needed file to [collect]
 * line by line, so a 100 MB bug report never sits whole in memory: only the sections the
 * parsers read are kept.
 */
class CaptureParser(parsersJson: String) {

    private val parsers: List<JsonObject> = Json.parseToJsonElement(parsersJson).jsonObject["parsers"]!!.jsonArray
        .map { it.jsonObject }
        .sortedBy { it.str("kind") != "set" }

    /**
     * What one file must keep: these sections, or every line ([whole]), up to [maxLines] lines
     * when set. A file name can be a glob pattern (tombstone_[0-9][0-9]): see [needFor].
     */
    data class Need(val sections: Set<String>, val whole: Boolean, val maxLines: Int? = null)

    /** The capture date (local), for the older_than field type. Set by [parse]. */
    private var captured = ""

    /** The lines kept from one file. */
    class FileData(val sections: Map<String, List<String>>, val whole: List<String>?, val head: List<String>) {
        fun lines(section: String?): List<String> =
            if (section == null) whole.orEmpty() else sections[section].orEmpty()
    }

    /** The files to read for [format], and what to keep of each. */
    fun needs(format: String): Map<String, Need> {
        val out = HashMap<String, Pair<MutableSet<String>, Boolean>>()
        val maxLines = HashMap<String, Int>()
        fun add(file: String, section: String?) {
            val cur = out.getOrPut(file) { mutableSetOf<String>() to false }
            if (section == null) out[file] = cur.first to true else cur.first.add(section)
        }
        for (p in parsers) {
            val file = filesOf(p)[format] ?: continue
            p.str("max_lines")?.toIntOrNull()?.let { if (isGlob(file)) maxLines[file] = it }
            if (p.str("kind") == "properties") {
                for ((_, spec) in p.obj("fields") ?: emptyMap()) {
                    val s = fieldSpec(spec)
                    add(s.obj("file")?.str(format) ?: file, s.str("section"))
                }
            } else {
                add(file, p.str("section"))
            }
        }
        // The time zone, for local times.
        if (format == "bugreport") add(MAIN, "SYSTEM PROPERTIES") else add("getprop.txt", null)
        if (format == "androidqf") add("acquisition.json", null)
        return out.mapValues { (k, v) -> Need(v.first, v.second, maxLines[k]) }
    }

    /**
     * The need for one zip entry: its own name, or the first glob pattern in [needs] that
     * matches it. Null when no parser reads it.
     */
    fun needFor(needs: Map<String, Need>, entry: String): Need? =
        needs[entry] ?: needs.entries.firstOrNull { (k, _) -> isGlob(k) && globMatches(k, entry) }?.value

    /** Collects the lines of one file that [need] asks for. */
    fun collect(lines: Sequence<String>, need: Need): FileData {
        val sections = HashMap<String, MutableList<String>>()
        val whole = if (need.whole) ArrayList<String>() else null
        val head = ArrayList<String>(10)
        var current: MutableList<String>? = null
        val capped = need.maxLines?.let { lines.take(it) } ?: lines
        for (line in capped) {
            if (head.size < 10) head.add(line)
            whole?.add(line)
            if (need.sections.isEmpty()) continue
            val header = sectionName(line)
            if (header != null) {
                current = if (header in need.sections) sections.getOrPut(header) { ArrayList() } else null
                continue
            }
            if (DURATION.containsMatchIn(line)) { current = null; continue }
            current?.add(line)
        }
        return FileData(sections, whole, head)
    }

    /**
     * Events from the [files] of one capture (file name -> data from [collect]). [fallbackZone]
     * is used when the capture does not name its time zone; null leaves times local.
     */
    fun parse(format: String, files: Map<String, FileData>, deviceId: String, fallbackZone: TimeZone?): List<FareroEvent> {
        val zone = phoneZone(format, files) ?: fallbackZone
        captured = captureTime(format, files)
        val sets = HashMap<String, MutableSet<String>>()
        val rows = ArrayList<MutableMap<String, JsonElement>>()
        val joins = ArrayList<Pair<MutableMap<String, JsonElement>, JsonObject>>()
        for (p in parsers) {
            val pattern = filesOf(p)[format] ?: continue
            val kind = p.str("kind")
            // A glob pattern runs the parser once per matching file, in name order.
            val names = if (isGlob(pattern)) files.keys.filter { globMatches(pattern, it) }.sorted() else listOf(pattern)
            if (kind == "set") {
                for (file in names) sets.getOrPut(p.str("name")!!) { HashSet() }.addAll(runSet(p, files[file]))
                continue
            }
            val found = names.flatMap { file ->
                when (kind) {
                    "records" -> runRecords(p, files[file], sets)
                    "lines" -> runLines(p, files[file])
                    "properties" -> runProperties(p, format, file, files)
                    "json_records" -> runJsonRecords(p, files[file], sets)
                    "ndjson" -> runNdjson(p, files[file])
                    else -> emptyList()
                }
            }
            val emit = p.obj("emit")!!
            for (row in found) {
                val e = LinkedHashMap<String, JsonElement>()
                e["timestamp"] = JsonPrimitive(captured)
                e["tag"] = emit["tag"]!!
                e["category"] = emit["category"]!!
                e["source"] = JsonPrimitive(format)
                e["device_id"] = JsonPrimitive(deviceId)
                emit.obj("set")?.forEach { (k, v) -> e[k] = v }
                e.putAll(row)
                rows.add(e)
                p.obj("join")?.let { joins.add(e to it) }
            }
        }
        for ((e, j) in joins) {
            val by = j.str("by")!!
            val other = rows.lastOrNull { it["tag"]?.jsonPrimitive?.content == j.str("tag") && it[by] == e[by] } ?: continue
            for (f in j["fields"]!!.jsonArray) {
                val name = f.jsonPrimitive.content
                other[name]?.let { e[name] = it }
            }
        }
        return rows.mapIndexed { i, e ->
            e["event_id"] = JsonPrimitive(i + 1L)
            for (f in TIME_FIELDS) {
                val v = (e[f] as? JsonPrimitive)?.contentOrNull ?: continue
                e[f] = JsonPrimitive(toUtc(v, zone))
            }
            JSON.decodeFromJsonElement(FareroEvent.serializer(), JsonObject(e))
        }
    }

    // ------------------------------------------------------------ parser kinds

    private fun runSet(p: JsonObject, data: FileData?): Set<String> {
        val lines = block(data?.lines(p.str("section")).orEmpty(), p.obj("block"))
        val item = Regex(p.str("item")!!)
        val out = HashSet<String>()
        val lineRx = p.str("line")?.let { Regex(it) }
        for (line in lines) {
            if (lineRx != null) {
                val m = lineRx.find(line) ?: continue
                item.findAll(m.groupValues[1]).forEach { out.add(it.groupValues[1]) }
            } else {
                item.find(line)?.let { out.add(it.groupValues[1]) }
            }
        }
        return out
    }

    private fun runRecords(p: JsonObject, data: FileData?, sets: Map<String, Set<String>>): List<Map<String, JsonElement>> {
        val lines = block(data?.lines(p.str("section")).orEmpty(), p.obj("block"))
        val out = ArrayList<Map<String, JsonElement>>()
        for ((m, body) in records(lines, Regex(p.str("record")!!), p.str("end")?.let { Regex(it) })) {
            val key = m.groupValues[1]
            val base = LinkedHashMap<String, JsonElement>()
            base[p.str("key")!!] = JsonPrimitive(key)
            p["groups"]?.jsonArray?.forEachIndexed { i, g -> base[groupName(g)] = convert(groupSpec(g), m.groupValues.getOrNull(i + 2)) }
            p.obj("lookups")?.forEach { (name, set) -> base[name] = JsonPrimitive(key in sets[set.jsonPrimitive.content].orEmpty()) }
            val items = p.obj("items")
            if (items == null) {
                fill(base, p.obj("fields"), body)
                out.add(base)
                continue
            }
            for ((im, ibody) in records(body, Regex(items.str("start")!!), null)) {
                val row = LinkedHashMap(base)
                items["groups"]?.jsonArray?.forEachIndexed { i, g -> row[groupName(g)] = convert(groupSpec(g), im.groupValues.getOrNull(i + 1)) }
                if (!wanted(row, items.obj("only"))) continue
                fill(row, items.obj("fields"), ibody)
                val require = items["require"]?.jsonArray?.map { it.jsonPrimitive.content }.orEmpty()
                if (require.all { row[it] != null && row[it] !is JsonNull }) out.add(row)
            }
        }
        return out
    }

    private fun runLines(p: JsonObject, data: FileData?): List<Map<String, JsonElement>> {
        val rx = Regex(p.str("line")!!)
        val groups = p["groups"]!!.jsonArray
        val rows = block(data?.lines(p.str("section")).orEmpty(), p.obj("block")).mapNotNull { line ->
            val m = rx.find(line) ?: return@mapNotNull null
            val row = LinkedHashMap<String, JsonElement>()
            // An optional group that did not match gives no field (groupValues would give "").
            groups.forEachIndexed { i, g ->
                val v = m.groups[i + 1]?.value ?: return@forEachIndexed
                row[groupName(g)] = convert(groupSpec(g), v)
            }
            row.takeIf { wanted(it, p.obj("only")) }
        }
        val distinct = p["distinct"]?.jsonArray?.map { it.jsonPrimitive.content } ?: return rows
        return rows.distinctBy { row -> distinct.map { row[it] } }
    }

    private fun runProperties(p: JsonObject, format: String, file: String, files: Map<String, FileData>): List<Map<String, JsonElement>> {
        val row = LinkedHashMap<String, JsonElement>()
        for ((name, raw) in p.obj("fields")!!) {
            val spec = fieldSpec(raw)
            val f = spec.obj("file")?.str(format) ?: file
            var lines = files[f]?.lines(spec.str("section")).orEmpty()
            p.str("max_lines")?.toIntOrNull()?.let { lines = lines.take(it) }
            fieldValue(lines, spec)?.let { row[name] = it }
        }
        // require: emit only when this field was found (for example a kernel panic line).
        p.str("require")?.let { if (it !in row) return emptyList() }
        return if (row.isEmpty()) emptyList() else listOf(row)
    }

    private fun runJsonRecords(p: JsonObject, data: FileData?, sets: Map<String, Set<String>>): List<Map<String, JsonElement>> {
        val text = data?.whole?.joinToString("\n")?.takeIf { it.isNotBlank() } ?: return emptyList()
        val root = runCatching { Json.parseToJsonElement(text) }.getOrNull() ?: return emptyList()
        val items = (p.str("path")?.let { jsonGet(root, it) } ?: root) as? JsonArray ?: return emptyList()
        val keySpec = p.obj("key")!!
        val out = ArrayList<Map<String, JsonElement>>()
        for (item in items) {
            val key = (jsonGet(item, keySpec.str("path")!!) as? JsonPrimitive)?.contentOrNull ?: continue
            val row = LinkedHashMap<String, JsonElement>()
            row[keySpec.str("field")!!] = JsonPrimitive(key)
            for ((name, raw) in p.obj("fields")!!) {
                val spec = raw.jsonObject
                val paths = (spec["path"] as? JsonArray)?.map { it.jsonPrimitive.content } ?: listOf(spec.str("path")!!)
                val value = paths.firstNotNullOfOrNull { path ->
                    (jsonGet(item, path) as? JsonPrimitive)?.takeIf { it !is JsonNull && it.content.isNotEmpty() }?.content
                }
                val v = convert(spec, value)
                if (v !is JsonNull || "null_if" in spec) row[name] = v
            }
            p.obj("lookups")?.forEach { (name, set) -> row[name] = JsonPrimitive(key in sets[set.jsonPrimitive.content].orEmpty()) }
            out.add(row)
        }
        return out
    }

    /**
     * One event per JSON line whose top-level key is "select" (and that has "has"): the
     * Android 16 intrusion log. Lines that are not JSON, and lines seen before, are skipped.
     */
    private fun runNdjson(p: JsonObject, data: FileData?): List<Map<String, JsonElement>> {
        val select = p.str("select")!!
        val has = p.str("has")
        val require = p.str("require")
        val seen = HashSet<String>()
        val out = ArrayList<Map<String, JsonElement>>()
        for (raw in data?.whole.orEmpty()) {
            val line = raw.trim()
            if (!line.startsWith("{") || !seen.add(line)) continue
            val item = runCatching { Json.parseToJsonElement(line).jsonObject[select] }.getOrNull() as? JsonObject ?: continue
            if (has != null && has !in item) continue
            val row = LinkedHashMap<String, JsonElement>()
            for ((name, specRaw) in p.obj("fields")!!) {
                val spec = specRaw.jsonObject
                val paths = (spec["path"] as? JsonArray)?.map { it.jsonPrimitive.content } ?: listOf(spec.str("path")!!)
                val found = paths.firstNotNullOfOrNull { path ->
                    jsonGet(item, path)?.takeIf { it !is JsonNull && !(it is JsonPrimitive && it.content.isEmpty()) }
                }
                val v = if (spec.str("type") == "ip_list") {
                    val items = (found as? JsonArray)?.map { (it as? JsonPrimitive)?.contentOrNull } ?: listOf((found as? JsonPrimitive)?.contentOrNull)
                    items.mapNotNull { it?.let(::ipText) }.takeIf { it.isNotEmpty() }?.let { l -> JsonArray(l.map { JsonPrimitive(it) }) } ?: JsonNull
                } else {
                    convert(spec, (found as? JsonPrimitive)?.contentOrNull)
                }
                if (v !is JsonNull) row[name] = v
            }
            if (require != null && require !in row) continue
            out.add(row)
        }
        return out
    }

    // ------------------------------------------------------------ helpers

    private fun fill(row: MutableMap<String, JsonElement>, fields: JsonObject?, lines: List<String>) {
        fields?.forEach { (name, raw) -> fieldValue(lines, fieldSpec(raw))?.let { row[name] = it } }
    }

    /** The value of a regex field, or null when the field is absent. */
    private fun fieldValue(lines: List<String>, spec: JsonObject): JsonElement? {
        val rx = Regex(spec.str("regex")!!)
        if (spec.str("type") == "present") return JsonPrimitive(lines.any { rx.containsMatchIn(it) })
        val pickMax = spec.str("pick") == "max"
        var best: JsonElement? = null
        for (line in lines) {
            val m = rx.find(line) ?: continue
            val v = convert(spec, m.groupValues[1])
            if (!pickMax) { best = v; break }
            if (v is JsonPrimitive && v !is JsonNull &&
                (best == null || best is JsonNull || v.content > (best as JsonPrimitive).content)) best = v
        }
        return best ?: if ("null_if" in spec) JsonNull else null
    }

    private fun convert(spec: JsonObject, raw: String?): JsonElement {
        if (raw == null) return JsonNull
        val nullIf = spec["null_if"]?.jsonArray?.map { it.jsonPrimitive.content }.orEmpty()
        if (raw in nullIf) return JsonNull
        return when (spec.str("type") ?: "str") {
            "int" -> raw.toLongOrNull()?.let { JsonPrimitive(it) } ?: JsonNull
            "float" -> raw.toDoubleOrNull()?.let { JsonPrimitive(it) } ?: JsonNull
            "android_uid" -> APP_UID.matchEntire(raw)?.let { m ->
                JsonPrimitive(m.groupValues[1].toLong() * 100000 + 10000 + m.groupValues[2].toLong())
            } ?: raw.toLongOrNull()?.let { JsonPrimitive(it) } ?: JsonNull
            "bool01" -> JsonPrimitive(raw == "1" || raw.equals("true", ignoreCase = true))
            "contains" -> JsonPrimitive(spec.str("value") in raw.split(Regex("\\s+")))
            "datetime" -> LOCAL_TIME.find(raw)?.let { JsonPrimitive("${it.groupValues[1]}T${it.groupValues[2]}") } ?: JsonNull
            "epoch_s", "epoch_ms", "epoch_ns" -> raw.toLongOrNull()
                ?.let { when (spec.str("type")) { "epoch_ms" -> it / 1000; "epoch_ns" -> it / 1_000_000_000; else -> it } }
                ?.takeIf { it > 0 }
                ?.let { JsonPrimitive(Instant.fromEpochSeconds(it).toString()) } ?: JsonNull
            "ip" -> ipText(raw)?.let { JsonPrimitive(it) } ?: JsonNull
            "host" -> raw.trim().lowercase().trimEnd('.').takeIf { it.isNotEmpty() }?.let { JsonPrimitive(it) } ?: JsonNull
            "outcome" -> JsonPrimitive(if (raw.lowercase() == "true" || raw == "1") "success" else "failure")
            "older_than" -> {
                val then = DATE.find(raw)?.let { runCatching { LocalDate.parse(it.value) }.getOrNull() }
                val now = DATE.find(captured)?.let { runCatching { LocalDate.parse(it.value) }.getOrNull() }
                val days = spec.str("days")?.toIntOrNull()
                if (then == null || now == null || days == null) JsonNull else JsonPrimitive(then.daysUntil(now) > days)
            }
            else -> JsonPrimitive(raw)
        }
    }

    private fun wanted(row: Map<String, JsonElement>, only: JsonObject?): Boolean =
        only == null || only.all { (k, vs) -> (row[k] as? JsonPrimitive)?.contentOrNull in vs.jsonArray.map { it.jsonPrimitive.content } }

    private fun block(lines: List<String>, block: JsonObject?): List<String> {
        if (block == null) return lines
        val start = Regex(block.str("start")!!)
        val end = block.str("end")?.let { Regex(it) }
        val i = lines.indexOfFirst { start.containsMatchIn(it) }
        if (i < 0) return emptyList()
        val rest = lines.subList(i + 1, lines.size)
        val j = if (end == null) -1 else rest.indexOfFirst { end.containsMatchIn(it) }
        return if (j < 0) rest else rest.subList(0, j)
    }

    private fun records(lines: List<String>, start: Regex, end: Regex?): List<Pair<MatchResult, List<String>>> {
        val out = ArrayList<Pair<MatchResult, MutableList<String>>>()
        var current: MutableList<String>? = null
        for (line in lines) {
            val m = start.find(line)
            if (m != null) {
                current = ArrayList()
                out.add(m to current)
            } else if (end != null && end.containsMatchIn(line)) {
                current = null
            } else {
                current?.add(line)
            }
        }
        return out
    }

    private fun phoneZone(format: String, files: Map<String, FileData>): TimeZone? {
        val lines = if (format == "bugreport") files[MAIN]?.lines("SYSTEM PROPERTIES") else files["getprop.txt"]?.whole
        val id = lines.orEmpty().firstNotNullOfOrNull { TZ_PROP.find(it)?.groupValues?.get(1) } ?: return null
        return runCatching { TimeZone.of(id) }.getOrNull()
    }

    private fun captureTime(format: String, files: Map<String, FileData>): String {
        if (format == "bugreport") {
            files[MAIN]?.head?.firstNotNullOfOrNull { DUMPSTATE_TIME.find(it) }?.let { return "${it.groupValues[1]}T${it.groupValues[2]}" }
        } else {
            val text = files["acquisition.json"]?.whole?.joinToString("\n")
            val started = text?.let { runCatching { Json.parseToJsonElement(it).jsonObject.str("started") }.getOrNull() }
            started?.let { LOCAL_TIME.find(it) }?.let { return "${it.groupValues[1]}T${it.groupValues[2]}" }
        }
        return ""
    }

    /**
     * The crash event of one tombstone text, read with the bug-report tombstone parser: the
     * same fields for a crash file in a bug report and a crash record read live from DropBox.
     * Null when the parser finds no crash in it.
     */
    fun parseTombstone(lines: Sequence<String>, fallbackZone: TimeZone?): FareroEvent? {
        val need = needFor(needs("bugreport"), TOMBSTONE_FILE) ?: return null
        return parse("bugreport", mapOf(TOMBSTONE_FILE to collect(lines, need)), deviceId = "", fallbackZone = fallbackZone)
            .firstOrNull { it.tag == "SYSTEM_CRASH" && it.crashTag == "tombstone" }
    }

    private fun toUtc(value: String, zone: TimeZone?): String {
        if (zone == null || value.length != 19 || !LOCAL_TIME.matches(value.replace('T', ' '))) return value
        return runCatching { LocalDateTime.parse(value).toInstant(zone).toString() }.getOrDefault(value)
    }

    companion object {
        const val MAIN = "main"
        /** A name that the tombstone parser's file pattern matches. */
        private const val TOMBSTONE_FILE = "FS/data/tombstones/tombstone_00"
        val FORMATS = listOf("bugreport", "androidqf", "intrusion_log")
        private val NO_ADDRESS = setOf("0.0.0.0", "::", "::1", "127.0.0.1")
        private val INTRUSION_KEYS = listOf("dns_event", "connect_event", "security_event")

        /** An address as text. Java writes "host/1.2.3.4" or "/1.2.3.4": keep the part after "/". */
        fun ipText(raw: String): String? = raw.substringAfterLast('/').trim().takeIf { it.isNotEmpty() && it !in NO_ADDRESS }

        /** True when the first line that holds something is an intrusion log record. */
        fun isIntrusionLog(firstLines: List<String>): Boolean {
            val line = firstLines.firstOrNull { it.isNotBlank() }?.trim() ?: return false
            return line.startsWith("{") && INTRUSION_KEYS.any { "\"$it\"" in line }
        }
        private val TIME_FIELDS = listOf("timestamp", "last_access_time", "first_install_time")
        private val SERVICE_HEADER = Regex("^DUMP OF SERVICE (?:CRITICAL |HIGH |NORMAL )?(\\S+):\\s*$")
        private val TITLE_HEADER = Regex("^------ (.+?) \\(.*\\) ------\\s*$")
        private val DURATION = Regex("^------ [\\d.]+s was the duration of ")
        private val DUMPSTATE_TIME = Regex("^== dumpstate: (\\d{4}-\\d\\d-\\d\\d) (\\d\\d:\\d\\d:\\d\\d)")
        private val LOCAL_TIME = Regex("^(\\d{4}-\\d\\d-\\d\\d)[ T](\\d\\d:\\d\\d:\\d\\d)")
        private val APP_UID = Regex("u(\\d+)a(\\d+)")
        private val DATE = Regex("^\\d{4}-\\d\\d-\\d\\d")
        private val TZ_PROP = Regex("^\\[persist\\.sys\\.timezone\\]: \\[([^\\]]+)\\]")
        private val JSON = Json { ignoreUnknownKeys = true }

        /** The section a header line opens, or null. */
        fun sectionName(line: String): String? {
            if (!line.startsWith("DUMP OF SERVICE") && !line.startsWith("------ ")) return null
            SERVICE_HEADER.find(line)?.let { return "DUMP OF SERVICE ${it.groupValues[1]}:" }
            if (DURATION.containsMatchIn(line)) return null
            return TITLE_HEADER.find(line)?.groupValues?.get(1)
        }

        /** The format of a zip, from its entry names: "androidqf", "bugreport" or null. */
        fun formatOf(entryNames: Collection<String>): String? {
            val base = entryNames.map { it.substringAfterLast('/') }.toSet()
            return when {
                "packages.json" in base && "getprop.txt" in base -> "androidqf"
                entryNames.any { BUGREPORT_TXT.matches(it) } -> "bugreport"
                else -> null
            }
        }

        /** The main text entry of a bug report zip (main_entry.txt names it). */
        fun mainEntry(entryNames: Collection<String>, mainEntryText: String?): String? =
            mainEntryText?.trim()?.takeIf { it in entryNames } ?: entryNames.firstOrNull { BUGREPORT_TXT.matches(it) }

        private val BUGREPORT_TXT = Regex("bugreport-[^/]*\\.txt")

        fun isGlob(name: String): Boolean = name.any { it == '*' || it == '?' || it == '[' }

        /** fnmatch-style match (case-sensitive): *, ? and [...] classes, as in hunt.py. */
        fun globMatches(pattern: String, name: String): Boolean {
            val rx = StringBuilder()
            var i = 0
            while (i < pattern.length) {
                val c = pattern[i]
                when {
                    c == '*' -> rx.append(".*")
                    c == '?' -> rx.append('.')
                    c == '[' && pattern.indexOf(']', i + 2) > 0 -> {
                        val end = pattern.indexOf(']', i + 2)
                        var body = pattern.substring(i + 1, end).replace("\\", "\\\\")
                        if (body.startsWith("!")) body = "^" + body.substring(1)
                        rx.append('[').append(body).append(']')
                        i = end
                    }
                    else -> rx.append(Regex.escape(c.toString()))
                }
                i++
            }
            return Regex(rx.toString()).matches(name)
        }

        private fun filesOf(p: JsonObject): Map<String, String> =
            p.obj("files")?.mapValues { it.value.jsonPrimitive.content } ?: mapOf("bugreport" to MAIN)

        private fun fieldSpec(e: JsonElement): JsonObject =
            if (e is JsonPrimitive) JsonObject(mapOf("regex" to e)) else e.jsonObject

        private fun groupSpec(g: JsonElement): JsonObject =
            if (g is JsonPrimitive) JsonObject(mapOf("name" to g)) else g.jsonObject

        private fun groupName(g: JsonElement): String = groupSpec(g).str("name")!!

        private fun jsonGet(root: JsonElement, path: String): JsonElement? {
            var cur: JsonElement? = root
            for (part in path.split('.')) {
                cur = when (cur) {
                    is JsonArray -> part.toIntOrNull()?.let { cur.getOrNull(it) }
                    is JsonObject -> cur[part]
                    else -> null
                }
            }
            return cur
        }

        private fun JsonObject.str(key: String): String? = (this[key] as? JsonPrimitive)?.contentOrNull
        private fun JsonObject.obj(key: String): JsonObject? = this[key] as? JsonObject
    }
}
