// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.intel

import io.github.x0x0segfault.farero.match.IocPack
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/** IOC types the phone can match, and the device list each one fills. */
enum class IocType(val list: String) {
    DOMAIN("farero_feed_domain"),
    IP("farero_feed_ip"),
    PACKAGE("farero_feed_package"),
    CERT_SHA1("farero_feed_cert_sha1"),
    CERT_SHA256("farero_feed_cert_sha256"),
    APK_SHA256("farero_feed_apk_sha256"),
    ;

    /** The type name in an [IocPack] list. */
    val packType: String get() = name.lowercase()
}

/** IOCs read from one feed: value -> label (family or event name) per type. */
class ParsedIocs {
    val values: MutableMap<IocType, MutableMap<String, String>> = mutableMapOf()
    var skipped = 0

    fun add(type: IocType, raw: String?, label: String) {
        val v = normalise(type, raw ?: return) ?: run { skipped++; return }
        values.getOrPut(type) { LinkedHashMap() }.putIfAbsent(v, label)
    }

    val size: Int get() = values.values.sumOf { it.size }

    /** Keep at most [max] values in total so a huge feed cannot fill the phone's memory. */
    fun cap(max: Int): ParsedIocs {
        var left = max
        for ((_, m) in values) {
            if (m.size > left) {
                val keep = m.entries.take(left.coerceAtLeast(0)).associate { it.key to it.value }
                skipped += m.size - keep.size
                m.clear(); m.putAll(keep)
            }
            left -= m.size
        }
        return this
    }

    /** As an [IocPack]; [source] is added to each label so a flag says where the IOC came from. */
    fun toPack(source: String): IocPack = IocPack(
        version = "feed",
        lists = values.entries.associate { (t, m) ->
            t.list to IocPack.IocList(t.packType, m.mapValues { (_, label) -> if (label.isBlank()) source else "$label ($source)" })
        },
    )

    companion object {
        private val HEX40 = Regex("^[0-9A-F]{40}$")
        private val HEX64 = Regex("^[0-9A-F]{64}$")
        private val DOMAIN = Regex("^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\\.)+[a-z][a-z0-9-]{0,62}$")
        private val PACKAGE = Regex("^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z0-9_]+)+$")
        private val IPV4 = Regex("^((25[0-5]|2[0-4]\\d|1?\\d?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1?\\d?\\d)$")

        fun normalise(type: IocType, raw: String): String? {
            val s = raw.trim().removeSurrounding("\"").trim()
            if (s.isEmpty()) return null
            return when (type) {
                IocType.DOMAIN -> s.lowercase().removePrefix("*.").removeSuffix(".").replace("[.]", ".").takeIf { DOMAIN.matches(it) }
                IocType.IP -> s.replace("[.]", ".").takeIf { IPV4.matches(it) || (':' in it && it.all { c -> c.isLetterOrDigit() || c == ':' || c == '.' }) }
                    ?.lowercase()
                IocType.PACKAGE -> s.takeIf { PACKAGE.matches(it) }
                IocType.CERT_SHA1 -> s.replace(":", "").uppercase().takeIf { HEX40.matches(it) }
                IocType.CERT_SHA256, IocType.APK_SHA256 -> s.replace(":", "").uppercase().takeIf { HEX64.matches(it) }
            }
        }

        /** Host of a URL ("https://a.example/x" -> "a.example"), or null. */
        fun hostOf(url: String): String? {
            val noScheme = url.trim().replace("hxxp", "http").substringAfter("://", url.trim())
            return noScheme.substringBefore('/').substringBefore('?').substringBefore('#')
                .substringAfter('@').substringBeforeLast(':').ifBlank { null }
        }
    }
}

/**
 * STIX 2.1 (OpenCTI exports and TAXII, MVT indicator files). Reads `indicator` objects with
 * a STIX pattern. Comparisons joined by OR each give an IOC; a pattern with AND or a
 * qualifier is a combination the phone cannot test, so it is skipped. The label is the
 * name of what the indicator `indicates` (malware, intrusion set, threat actor), else the
 * indicator name. Revoked and expired indicators are skipped.
 */
object StixParser {
    private val COMPARISON = Regex("""([a-z0-9-]+):([A-Za-z0-9_.'\-]+)\s*=\s*'((?:[^'\\]|\\.)*)'""")

    fun parse(text: String, nowIso: String? = null, into: ParsedIocs = ParsedIocs()): ParsedIocs {
        val root = Json.parseToJsonElement(text)
        val objects: List<JsonObject> = when {
            root is JsonArray -> root.map { it.jsonObject }
            root is JsonObject && root["objects"] is JsonArray -> root["objects"]!!.jsonArray.map { it.jsonObject }
            root is JsonObject && root.str("type") == "indicator" -> listOf(root)
            else -> emptyList()
        }
        return parseObjects(objects, nowIso, into)
    }

    fun parseObjects(objects: List<JsonObject>, nowIso: String?, into: ParsedIocs = ParsedIocs()): ParsedIocs {
        val names = objects.filter { it.str("type") in setOf("malware", "intrusion-set", "threat-actor", "campaign", "tool") }
            .associate { it.str("id") to it.str("name") }
        val indicates = HashMap<String, String>()
        for (r in objects.filter { it.str("type") == "relationship" && it.str("relationship_type") == "indicates" }) {
            val src = r.str("source_ref") ?: continue
            val name = names[r.str("target_ref")] ?: continue
            indicates.putIfAbsent(src, name)
        }
        for (o in objects) {
            if (o.str("type") != "indicator") continue
            if (o["revoked"]?.jsonPrimitive?.booleanOrNull == true) continue
            val until = o.str("valid_until")
            if (nowIso != null && until != null && until < nowIso) continue
            val pattern = o.str("pattern") ?: continue
            if (o.str("pattern_type").let { it != null && it != "stix" }) { into.skipped++; continue }
            if (Regex("\\bAND\\b|\\bFOLLOWEDBY\\b|\\bWITHIN\\b|\\bREPEATS\\b").containsMatchIn(pattern)) { into.skipped++; continue }
            val label = indicates[o.str("id")] ?: o.str("name").orEmpty()
            val matches = COMPARISON.findAll(pattern).toList()
            if (matches.isEmpty()) { into.skipped++; continue }
            for (m in matches) {
                val (obj, path, rawValue) = m.destructured
                val value = rawValue.replace("\\'", "'").replace("\\\\", "\\")
                val p = path.lowercase().replace("'", "")
                when {
                    obj == "domain-name" && p == "value" -> into.add(IocType.DOMAIN, value, label)
                    obj == "url" && p == "value" -> into.add(IocType.DOMAIN, ParsedIocs.hostOf(value), label)
                    (obj == "ipv4-addr" || obj == "ipv6-addr") && p == "value" ->
                        if ('/' in value && !value.endsWith("/32") && !value.endsWith("/128")) into.skipped++
                        else into.add(IocType.IP, value.substringBefore('/'), label)
                    obj == "app" && p == "id" -> into.add(IocType.PACKAGE, value, label)
                    obj == "file" && (p == "hashes.sha-256" || p == "hashes.sha256") -> into.add(IocType.APK_SHA256, value, label)
                    obj == "x509-certificate" && (p == "hashes.sha-1" || p == "hashes.sha1") -> into.add(IocType.CERT_SHA1, value, label)
                    obj == "x509-certificate" && (p == "hashes.sha-256" || p == "hashes.sha256") -> into.add(IocType.CERT_SHA256, value, label)
                    else -> into.skipped++
                }
            }
        }
        return into
    }
}

/**
 * MISP: an event (`{"Event": …}`), a list of events, a restSearch answer
 * (`{"response": {"Attribute": […]}}` or `{"response": [{"Event": …}]}`), or a MISP feed
 * event file. Only attributes marked for detection (`to_ids`) by default. The label is a
 * MISP galaxy name from the tags (for example malpedia or stalkerware), else the event info.
 */
object MispParser {

    fun parse(text: String, onlyToIds: Boolean = true, into: ParsedIocs = ParsedIocs()): ParsedIocs {
        val root = Json.parseToJsonElement(text)
        when {
            root is JsonObject && root["Event"] is JsonObject -> event(root["Event"]!!.jsonObject, onlyToIds, into)
            root is JsonObject && root["response"] is JsonObject -> {
                val attrs = root["response"]!!.jsonObject["Attribute"] as? JsonArray ?: JsonArray(emptyList())
                for (a in attrs) attribute(a.jsonObject, null, onlyToIds, into)
            }
            root is JsonObject && root["response"] is JsonArray -> root["response"]!!.jsonArray.forEach { e ->
                e.jsonObject["Event"]?.let { event(it.jsonObject, onlyToIds, into) }
            }
            root is JsonArray -> root.forEach { e ->
                val o = e.jsonObject
                (o["Event"] as? JsonObject)?.let { event(it, onlyToIds, into) } ?: attribute(o, null, onlyToIds, into)
            }
        }
        return into
    }

    private fun event(e: JsonObject, onlyToIds: Boolean, into: ParsedIocs) {
        val label = galaxy(e["Tag"]) ?: galaxyClusters(e) ?: e.str("info").orEmpty()
        (e["Attribute"] as? JsonArray)?.forEach { attribute(it.jsonObject, label, onlyToIds, into) }
        (e["Object"] as? JsonArray)?.forEach { ob ->
            val o = ob.jsonObject
            val objName = o.str("name")
            (o["Attribute"] as? JsonArray)?.forEach { a ->
                val attr = a.jsonObject
                if (objName == "android-app") androidApp(attr, label, onlyToIds, into) else attribute(attr, label, onlyToIds, into)
            }
        }
    }

    private fun androidApp(a: JsonObject, label: String, onlyToIds: Boolean, into: ParsedIocs) {
        if (!keep(a, onlyToIds)) return
        val v = a.str("value")
        when (a.str("object_relation")) {
            "appid" -> into.add(IocType.PACKAGE, v, label)
            "certificate" -> into.add(IocType.CERT_SHA1, v, label)
            "sha256" -> into.add(IocType.APK_SHA256, v, label)
            "domain" -> into.add(IocType.DOMAIN, v, label)
            else -> attribute(a, label, onlyToIds, into)
        }
    }

    private fun attribute(a: JsonObject, eventLabel: String?, onlyToIds: Boolean, into: ParsedIocs) {
        if (!keep(a, onlyToIds)) return
        val label = galaxy(a["Tag"]) ?: eventLabel ?: (a["Event"] as? JsonObject)?.str("info").orEmpty()
        val v = a.str("value") ?: return
        when (a.str("type")) {
            "domain", "hostname" -> into.add(IocType.DOMAIN, v, label)
            "domain|ip" -> { into.add(IocType.DOMAIN, v.substringBefore('|'), label); into.add(IocType.IP, v.substringAfter('|'), label) }
            "hostname|port" -> into.add(IocType.DOMAIN, v.substringBefore('|'), label)
            "ip-dst", "ip-src" -> into.add(IocType.IP, v, label)
            "ip-dst|port", "ip-src|port" -> into.add(IocType.IP, v.substringBefore('|'), label)
            "url" -> into.add(IocType.DOMAIN, ParsedIocs.hostOf(v), label)
            "sha256" -> into.add(IocType.APK_SHA256, v, label)
            "filename|sha256" -> into.add(IocType.APK_SHA256, v.substringAfter('|'), label)
            "x509-fingerprint-sha1" -> into.add(IocType.CERT_SHA1, v, label)
            "x509-fingerprint-sha256" -> into.add(IocType.CERT_SHA256, v, label)
            else -> into.skipped++
        }
    }

    private fun keep(a: JsonObject, onlyToIds: Boolean): Boolean {
        if (a["deleted"]?.jsonPrimitive?.let { it.booleanOrNull ?: (it.intOrNull == 1) } == true) return false
        if (!onlyToIds) return true
        val t = a["to_ids"]?.jsonPrimitive ?: return true
        return t.booleanOrNull ?: (t.intOrNull == 1) || t.contentOrNull == "1"
    }

    /** `misp-galaxy:malpedia="Pegasus"` -> "Pegasus". */
    private fun galaxy(tags: JsonElement?): String? = (tags as? JsonArray)?.firstNotNullOfOrNull { t ->
        val name = (t as? JsonObject)?.str("name") ?: return@firstNotNullOfOrNull null
        if (!name.startsWith("misp-galaxy:")) return@firstNotNullOfOrNull null
        name.substringAfter('=').trim('"').ifBlank { null }
    }

    private fun galaxyClusters(e: JsonObject): String? = (e["Galaxy"] as? JsonArray)?.firstNotNullOfOrNull { g ->
        ((g as? JsonObject)?.get("GalaxyCluster") as? JsonArray)?.firstNotNullOfOrNull { (it as? JsonObject)?.str("value") }
    }
}

/**
 * Plain lists: one IOC per line, `#` comments, optional `value,label` CSV, and hosts-file
 * lines (`0.0.0.0 bad.example`). The type is given by the user: a line like `com.example.app`
 * is a valid package and a valid domain, so it cannot be guessed safely.
 */
object PlainParser {
    fun parse(text: String, type: IocType, defaultLabel: String = "", into: ParsedIocs = ParsedIocs()): ParsedIocs {
        for (raw in text.lineSequence()) {
            val line = raw.substringBefore('#').trim()
            if (line.isEmpty()) continue
            val parts = line.split(',', ';', '\t').map { it.trim() }
            var value = parts[0]
            val label = parts.getOrNull(1)?.takeIf { it.isNotEmpty() } ?: defaultLabel
            if (type == IocType.DOMAIN) {
                val ws = value.split(Regex("\\s+"))
                if (ws.size == 2 && (ws[0] == "0.0.0.0" || ws[0] == "127.0.0.1" || ws[0] == "::")) value = ws[1]
                if ("://" in value) value = ParsedIocs.hostOf(value) ?: value
            }
            into.add(type, value, label)
        }
        return into
    }
}

private fun JsonObject.str(key: String): String? = (this[key] as? JsonPrimitive)?.contentOrNull
