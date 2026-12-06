package io.github.x0x0segfault.farero.wire

import io.github.x0x0segfault.farero.model.FareroEvent
import kotlin.time.ExperimentalTime
import kotlin.time.Instant
import kotlinx.serialization.json.Json

/**
 * Pure encoders from [FareroEvent] to each [SinkFormat] wire string. No I/O — the network
 * sinks (app/) call these, so the formatting is testable off-device and identical on
 * every platform.
 *
 * Standards followed: RFC 5424 (syslog), RFC 5425 (syslog/TLS, done by the sink), the
 * Splunk HEC event schema, and ArcSight CEF 0. One canonical JSON body is reused across
 * formats so the data is the same everywhere.
 */
@OptIn(ExperimentalTime::class)
object EventCodec {

    private val json = Json {
        encodeDefaults = false
        explicitNulls = false
    }

    private const val APP_NAME = "farero-collector"
    private const val VENDOR = "CabaneLab"
    private const val PRODUCT = "FareroCollector"

    /** IANA Private Enterprise Number for the syslog SD-ID. 32473 is the RFC 5612
     *  example PEN; replace with a Farero-registered PEN before a stable release. */
    private const val PEN = "32473"

    /** Canonical JSON for one event (used directly for NDJSON and inside other formats). */
    fun toJson(e: FareroEvent): String = json.encodeToString(FareroEvent.serializer(), e)

    fun encode(e: FareroEvent, format: SinkFormat): String = when (format) {
        SinkFormat.NDJSON -> toJson(e)
        SinkFormat.SPLUNK_HEC -> splunkHec(e)
        SinkFormat.SYSLOG_RFC5424 -> syslog5424(e)
        SinkFormat.CEF -> cef(e)
    }

    // --- Splunk HEC ---------------------------------------------------------------

    fun splunkHec(e: FareroEvent): String {
        val epochSeconds = Instant.parse(e.timestamp).toEpochMilliseconds() / 1000.0
        // event is embedded as a JSON object, not a string.
        return """{"time":$epochSeconds,"host":${quote(e.deviceId)},""" +
            """"source":"farero-collector","sourcetype":"farero:android","event":${toJson(e)}}"""
    }

    // --- RFC 5424 syslog ----------------------------------------------------------

    /**
     * `<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [SD] BOM MSG`.
     * PRI = facility*8 + severity; facility 13 (log audit). MSG is the canonical JSON,
     * prefixed with a UTF-8 BOM as RFC 5424 recommends. Key fields also go in structured
     * data so a SIEM can index them without parsing the JSON.
     */
    fun syslog5424(e: FareroEvent): String {
        val severity = when (e.logLevel) {
            "error" -> 3
            "warn" -> 4
            else -> 6 // info / unset
        }
        val pri = 13 * 8 + severity
        val host = nilIfBlank(e.deviceId)
        val sd = buildSd(e)
        val bom = "\uFEFF"
        return "<$pri>1 ${e.timestamp} $host $APP_NAME - ${e.tag} $sd $bom${toJson(e)}"
    }

    private fun buildSd(e: FareroEvent): String {
        val params = buildList {
            add("tag" to e.tag)
            add("category" to e.category)
            add("event_id" to e.eventId.toString())
            e.outcome?.let { add("outcome" to it) }
            e.packageName?.let { add("package_name" to it) }
            e.apkSha256?.let { add("apk_sha256" to it) }
        }.joinToString(" ") { (k, v) -> """$k="${sdEscape(v)}"""" }
        return "[farero@$PEN $params]"
    }

    // SD PARAM-VALUE escaping per RFC 5424: \, " and ].
    private fun sdEscape(v: String) =
        v.replace("\\", "\\\\").replace("\"", "\\\"").replace("]", "\\]")

    private fun nilIfBlank(v: String) = v.ifBlank { "-" }

    // --- ArcSight CEF 0 -----------------------------------------------------------

    /**
     * `CEF:0|Vendor|Product|Version|SignatureID|Name|Severity|Extension`.
     * Header fields escape `|` and `\`; extension values escape `=`, `\` and newlines.
     */
    fun cef(e: FareroEvent): String {
        val alert = e.tag == AlertEvent.TAG
        val sev = if (alert) {
            when (e.ruleLevel) {
                "critical" -> 10
                "high" -> 8
                "medium" -> 5
                else -> 3
            }
        } else {
            when (e.logLevel) {
                "error" -> 9
                "warn" -> 6
                else -> 3
            }
        }
        val ver = e.collectorVersion ?: "0"
        // An alert is signed by its rule, so the SIEM can group and tune per rule.
        val signature = if (alert) e.ruleId ?: e.tag else e.tag
        val name = if (alert) "Farero alert: ${e.ruleId}" else e.tag
        val header = listOf(VENDOR, PRODUCT, ver, signature, name, sev.toString())
            .joinToString("|") { cefHeaderEscape(it) }
        val ext = buildList {
            add("deviceExternalId" to e.deviceId)
            add("cat" to e.category)
            add("rt" to Instant.parse(e.timestamp).toEpochMilliseconds().toString())
            e.outcome?.let { add("outcome" to it) }
            e.packageName?.let { add("dproc" to it) }
            e.apkSha256?.let { add("fileHash" to it) }
            e.certSubject?.let { add("msg" to it) }
            e.dnsQuery?.let { add("dhost" to it) }
            e.dstIp?.let { add("dst" to it) }
            e.dstPort?.let { add("dpt" to it.toString()) }
            if (alert) {
                e.ruleDetail?.let { add("cs1Label" to "rule_detail"); add("cs1" to it) }
                e.matchedTag?.let { add("cs2Label" to "matched_tag"); add("cs2" to it) }
                e.matchedEventId?.let { add("cn1Label" to "matched_event_id"); add("cn1" to it.toString()) }
            }
        }.joinToString(" ") { (k, v) -> "$k=${cefExtEscape(v)}" }
        return "CEF:0|$header|$ext"
    }

    private fun cefHeaderEscape(v: String) = v.replace("\\", "\\\\").replace("|", "\\|")
    private fun cefExtEscape(v: String) =
        v.replace("\\", "\\\\").replace("=", "\\=").replace("\n", "\\n")

    private fun quote(v: String) = "\"${v.replace("\\", "\\\\").replace("\"", "\\\"")}\""
}
