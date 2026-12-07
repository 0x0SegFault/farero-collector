// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.hunt

import io.github.x0x0segfault.farero.model.FareroEvent
import kotlinx.datetime.Instant
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull

/**
 * The links in the SMS and MMS of an Android backup. Android's telephony backup writes the
 * messages as a JSON list (one file per batch, `*_sms_backup` and `*_mms_backup`), as MVT
 * reads them. Only the links are kept: not the text, not the phone numbers.
 */
object SmsBackup {
    const val SOURCE = "sms_backup"
    const val TAG = "SMS_LINK"

    /** http(s) links (as MVT), www. links, and a bare domain.tld with a path (common in scam texts). */
    private val LINK = Regex(
        """(?i)\b(?:https?://[^\s<>"']+|www\.[^\s<>"']+|[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.[a-z]{2,}/[^\s<>"']*)""",
    )
    private const val TRAILING = ".,;:!?)]}'\""

    fun links(text: String): List<String> =
        LINK.findAll(text).map { it.value.trimEnd { c -> c in TRAILING } }.filter { it.isNotEmpty() }.distinct().toList()

    /** The host of a link, lower case, no final dot. Null when it has none. */
    fun domainOf(link: String): String? {
        val rest = link.substringAfter("://", link)
        val host = rest.takeWhile { it !in "/?#" }.substringAfterLast('@').substringBefore(':')
            .lowercase().trimEnd('.')
        return host.takeIf { it.contains('.') && it.all { c -> c.isLetterOrDigit() || c in ".-" } }
    }

    /**
     * One SMS_LINK event per link in [json] (one backup file). Direction from the message
     * type (1 received; 2 to 6 sent, outbox, failed, queued), when the backup has it.
     */
    fun events(json: String, deviceId: String, firstId: Long = 1): List<FareroEvent> {
        val list = runCatching { Json.parseToJsonElement(json) as? JsonArray }.getOrNull() ?: return emptyList()
        val out = ArrayList<FareroEvent>()
        for (item in list) {
            val m = item as? JsonObject ?: continue
            fun str(k: String) = (m[k] as? JsonPrimitive)?.contentOrNull
            val text = str("body") ?: str("mms_body") ?: continue
            val ms = str("date")?.toLongOrNull() ?: continue
            val time = Instant.fromEpochMilliseconds(ms).toString()
            val direction = when (str("type")?.toIntOrNull()) {
                1 -> "received"
                2, 3, 4, 5, 6 -> "sent"
                else -> null
            }
            for (link in links(text)) {
                out += FareroEvent(
                    timestamp = time, eventId = firstId + out.size, tag = TAG, category = "privacy",
                    source = SOURCE, deviceId = deviceId,
                    linkUrl = link.take(2048), linkDomain = domainOf(link), smsDirection = direction,
                )
            }
        }
        return out
    }
}
