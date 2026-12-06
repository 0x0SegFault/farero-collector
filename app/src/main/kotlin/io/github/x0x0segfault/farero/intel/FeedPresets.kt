// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.intel

import android.content.Context
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/**
 * Known indicator files that Farero does not ship, because their authors give no licence
 * that allows it (for example AmnestyTech/investigations). The user adds one with one tap;
 * the phone then downloads it from the author, as `mvt download-iocs` does on a computer.
 * The list comes from farero-detect (iocs/presets.yml).
 */
object FeedPresets {
    @Serializable
    data class Preset(val id: String, val name: String, val kind: String, val url: String, val source: String)

    @Serializable
    private data class File(val presets: List<Preset>)

    private val json = Json { ignoreUnknownKeys = true }

    fun load(context: Context): List<Preset> = runCatching {
        json.decodeFromString(File.serializer(), context.assets.open("farero-feed-presets.json").bufferedReader().use { it.readText() }).presets
    }.getOrDefault(emptyList()).filter { it.kind == "stix" && it.url.startsWith("https://") }

    fun feedId(p: Preset) = "preset:" + p.id

    fun config(p: Preset) = FeedConfig(id = feedId(p), name = p.name, kind = FeedKind.STIX_URL, url = p.url)
}
