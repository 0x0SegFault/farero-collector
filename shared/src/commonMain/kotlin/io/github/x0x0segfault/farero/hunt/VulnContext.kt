// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.hunt

import io.github.x0x0segfault.farero.model.FareroEvent
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonPrimitive

/**
 * Which Android bugs exploited in the wild the phone is not patched for (farero-vulns.json,
 * from the Android Security Bulletins and CISA KEV), and whether a crash is in a part of
 * Android that has one of them. Same logic as farero-detect scripts/vulnctx.py.
 */
class VulnContext(text: String) {
    @Serializable
    data class Vuln(val cve: String, val fixed: Map<String, String>, val areas: List<String> = emptyList(), val bug: String? = null, val vendor: String? = null)

    @Serializable
    private data class File(val vulns: List<Vuln>, @kotlinx.serialization.SerialName("process_areas") val processAreas: List<JsonElement>)

    private val file = Json { ignoreUnknownKeys = true }.decodeFromString(File.serializer(), text)
    val vulns: List<Vuln> get() = file.vulns
    private val processAreas: List<Pair<String, List<String>>> = file.processAreas.map { e ->
        val a = e.jsonArray
        a[0].jsonPrimitive.content to (a[1] as JsonArray).map { it.jsonPrimitive.content }
    }

    /** The patch level that fixes [v] on [release], or null when the bug does not apply. */
    fun fixLevel(v: Vuln, release: String?): String? =
        release?.let { v.fixed[it] } ?: v.fixed[""]

    /**
     * The exploited bugs [patch] lacks the fix of. A bug in one chip vendor's code counts only
     * when the phone is known to have that vendor ([vendors]).
     */
    fun missing(patch: String?, release: String?, vendors: Set<String> = emptySet()): List<Vuln> {
        if (patch == null || !DATE.matches(patch)) return emptyList()
        return vulns.filter { v ->
            fixLevel(v, release)?.let { patch < it } == true && (v.vendor == null || v.vendor in vendors)
        }
    }

    /** Same as vulnctx.vendors_of in farero-detect. */
    fun vendorsOf(soc: String?, gpu: String?, maker: String?): Set<String> = buildSet {
        when (soc?.lowercase()) { "qualcomm", "qti" -> add("qualcomm"); "mediatek" -> add("mediatek") }
        if (gpu?.lowercase() == "mali") add("arm-mali")
        when (maker?.lowercase()) { "google" -> add("google-pixel"); "samsung" -> add("samsung") }
    }

    fun areasOf(process: String?): Set<String> =
        if (process == null) emptySet() else processAreas.filter { process.contains(it.first) }.flatMap { it.second }.toSet()

    fun enrichPosture(e: FareroEvent): FareroEvent {
        val miss = missing(e.securityPatch, e.androidRelease, vendorsOf(e.socManufacturer, e.gpuDriver, e.manufacturer))
        return e.copy(exploitedFixesMissing = miss.isNotEmpty(), exploitedFixesMissingCount = miss.size,
            exploitedFixesMissingCves = miss.map { it.cve }.takeLast(MAX_CVES).ifEmpty { null })
    }

    fun enrichCrash(e: FareroEvent, patch: String?, release: String?, vendors: Set<String> = emptySet()): FareroEvent {
        val areas = areasOf(e.processName)
        val hits = missing(patch, release, vendors).filter { v -> v.areas.any { it in areas } }
        return e.copy(crashMissingFix = hits.isNotEmpty(), crashMissingCves = hits.map { it.cve }.takeLast(MAX_CVES).ifEmpty { null })
    }

    /** Adds the context to the posture and crash events of one capture. */
    fun enrich(events: List<FareroEvent>): List<FareroEvent> {
        val posture = events.firstOrNull { it.tag == "DEVICE_POSTURE" } ?: return events
        return events.map {
            when (it.tag) {
                "DEVICE_POSTURE" -> if (it === posture) enrichPosture(it) else it
                "SYSTEM_CRASH" -> enrichCrash(it, posture.securityPatch, posture.androidRelease,
                    vendorsOf(posture.socManufacturer, posture.gpuDriver, posture.manufacturer))
                else -> it
            }
        }
    }

    companion object {
        const val MAX_CVES = 10
        private val DATE = Regex("""\d{4}-\d\d-\d\d""")
    }
}
