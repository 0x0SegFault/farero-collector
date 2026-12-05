// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.match

import android.content.Context
import kotlinx.serialization.json.Json

/**
 * Loads the bundled on-device rule subset (`assets/farero-rules.json`). The rules are a
 * build-time dependency vendored from farero-detect, not a runtime fetch, so the app stays
 * offline-first and the build stays reproducible.
 */
object Rules {
    private val json = Json { ignoreUnknownKeys = true }

    @Volatile private var cached: RuleSet? = null

    fun load(context: Context): RuleSet {
        cached?.let { return it }
        val text = context.applicationContext.assets.open("farero-rules.json")
            .bufferedReader().use { it.readText() }
        return json.decodeFromString(RuleSet.serializer(), text).also { cached = it }
    }
}
