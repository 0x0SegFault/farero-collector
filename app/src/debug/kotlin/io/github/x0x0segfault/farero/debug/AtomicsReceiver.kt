// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.debug

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import io.github.x0x0segfault.farero.model.FareroEvent
import io.github.x0x0segfault.farero.store.EventStore
import io.github.x0x0segfault.farero.work.Work
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.io.File

/**
 * Debug builds only. Lets the farero-atomics runner drive the app from adb:
 *
 *   adb shell am broadcast -a io.github.x0x0segfault.farero.debug.SCAN -p io.github.x0x0segfault.farero
 *   adb shell am broadcast -a io.github.x0x0segfault.farero.debug.EXPORT -p io.github.x0x0segfault.farero --el since <epoch s>
 *   adb exec-out run-as io.github.x0x0segfault.farero cat files/atomics/events.ndjson
 *
 * EXPORT writes the events and the alerts since a time to files/atomics/.
 */
class AtomicsReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        when (intent.action) {
            SCAN -> Work.scanNow(context)
            EXPORT -> {
                val pending = goAsync()
                Thread {
                    try {
                        export(context, intent.getLongExtra("since", 0L))
                    } finally {
                        pending.finish()
                    }
                }.start()
            }
        }
    }

    private fun export(context: Context, since: Long) {
        val store = EventStore.get(context)
        val dir = File(context.filesDir, "atomics").apply { mkdirs() }
        val events = store.eventsBetween(since, null)
        File(dir, "events.ndjson").writeText(
            events.joinToString("") { EventStore.json.encodeToString(FareroEvent.serializer(), it) + "\n" },
        )
        val alerts = store.allAlerts().filter { it.createdAt >= since * 1000 }
        File(dir, "alerts.ndjson").writeText(
            alerts.joinToString("") { a ->
                buildJsonObject {
                    put("rule_id", a.ruleId); put("level", a.level); put("tag", a.tag)
                    put("timestamp", a.timestamp); put("detail", a.detail)
                }.toString() + "\n"
            },
        )
        File(dir, "done").writeText("${events.size} ${alerts.size}\n")
    }

    companion object {
        const val SCAN = "io.github.x0x0segfault.farero.debug.SCAN"
        const val EXPORT = "io.github.x0x0segfault.farero.debug.EXPORT"
    }
}
