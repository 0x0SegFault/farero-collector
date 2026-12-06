// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.debug

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.Uri
import io.github.x0x0segfault.farero.hunt.CaptureReader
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
 * HUNT runs Hunt (the same code as the file picker) on files/atomics/capture.zip and writes
 * the flags to files/atomics/hunt.ndjson. The runner copies the bug report there first.
 */
class AtomicsReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        when (intent.action) {
            SCAN -> Work.scanNow(context)
            HUNT -> {
                val pending = goAsync()
                Thread {
                    try {
                        hunt(context)
                    } finally {
                        pending.finish()
                    }
                }.start()
            }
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

    private fun hunt(context: Context) {
        val dir = File(context.filesDir, "atomics").apply { mkdirs() }
        val out = runCatching { CaptureReader.read(context, Uri.fromFile(File(dir, "capture.zip"))) }
        File(dir, "hunt.ndjson").writeText(
            out.fold(
                onSuccess = { r ->
                    r.summary.flags.joinToString("") { f ->
                        buildJsonObject {
                            put("rule_id", f.ruleId); put("level", f.level); put("package_name", f.packageName)
                            put("timestamp", f.time); put("tag", f.tag)
                        }.toString() + "\n"
                    }
                },
                onFailure = { e -> buildJsonObject { put("error", e.toString()) }.toString() + "\n" },
            ),
        )
        File(dir, "hunt.done").writeText(if (out.isSuccess) "ok\n" else "error\n")
    }

    companion object {
        const val HUNT = "io.github.x0x0segfault.farero.debug.HUNT"
        const val SCAN = "io.github.x0x0segfault.farero.debug.SCAN"
        const val EXPORT = "io.github.x0x0segfault.farero.debug.EXPORT"
    }
}
