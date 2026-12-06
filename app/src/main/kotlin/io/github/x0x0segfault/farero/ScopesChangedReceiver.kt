// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import io.github.x0x0segfault.farero.collect.Logging
import io.github.x0x0segfault.farero.work.Work

/**
 * The device owner (an MDM) gave Farero new delegated scopes, or took them away. Turn the
 * logs on to match, and start the periodic scan.
 */
class ScopesChangedReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != ACTION) return
        val state = Logging.apply(context)
        if (state.hasLogs) {
            Work.schedulePeriodicScan(context)
            Work.scanNow(context)
        }
    }

    private companion object {
        const val ACTION = "android.app.action.APPLICATION_DELEGATION_SCOPES_CHANGED"
    }
}
