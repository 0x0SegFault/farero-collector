// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.collect

import android.app.admin.DevicePolicyManager
import android.content.Context
import android.util.Log
import io.github.x0x0segfault.farero.store.Settings

/**
 * Turns the security and network logs on or off to match the settings, as device owner or as
 * a delegate of the device owner (see [Access]). Safe to call often.
 */
object Logging {
    private const val TAG = "FareroLogging"

    data class State(val mode: Access.Mode, val securityLog: Boolean, val networkLog: Boolean) {
        val hasLogs get() = securityLog || networkLog
    }

    fun apply(context: Context): State {
        val dpm = context.getSystemService(DevicePolicyManager::class.java)
        val rights = Access.of(context)
        if (!rights.anyLog) return State(rights.mode, false, false)
        val admin = Access.admin(context, rights)
        val wantNet = Settings(context).networkLogging
        if (rights.securityLog) {
            runCatching { if (!dpm.isSecurityLoggingEnabled(admin)) dpm.setSecurityLoggingEnabled(admin, true) }
                .onFailure { Log.w(TAG, "security logging", it) }
        }
        if (rights.networkLog) {
            runCatching { if (dpm.isNetworkLoggingEnabled(admin) != wantNet) dpm.setNetworkLoggingEnabled(admin, wantNet) }
                .onFailure { Log.w(TAG, "network logging", it) }
        }
        return State(
            mode = rights.mode,
            securityLog = rights.securityLog && runCatching { dpm.isSecurityLoggingEnabled(admin) }.getOrDefault(false),
            networkLog = rights.networkLog && runCatching { dpm.isNetworkLoggingEnabled(admin) }.getOrDefault(false),
        )
    }
}
