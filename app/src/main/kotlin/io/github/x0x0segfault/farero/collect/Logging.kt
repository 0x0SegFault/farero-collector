// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.collect

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.util.Log
import io.github.x0x0segfault.farero.FareroAdminReceiver
import io.github.x0x0segfault.farero.store.Settings

/** Turns the Device Owner logs on or off to match the settings. Safe to call often. */
object Logging {
    private const val TAG = "FareroLogging"

    data class State(val deviceOwner: Boolean, val securityLog: Boolean, val networkLog: Boolean)

    fun apply(context: Context): State {
        val dpm = context.getSystemService(DevicePolicyManager::class.java)
        val admin = ComponentName(context, FareroAdminReceiver::class.java)
        if (!dpm.isDeviceOwnerApp(context.packageName)) return State(false, false, false)
        val wantNet = Settings(context).networkLogging
        runCatching { if (!dpm.isSecurityLoggingEnabled(admin)) dpm.setSecurityLoggingEnabled(admin, true) }
            .onFailure { Log.w(TAG, "security logging", it) }
        runCatching { if (dpm.isNetworkLoggingEnabled(admin) != wantNet) dpm.setNetworkLoggingEnabled(admin, wantNet) }
            .onFailure { Log.w(TAG, "network logging", it) }
        return State(
            deviceOwner = true,
            securityLog = runCatching { dpm.isSecurityLoggingEnabled(admin) }.getOrDefault(false),
            networkLog = runCatching { dpm.isNetworkLoggingEnabled(admin) }.getOrDefault(false),
        )
    }
}
