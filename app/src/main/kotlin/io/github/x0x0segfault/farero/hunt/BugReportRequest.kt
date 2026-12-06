// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.hunt

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.net.Uri
import android.provider.Settings
import io.github.x0x0segfault.farero.FareroAdminReceiver
import kotlinx.coroutines.flow.MutableStateFlow

/**
 * Starts a bug report from the app. As device owner, Farero asks Android for one directly:
 * Android shows a notice, the user taps Share, and [FareroAdminReceiver] gets the file. Without
 * device owner, Android lets only the user start a bug report, so the app opens the right
 * settings screen instead.
 */
object BugReportRequest {

    /** A bug report Android gave to the admin receiver, waiting for the screen to check it. */
    val ready = MutableStateFlow<Uri?>(null)

    /** Set when Android could not make or share the bug report. */
    val failed = MutableStateFlow(false)

    fun canRequest(context: Context): Boolean =
        context.getSystemService(DevicePolicyManager::class.java).isDeviceOwnerApp(context.packageName)

    /** True when Android accepted the request. The user must still allow it in the notice. */
    fun request(context: Context): Boolean = runCatching {
        failed.value = false
        context.getSystemService(DevicePolicyManager::class.java)
            .requestBugreport(ComponentName(context, FareroAdminReceiver::class.java))
    }.getOrDefault(false)

    fun developerOptionsOn(context: Context): Boolean =
        Settings.Global.getInt(context.contentResolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1
}
