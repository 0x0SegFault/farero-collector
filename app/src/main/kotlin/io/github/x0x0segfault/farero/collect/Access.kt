// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.collect

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.os.Build
import io.github.x0x0segfault.farero.FareroAdminReceiver

/**
 * What Farero may read, and how it got the right.
 *
 * - DEVICE_OWNER: Farero is the device owner (set with adb, or with a QR code at setup).
 * - DELEGATE: another app is the device owner (an MDM such as Fleet, or any app that uses
 *   the Android Management API) and gave Farero the "security logging" and/or "network
 *   logging" scopes (security log: Android 12+; network log: Android 10+). Farero then
 *   calls the same APIs with a null admin.
 * - NONE: no log access. The app scan and the device settings still work.
 */
object Access {
    enum class Mode { DEVICE_OWNER, DELEGATE, NONE }

    data class Rights(
        val mode: Mode,
        val securityLog: Boolean,
        val networkLog: Boolean,
        /** May list the installed CA certificates (device owner, or the cert-install scope). */
        val caCerts: Boolean,
    ) {
        val anyLog get() = securityLog || networkLog
    }

    fun of(context: Context): Rights {
        val dpm = context.getSystemService(DevicePolicyManager::class.java)
        if (dpm.isDeviceOwnerApp(context.packageName)) return Rights(Mode.DEVICE_OWNER, true, true, true)
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return Rights(Mode.NONE, false, false, false)
        val scopes = runCatching { dpm.getDelegatedScopes(null, context.packageName) }.getOrNull().orEmpty()
        val sec = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && DevicePolicyManager.DELEGATION_SECURITY_LOGGING in scopes
        val net = DevicePolicyManager.DELEGATION_NETWORK_LOGGING in scopes
        val certs = DevicePolicyManager.DELEGATION_CERT_INSTALL in scopes
        val mode = if (sec || net || certs) Mode.DELEGATE else Mode.NONE
        return Rights(mode, sec, net, certs)
    }

    /** The admin to pass to DevicePolicyManager: our receiver as device owner, null as a delegate. */
    fun admin(context: Context, rights: Rights = of(context)): ComponentName? =
        if (rights.mode == Mode.DEVICE_OWNER) ComponentName(context, FareroAdminReceiver::class.java) else null
}
