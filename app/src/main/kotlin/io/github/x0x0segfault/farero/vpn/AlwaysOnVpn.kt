// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.vpn

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import io.github.x0x0segfault.farero.FareroAdminReceiver

/**
 * Optional always-on VPN, set by Farero as Device Owner. The user picks a VPN app they
 * already use (WireGuard, OpenVPN, ...). With lockdown on, the phone sends NO traffic
 * outside that tunnel, so events reach a SIEM on a private network and never cross the
 * open internet. Farero does not ship its own VPN.
 */
object AlwaysOnVpn {

    data class VpnApp(val packageName: String, val label: String)

    /** Installed apps that offer a VPN service (needs the <queries> entry in the manifest). */
    fun installedVpnApps(context: Context): List<VpnApp> {
        val pm = context.packageManager
        return pm.queryIntentServices(Intent(VpnService.SERVICE_INTERFACE), PackageManager.GET_META_DATA)
            .map { it.serviceInfo.packageName }
            .distinct()
            .filter { it != context.packageName }
            .map { pkg ->
                val label = runCatching {
                    pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString()
                }.getOrDefault(pkg)
                VpnApp(pkg, label)
            }
            .sortedBy { it.label.lowercase() }
    }

    /** The VPN package currently set as always-on, or null. Null when not Device Owner. */
    fun current(context: Context): String? = runCatching {
        dpm(context).getAlwaysOnVpnPackage(admin(context))
    }.getOrNull()

    /**
     * Sets (or clears, when [packageName] is null) the always-on VPN. Returns null on success
     * or a short reason on failure (not Device Owner, app not installed, app not always-on
     * capable).
     */
    fun apply(context: Context, packageName: String?, lockdown: Boolean): String? {
        val dpm = dpm(context)
        if (!dpm.isDeviceOwnerApp(context.packageName)) return "not device owner"
        return try {
            dpm.setAlwaysOnVpnPackage(admin(context), packageName, packageName != null && lockdown)
            null
        } catch (e: PackageManager.NameNotFoundException) {
            "VPN app not installed"
        } catch (e: UnsupportedOperationException) {
            "this VPN app does not support always-on"
        } catch (e: SecurityException) {
            "not allowed: ${e.message}"
        }
    }

    private fun dpm(c: Context) = c.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
    private fun admin(c: Context) = ComponentName(c, FareroAdminReceiver::class.java)
}
