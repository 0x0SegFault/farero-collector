// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.collect

import android.Manifest
import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import android.provider.Telephony
import android.view.inputmethod.InputMethodManager
import io.github.x0x0segfault.farero.hunt.CaptureReader
import io.github.x0x0segfault.farero.inventory.AppInfo
import io.github.x0x0segfault.farero.inventory.Inventory
import io.github.x0x0segfault.farero.inventory.Posture
import java.security.MessageDigest
import java.time.Instant

/**
 * Reads what stalkerware cannot hide from the package manager: each installed app, who
 * installed it, its signing certificate, and the powers it holds (accessibility, device
 * admin, notification access, keyboard). Needs QUERY_ALL_PACKAGES to see every app.
 */
object AppScanner {

    fun scan(context: Context): List<AppInfo> {
        val pm = context.packageManager
        val flags = PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNING_CERTIFICATES
        val packages: List<PackageInfo> = if (Build.VERSION.SDK_INT >= 33) {
            pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            @Suppress("DEPRECATION") pm.getInstalledPackages(flags)
        }
        val launcher = launcherPackages(pm)
        val a11y = secureComponents(context, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)
        // Not a public constant; readable on the Android versions we tested. Null = unknown.
        val listeners = secureComponentsOrNull(context, "enabled_notification_listeners")
        val admins = context.getSystemService(DevicePolicyManager::class.java).activeAdmins
            .orEmpty().map { it.packageName }.toSet()
        val imes = context.getSystemService(InputMethodManager::class.java).enabledInputMethodList
            .map { it.packageName }.toSet()
        val smsReceivers = receivers(pm, SMS_ACTIONS)
        val callReceivers = receivers(pm, CALL_ACTIONS)
        val vpnServices = services(pm, VPN_ACTION)
        val hceServices = services(pm, HCE_ACTION)
        // Public and needs no right. Null when the phone has no SMS (some tablets).
        val defaultSms = runCatching { Telephony.Sms.getDefaultSmsPackage(context) }.getOrNull()

        return packages.map { p ->
            val app = p.applicationInfo
            val cert = p.signingInfo?.apkContentsSigners?.firstOrNull()?.toByteArray()
            AppInfo(
                packageName = p.packageName,
                label = app?.let { runCatching { pm.getApplicationLabel(it).toString() }.getOrNull() },
                versionCode = p.longVersionCode,
                installer = installer(pm, p.packageName),
                initiatingPackage = initiating(pm, p.packageName),
                certSha1 = cert?.let { hex("SHA-1", it) },
                certSha256 = cert?.let { hex("SHA-256", it) },
                firstInstallTime = Instant.ofEpochMilli(p.firstInstallTime).toString(),
                systemApp = app != null && (app.flags and ApplicationInfo.FLAG_SYSTEM) != 0,
                launcherVisible = p.packageName in launcher,
                accessibilityService = p.packageName in a11y,
                deviceAdmin = p.packageName in admins,
                notificationListener = listeners?.let { p.packageName in it },
                inputMethod = p.packageName in imes,
                permissions = p.requestedPermissions.orEmpty().mapNotNull(Inventory::shortSensitive).distinct().sorted(),
                smsReceiver = p.packageName in smsReceivers,
                callReceiver = p.packageName in callReceivers,
                installApps = p.requestedPermissions.orEmpty().contains(Manifest.permission.REQUEST_INSTALL_PACKAGES),
                overlay = p.requestedPermissions.orEmpty().contains(Manifest.permission.SYSTEM_ALERT_WINDOW),
                vpnService = vpnServices?.let { p.packageName in it },
                hceService = hceServices?.let { p.packageName in it },
                defaultSmsApp = defaultSms?.let { p.packageName == it } ?: false,
            )
        }
    }

    fun posture(context: Context): Posture {
        val cr = context.contentResolver
        val dpm = context.getSystemService(DevicePolicyManager::class.java)
        val rights = Access.of(context)
        // CAs added by the user or an app: any app may read their names in AndroidCAStore.
        val userCas = userCaNames()
        val caCount = userCas?.size ?: if (rights.caCerts) {
            runCatching { dpm.getInstalledCaCerts(Access.admin(context, rights)).size }.getOrNull()
        } else null
        val net = network(context)
        val own = context.packageName
        val admins = runCatching { dpm.activeAdmins.orEmpty().map { it.packageName }.distinct() }.getOrDefault(emptyList())
        val deviceOwner = admins.firstOrNull { it != own && runCatching { dpm.isDeviceOwnerApp(it) }.getOrDefault(false) }
        val profileOwners = admins.filter { it != own && runCatching { dpm.isProfileOwnerApp(it) }.getOrDefault(false) }
        val profiles = runCatching { context.getSystemService(android.os.UserManager::class.java).userProfiles.size }.getOrNull()
        return Posture(
            adbEnabled = Settings.Global.getInt(cr, Settings.Global.ADB_ENABLED, 0) == 1,
            developerOptions = Settings.Global.getInt(cr, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1,
            securityPatch = Build.VERSION.SECURITY_PATCH.takeIf { it.isNotBlank() },
            userCaCount = caCount,
            autoTime = Settings.Global.getInt(cr, Settings.Global.AUTO_TIME, 1) == 1,
            lockSecure = context.getSystemService(KeyguardManager::class.java).isDeviceSecure,
            userCaNames = userCas.orEmpty().take(20),
            httpProxy = net.proxy, privateDns = net.privateDns, vpnActive = net.otherVpn,
            deviceOwnerOther = deviceOwner, profileOwnerOther = profileOwners, profiles = profiles,
        ).let { p ->
            val miss = runCatching {
                val v = CaptureReader.vulns(context)
                v.missing(p.securityPatch, Build.VERSION.RELEASE, v.vendorsOf(if (Build.VERSION.SDK_INT >= 31) Build.SOC_MANUFACTURER else null, null, Build.MANUFACTURER))
            }.getOrDefault(emptyList())
            p.copy(androidRelease = Build.VERSION.RELEASE, exploitedMissing = miss.map { it.cve }.takeLast(10),
                exploitedMissingCount = miss.size)
        }.also { if (io.github.x0x0segfault.farero.BuildConfig.DEBUG) android.util.Log.d("FareroScan", "posture $it") }
    }

    /** Names of the user-added CA certificates, or null when the store cannot be read. */
    private fun userCaNames(): List<String>? = runCatching {
        val ks = java.security.KeyStore.getInstance("AndroidCAStore").apply { load(null) }
        ks.aliases().toList().filter { it.startsWith("user:") }.map { alias ->
            val c = ks.getCertificate(alias) as? java.security.cert.X509Certificate
            c?.subjectX500Principal?.name?.let { dn -> Regex("CN=([^,]+)").find(dn)?.groupValues?.get(1) ?: dn } ?: alias
        }.sorted()
    }.getOrNull()

    private data class Net(val proxy: String?, val privateDns: String?, val otherVpn: Boolean?)

    /** Proxy, Private DNS and VPN of the networks the phone uses now. */
    private fun network(context: Context): Net = runCatching {
        val cm = context.getSystemService(android.net.ConnectivityManager::class.java)
        val proxy = cm.defaultProxy?.let { p ->
            if (p.pacFileUrl != null && p.pacFileUrl != android.net.Uri.EMPTY) p.pacFileUrl.toString()
            else p.host?.takeIf { it.isNotBlank() }?.let { "$it:${p.port}" }
        }
        val lp = cm.activeNetwork?.let { cm.getLinkProperties(it) }
        val privateDns = lp?.takeIf { it.isPrivateDnsActive }?.privateDnsServerName
        @Suppress("DEPRECATION")
        val vpn = cm.allNetworks.any { n ->
            cm.getNetworkCapabilities(n)?.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN) == true
        } && !io.github.x0x0segfault.farero.dns.DnsVpnService.running
        Net(proxy, privateDns, vpn)
    }.getOrDefault(Net(null, null, null))

    private fun launcherPackages(pm: PackageManager): Set<String> {
        val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val list = if (Build.VERSION.SDK_INT >= 33) {
            pm.queryIntentActivities(intent, PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_ALL.toLong()))
        } else {
            @Suppress("DEPRECATION") pm.queryIntentActivities(intent, PackageManager.MATCH_ALL)
        }
        return list.mapNotNull { it.activityInfo?.packageName }.toSet()
    }

    private val SMS_ACTIONS = listOf("android.provider.Telephony.SMS_RECEIVED", "android.provider.Telephony.SMS_DELIVER")
    private val CALL_ACTIONS = listOf("android.intent.action.PHONE_STATE", "android.intent.action.NEW_OUTGOING_CALL")

    /**
     * Packages with a manifest receiver for one of [actions], also a receiver that is turned
     * off: the app can turn it on at any time, and the bug report (dumpsys package) lists it
     * too. Found with farero-atomics A024.
     */
    private fun receivers(pm: PackageManager, actions: List<String>): Set<String> = actions.flatMap { action ->
        val intent = Intent(action)
        val flags = PackageManager.MATCH_ALL or PackageManager.MATCH_DISABLED_COMPONENTS
        runCatching {
            if (Build.VERSION.SDK_INT >= 33) {
                pm.queryBroadcastReceivers(intent, PackageManager.ResolveInfoFlags.of(flags.toLong()))
            } else {
                @Suppress("DEPRECATION") pm.queryBroadcastReceivers(intent, flags)
            }
        }.getOrDefault(emptyList()).mapNotNull { it.activityInfo?.packageName }
    }.toSet()

    private const val VPN_ACTION = "android.net.VpnService"
    private const val HCE_ACTION = "android.nfc.cardemulation.action.HOST_APDU_SERVICE"

    /**
     * Packages with a service for [action], also a turned-off one (as [receivers]). The bug
     * report lists the same services. Null when the package manager does not answer.
     */
    private fun services(pm: PackageManager, action: String): Set<String>? = runCatching {
        val intent = Intent(action)
        val flags = PackageManager.MATCH_ALL or PackageManager.MATCH_DISABLED_COMPONENTS
        if (Build.VERSION.SDK_INT >= 33) {
            pm.queryIntentServices(intent, PackageManager.ResolveInfoFlags.of(flags.toLong()))
        } else {
            @Suppress("DEPRECATION") pm.queryIntentServices(intent, flags)
        }
    }.getOrNull()?.mapNotNull { it.serviceInfo?.packageName }?.toSet()

    private fun installer(pm: PackageManager, pkg: String): String? = runCatching {
        if (Build.VERSION.SDK_INT >= 30) pm.getInstallSourceInfo(pkg).installingPackageName
        else @Suppress("DEPRECATION") pm.getInstallerPackageName(pkg)
    }.getOrNull()

    /** The app that started the install, also when the installer name was faked. */
    private fun initiating(pm: PackageManager, pkg: String): String? = if (Build.VERSION.SDK_INT >= 30) {
        runCatching { pm.getInstallSourceInfo(pkg).initiatingPackageName }.getOrNull()
    } else null

    private fun secureComponents(context: Context, key: String): Set<String> =
        secureComponentsOrNull(context, key).orEmpty()

    private fun secureComponentsOrNull(context: Context, key: String): Set<String>? {
        val raw = runCatching { Settings.Secure.getString(context.contentResolver, key) }.getOrNull() ?: return null
        return raw.split(':').mapNotNull { ComponentName.unflattenFromString(it)?.packageName }.toSet()
    }

    private fun hex(algorithm: String, bytes: ByteArray): String =
        MessageDigest.getInstance(algorithm).digest(bytes).joinToString("") { "%02X".format(it) }
}
