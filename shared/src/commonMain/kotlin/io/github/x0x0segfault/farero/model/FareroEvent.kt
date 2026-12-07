package io.github.x0x0segfault.farero.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * A normalized Android security event — the Farero event model.
 *
 * This is the on-device, serializable form of the contract defined in
 * farero-detect/schema/event-model.md. The collector fills it from a
 * SecurityLog.SecurityEvent; the on-device [io.github.x0x0segfault.farero.match.SigmaMatcher]
 * reads it; the SIEM forwarder serializes it to JSON.
 *
 * Every field name here is the event-model field name, so a rule written against the
 * model matches without translation. Property names serialize to snake_case to match
 * the schema exactly.
 */
@Serializable
data class FareroEvent(
    // Envelope
    val timestamp: String,
    @SerialName("event_id") val eventId: Long,
    val tag: String,
    val category: String,
    val source: String = "security_log",
    @SerialName("device_id") val deviceId: String,
    @SerialName("collector_version") val collectorVersion: String? = null,
    @SerialName("log_level") val logLevel: String? = null,

    // process
    @SerialName("process_name") val processName: String? = null,
    val pid: Int? = null,
    val uid: Int? = null,
    val seinfo: String? = null,
    @SerialName("apk_sha256") val apkSha256: String? = null,

    // package
    @SerialName("package_name") val packageName: String? = null,
    @SerialName("version_code") val versionCode: Long? = null,

    // admin
    @SerialName("cert_subject") val certSubject: String? = null,
    @SerialName("user_id") val userId: Int? = null,
    val outcome: String? = null,
    val restriction: String? = null,
    @SerialName("admin_package") val adminPackage: String? = null,
    val command: String? = null,
    val path: String? = null,
    val enabled: Boolean? = null,

    // auth
    @SerialName("password_complexity") val passwordComplexity: String? = null,

    // crypto
    @SerialName("key_alias") val keyAlias: String? = null,
    val reason: String? = null,

    // network
    val bssid: String? = null,
    val address: String? = null,

    // media
    @SerialName("mount_point") val mountPoint: String? = null,
    @SerialName("volume_label") val volumeLabel: String? = null,

    // system
    @SerialName("verified_boot_state") val verifiedBootState: String? = null,
    @SerialName("verity_mode") val verityMode: String? = null,

    // network_log: DNS_QUERY, NETWORK_CONNECT
    @SerialName("dns_query") val dnsQuery: String? = null,
    @SerialName("resolved_ips") val resolvedIps: List<String>? = null,
    @SerialName("resolved_count") val resolvedCount: Int? = null,
    @SerialName("dst_ip") val dstIp: String? = null,
    @SerialName("dst_port") val dstPort: Int? = null,

    // app_inventory: APP_INVENTORY
    val change: String? = null,
    @SerialName("app_label") val appLabel: String? = null,
    @SerialName("installer_package") val installerPackage: String? = null,
    @SerialName("signing_cert_sha1") val signingCertSha1: String? = null,
    @SerialName("signing_cert_sha256") val signingCertSha256: String? = null,
    @SerialName("first_install_time") val firstInstallTime: String? = null,
    @SerialName("system_app") val systemApp: Boolean? = null,
    @SerialName("launcher_visible") val launcherVisible: Boolean? = null,
    @SerialName("accessibility_service") val accessibilityService: Boolean? = null,
    @SerialName("device_admin") val deviceAdmin: Boolean? = null,
    @SerialName("notification_listener") val notificationListener: Boolean? = null,
    @SerialName("sms_receiver") val smsReceiver: Boolean? = null,
    @SerialName("call_receiver") val callReceiver: Boolean? = null,
    @SerialName("install_apps") val installApps: Boolean? = null,
    @SerialName("initiating_package") val initiatingPackage: String? = null,
    /** APP_INVENTORY: asks to draw over other apps (SYSTEM_ALERT_WINDOW). */
    @SerialName("overlay") val overlay: Boolean? = null,
    /** APP_INVENTORY: has a VPN service. */
    @SerialName("vpn_service") val vpnService: Boolean? = null,
    /** APP_INVENTORY: can act as an NFC card (host card emulation service). */
    @SerialName("hce_service") val hceService: Boolean? = null,
    /** APP_INVENTORY: is the default SMS app. */
    @SerialName("default_sms_app") val defaultSmsApp: Boolean? = null,
    @SerialName("input_method") val inputMethod: Boolean? = null,
    val permissions: List<String>? = null,

    // net_stats: APP_DATA_USAGE
    @SerialName("network_type") val networkType: String? = null,
    @SerialName("rx_bytes") val rxBytes: Long? = null,
    @SerialName("tx_bytes") val txBytes: Long? = null,
    @SerialName("period_start") val periodStart: String? = null,
    @SerialName("period_end") val periodEnd: String? = null,

    // posture: DEVICE_POSTURE
    @SerialName("adb_enabled") val adbEnabled: Boolean? = null,
    @SerialName("developer_options") val developerOptions: Boolean? = null,
    @SerialName("security_patch") val securityPatch: String? = null,
    @SerialName("security_patch_outdated") val securityPatchOutdated: Boolean? = null,
    @SerialName("build_date") val buildDate: String? = null,
    @SerialName("last_backup") val lastBackup: String? = null,
    @SerialName("user_ca_count") val userCaCount: Int? = null,
    @SerialName("auto_time") val autoTime: Boolean? = null,
    @SerialName("lock_secure") val lockSecure: Boolean? = null,
    @SerialName("user_ca_present") val userCaPresent: Boolean? = null,
    @SerialName("user_ca_names") val userCaNames: List<String>? = null,
    @SerialName("http_proxy") val httpProxy: String? = null,
    @SerialName("http_proxy_set") val httpProxySet: Boolean? = null,
    @SerialName("private_dns") val privateDns: String? = null,
    @SerialName("vpn_active") val vpnActive: Boolean? = null,
    @SerialName("device_owner_app") val deviceOwnerApp: String? = null,
    @SerialName("device_owner_other") val deviceOwnerOther: Boolean? = null,
    @SerialName("profile_owner_apps") val profileOwnerApps: List<String>? = null,
    @SerialName("profiles") val profiles: Int? = null,

    // bugreport / androidqf: APP_OP_USED, SYSTEM_CRASH
    @SerialName("app_op") val appOp: String? = null,
    @SerialName("app_op_mode") val appOpMode: String? = null,
    @SerialName("last_access_time") val lastAccessTime: String? = null,
    @SerialName("background_access") val backgroundAccess: Boolean? = null,
    @SerialName("crash_tag") val crashTag: String? = null,
    @SerialName("system_process") val systemProcess: Boolean? = null,
    @SerialName("power_mah") val powerMah: Double? = null,
    @SerialName("build_type") val buildType: String? = null,
    @SerialName("crash_signal") val crashSignal: String? = null,
    @SerialName("crash_code") val crashCode: String? = null,
    @SerialName("crash_cause") val crashCause: String? = null,
    @SerialName("crash_abort") val crashAbort: String? = null,
    @SerialName("crash_frame") val crashFrame: String? = null,
    @SerialName("crash_memory_error") val crashMemoryError: Boolean? = null,
    @SerialName("crash_missing_fix") val crashMissingFix: Boolean? = null,
    @SerialName("crash_missing_cves") val crashMissingCves: List<String>? = null,
    @SerialName("android_release") val androidRelease: String? = null,
    @SerialName("soc_manufacturer") val socManufacturer: String? = null,
    @SerialName("gpu_driver") val gpuDriver: String? = null,
    @SerialName("manufacturer") val manufacturer: String? = null,
    // input devices (bug report): INPUT_DEVICE
    @SerialName("input_name") val inputName: String? = null,
    @SerialName("input_bus") val inputBus: String? = null,
    @SerialName("input_vendor") val inputVendor: String? = null,
    @SerialName("input_product") val inputProduct: String? = null,
    @SerialName("keyboard") val keyboard: Boolean? = null,
    // USB_DEVICE: a device that connected to the phone as USB host (bug report logs).
    @SerialName("usb_vidpid") val usbVidpid: String? = null,
    // SECURITY_LOG_GAP: security-log events that Android dropped before Farero took them.
    @SerialName("log_missing_events") val logMissingEvents: Long? = null,
    @SerialName("log_first_id_after") val logFirstIdAfter: Long? = null,
    @SerialName("usb_vendor_id") val usbVendorId: String? = null,
    @SerialName("usb_product_id") val usbProductId: String? = null,
    @SerialName("usb_manufacturer") val usbManufacturer: String? = null,
    @SerialName("usb_product") val usbProduct: String? = null,
    @SerialName("usb_version") val usbVersion: String? = null,
    @SerialName("usb_source") val usbSource: String? = null,
    @SerialName("usb_log_time") val usbLogTime: String? = null,
    // BLUETOOTH_DEVICE: a paired (bonded) device from the bug report.
    @SerialName("bt_address") val btAddress: String? = null,
    @SerialName("bt_type") val btType: String? = null,
    @SerialName("bt_class") val btClass: String? = null,
    @SerialName("bt_name") val btName: String? = null,
    @SerialName("bt_kind") val btKind: String? = null,
    /** SMS_LINK: a link in an SMS or MMS of a backup, its host, and received or sent. */
    @SerialName("link_url") val linkUrl: String? = null,
    @SerialName("link_domain") val linkDomain: String? = null,
    @SerialName("sms_direction") val smsDirection: String? = null,
    @SerialName("exploited_fixes_missing") val exploitedFixesMissing: Boolean? = null,
    @SerialName("exploited_fixes_missing_count") val exploitedFixesMissingCount: Int? = null,
    @SerialName("exploited_fixes_missing_cves") val exploitedFixesMissingCves: List<String>? = null,
    @SerialName("crash_mte") val crashMte: Boolean? = null,
    @SerialName("crash_killed") val crashKilled: Boolean? = null,
    @SerialName("crash_null_deref") val crashNullDeref: Boolean? = null,

    // farero_alert: FARERO_ALERT, a hit of an on-phone rule, shipped like any event
    @SerialName("rule_id") val ruleId: String? = null,
    @SerialName("rule_level") val ruleLevel: String? = null,
    @SerialName("rule_detail") val ruleDetail: String? = null,
    @SerialName("matched_event_id") val matchedEventId: Long? = null,
    @SerialName("matched_tag") val matchedTag: String? = null,
    @SerialName("matched_source") val matchedSource: String? = null,
    /** DNS_QUERY (dns_vpn): Farero answered "no such name" because the domain is on an indicator list. */
    @SerialName("dns_blocked") val dnsBlocked: Boolean? = null,
    /** DNS_QUERY (dns_vpn): the indicator list and the name (family) that matched, when blocked. */
    @SerialName("ioc_list") val iocList: String? = null,
    @SerialName("ioc_name") val iocName: String? = null,
) {
    /**
     * Every value of a field, for matching: the elements of a list field, or the single
     * value. A rule on a list field (for example `resolved_ips`) matches when any element
     * matches, as in Sigma.
     */
    fun values(name: String): List<String> = when (name) {
        "resolved_ips" -> resolvedIps.orEmpty()
        "permissions" -> permissions.orEmpty()
        "user_ca_names" -> userCaNames.orEmpty()
        "profile_owner_apps" -> profileOwnerApps.orEmpty()
        else -> listOfNotNull(field(name))
    }

    /**
     * Value of a field by its event-model (snake_case) name, as a string, for the
     * matcher. Returns null when the field is absent. The matcher only does string
     * equality / in-list / not, so one string view of every field is enough.
     */
    fun field(name: String): String? = when (name) {
        "timestamp" -> timestamp
        "event_id" -> eventId.toString()
        "tag" -> tag
        "category" -> category
        "source" -> source
        "device_id" -> deviceId
        "log_level" -> logLevel
        "process_name" -> processName
        "pid" -> pid?.toString()
        "uid" -> uid?.toString()
        "seinfo" -> seinfo
        "apk_sha256" -> apkSha256
        "package_name" -> packageName
        "version_code" -> versionCode?.toString()
        "cert_subject" -> certSubject
        "user_id" -> userId?.toString()
        "outcome" -> outcome
        "restriction" -> restriction
        "admin_package" -> adminPackage
        "command" -> command
        "path" -> path
        "enabled" -> enabled?.toString()
        "password_complexity" -> passwordComplexity
        "key_alias" -> keyAlias
        "reason" -> reason
        "bssid" -> bssid
        "address" -> address
        "mount_point" -> mountPoint
        "volume_label" -> volumeLabel
        "verified_boot_state" -> verifiedBootState
        "verity_mode" -> verityMode
        "dns_query" -> dnsQuery
        "resolved_ips" -> resolvedIps?.joinToString(",")
        "resolved_count" -> resolvedCount?.toString()
        "dst_ip" -> dstIp
        "dst_port" -> dstPort?.toString()
        "change" -> change
        "app_label" -> appLabel
        "installer_package" -> installerPackage
        "signing_cert_sha1" -> signingCertSha1
        "signing_cert_sha256" -> signingCertSha256
        "first_install_time" -> firstInstallTime
        "system_app" -> systemApp?.toString()
        "launcher_visible" -> launcherVisible?.toString()
        "accessibility_service" -> accessibilityService?.toString()
        "device_admin" -> deviceAdmin?.toString()
        "notification_listener" -> notificationListener?.toString()
        "sms_receiver" -> smsReceiver?.toString()
        "call_receiver" -> callReceiver?.toString()
        "install_apps" -> installApps?.toString()
        "input_method" -> inputMethod?.toString()
        "permissions" -> permissions?.joinToString(",")
        "network_type" -> networkType
        "rx_bytes" -> rxBytes?.toString()
        "tx_bytes" -> txBytes?.toString()
        "period_start" -> periodStart
        "period_end" -> periodEnd
        "adb_enabled" -> adbEnabled?.toString()
        "developer_options" -> developerOptions?.toString()
        "security_patch" -> securityPatch
        "security_patch_outdated" -> securityPatchOutdated?.toString()
        "build_date" -> buildDate
        "last_backup" -> lastBackup
        "user_ca_count" -> userCaCount?.toString()
        "auto_time" -> autoTime?.toString()
        "lock_secure" -> lockSecure?.toString()
        "user_ca_present" -> userCaPresent?.toString()
        "user_ca_names" -> userCaNames?.joinToString(",")
        "http_proxy" -> httpProxy
        "http_proxy_set" -> httpProxySet?.toString()
        "private_dns" -> privateDns
        "vpn_active" -> vpnActive?.toString()
        "device_owner_app" -> deviceOwnerApp
        "device_owner_other" -> deviceOwnerOther?.toString()
        "profile_owner_apps" -> profileOwnerApps?.joinToString(",")
        "profiles" -> profiles?.toString()
        "app_op" -> appOp
        "app_op_mode" -> appOpMode
        "last_access_time" -> lastAccessTime
        "background_access" -> backgroundAccess?.toString()
        "crash_tag" -> crashTag
        "system_process" -> systemProcess?.toString()
        "power_mah" -> powerMah?.toString()
        "build_type" -> buildType
        "crash_signal" -> crashSignal
        "crash_code" -> crashCode
        "crash_cause" -> crashCause
        "crash_abort" -> crashAbort
        "crash_frame" -> crashFrame
        "crash_memory_error" -> crashMemoryError?.toString()
        "crash_missing_fix" -> crashMissingFix?.toString()
        "crash_missing_cves" -> crashMissingCves?.joinToString(",")
        "android_release" -> androidRelease
        "soc_manufacturer" -> socManufacturer
        "gpu_driver" -> gpuDriver
        "manufacturer" -> manufacturer
        "input_name" -> inputName
        "input_bus" -> inputBus
        "input_vendor" -> inputVendor
        "input_product" -> inputProduct
        "keyboard" -> keyboard?.toString()
        "usb_vidpid" -> usbVidpid
        "log_missing_events" -> logMissingEvents?.toString()
        "log_first_id_after" -> logFirstIdAfter?.toString()
        "usb_vendor_id" -> usbVendorId
        "usb_product_id" -> usbProductId
        "usb_manufacturer" -> usbManufacturer
        "usb_product" -> usbProduct
        "usb_version" -> usbVersion
        "usb_source" -> usbSource
        "usb_log_time" -> usbLogTime
        "bt_address" -> btAddress
        "bt_type" -> btType
        "bt_class" -> btClass
        "bt_name" -> btName
        "bt_kind" -> btKind
        "link_url" -> linkUrl
        "link_domain" -> linkDomain
        "sms_direction" -> smsDirection
        "exploited_fixes_missing" -> exploitedFixesMissing?.toString()
        "exploited_fixes_missing_count" -> exploitedFixesMissingCount?.toString()
        "exploited_fixes_missing_cves" -> exploitedFixesMissingCves?.joinToString(",")
        "crash_mte" -> crashMte?.toString()
        "crash_killed" -> crashKilled?.toString()
        "crash_null_deref" -> crashNullDeref?.toString()
        "initiating_package" -> initiatingPackage
        "overlay" -> overlay?.toString()
        "vpn_service" -> vpnService?.toString()
        "hce_service" -> hceService?.toString()
        "default_sms_app" -> defaultSmsApp?.toString()
        "rule_id" -> ruleId
        "rule_level" -> ruleLevel
        "rule_detail" -> ruleDetail
        "matched_event_id" -> matchedEventId?.toString()
        "matched_tag" -> matchedTag
        "matched_source" -> matchedSource
        "dns_blocked" -> dnsBlocked?.toString()
        "ioc_list" -> iocList
        "ioc_name" -> iocName
        else -> null
    }
}
