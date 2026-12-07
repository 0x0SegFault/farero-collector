// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.report

import android.content.Context
import io.github.x0x0segfault.farero.R
import io.github.x0x0segfault.farero.detect.ExploitTraces

/**
 * Every text a report or an alert needs, as plain values. The Android version comes from
 * string resources ([fromResources]); tests pass their own, so the report layout is tested
 * on a plain JVM.
 */
data class ReportTexts(
    val title: String,
    val appLine: String,            // "Farero Collector 0.1.0"
    val deviceLine: String,         // "Device id: %1$s (random, not a hardware id)"
    val periodLine: String,         // "Period: %1$s to %2$s (UTC)"
    val allTime: String,            // "the first event" / "the last event"
    val madeLine: String,           // "Made: %1$s (UTC)"
    val summaryHeading: String,
    val summaryLine: String,        // "Events: %1$d. Flags: %2$d. Notable events: %3$d."
    val lookHeading: String,
    val nothingNotable: String,
    val flagsHeading: String,
    val noFlags: String,
    val timelineHeading: String,
    val notesHeading: String,
    val notes: List<String>,
    val signalLabel: (Signal) -> String,
    val signalMeaning: (Signal) -> String,
    val ruleTitle: (String) -> String,
    val ruleAdvice: (String) -> String,
) {
    companion object {
        fun fromResources(c: Context, appVersion: String) = ReportTexts(
            title = c.getString(R.string.report_title),
            appLine = c.getString(R.string.report_app_line, c.getString(R.string.app_name), appVersion),
            deviceLine = c.getString(R.string.report_device_line),
            periodLine = c.getString(R.string.report_period_line),
            allTime = c.getString(R.string.report_all_time),
            madeLine = c.getString(R.string.report_made_line),
            summaryHeading = c.getString(R.string.report_summary),
            summaryLine = c.getString(R.string.report_summary_line),
            lookHeading = c.getString(R.string.report_look),
            nothingNotable = c.getString(R.string.report_nothing_notable),
            flagsHeading = c.getString(R.string.report_flags),
            noFlags = c.getString(R.string.report_no_flags),
            timelineHeading = c.getString(R.string.report_timeline),
            notesHeading = c.getString(R.string.report_notes),
            notes = listOf(
                c.getString(R.string.report_note_batches),
                c.getString(R.string.report_note_absence),
                c.getString(R.string.report_note_safety),
            ),
            signalLabel = { c.getString(signalLabelRes(it)) },
            signalMeaning = { c.getString(signalMeaningRes(it)) },
            ruleTitle = { id -> ruleTitleRes(id)?.let(c::getString) ?: id },
            ruleAdvice = { id -> ruleAdviceRes(id)?.let(c::getString).orEmpty() },
        )

        fun ruleTitleRes(id: String): Int? = when (id) {
            "farero_cert_authority_installed" -> R.string.rule_ca_title
            "farero_verified_boot_not_green" -> R.string.rule_boot_title
            "farero_unknown_sources_restriction_removed" -> R.string.rule_unknown_sources_title
            "farero_keyguard_bruteforce" -> R.string.rule_bruteforce_title
            "farero_dns_stalkerware_domain" -> R.string.rule_dns_stalkerware_title
            "farero_connect_stalkerware_ip" -> R.string.rule_connect_stalkerware_title
            "farero_app_stalkerware_package", "farero_pkg_install_stalkerware" -> R.string.rule_app_stalkerware_title
            "farero_app_stalkerware_cert" -> R.string.rule_app_cert_title
            "farero_process_known_bad_apk" -> R.string.rule_known_bad_apk_title
            "farero_app_hidden_accessibility" -> R.string.rule_hidden_a11y_title
            "farero_app_sideloaded_admin" -> R.string.rule_sideloaded_admin_title
            "farero_posture_adb_enabled" -> R.string.rule_adb_enabled_title
            "farero_dns_feed_domain", "farero_dns_feed_resolved_ip" -> R.string.rule_feed_domain_title
            "farero_connect_feed_ip" -> R.string.rule_feed_ip_title
            "farero_app_feed_package", "farero_app_feed_cert_sha1", "farero_app_feed_cert_sha256" -> R.string.rule_feed_app_title
            "farero_process_feed_apk" -> R.string.rule_feed_apk_title
            ExploitTraces.UNLOCK_WITHOUT_AUTH -> R.string.rule_unlock_no_auth_title
            ExploitTraces.ADB_WHILE_LOCKED -> R.string.rule_adb_locked_title
            ExploitTraces.RESTART_WITHOUT_SHUTDOWN -> R.string.rule_restart_no_shutdown_title
            ExploitTraces.BROWSER_HTTP_THEN_NEW_DOMAIN -> R.string.rule_browser_http_title
            "farero_app_installed_by_browser" -> R.string.rule_browser_install_title
            "farero_restart_burst" -> R.string.rule_restart_burst_title
            "farero_key_integrity_violation", "farero_crypto_self_test_failed" -> R.string.rule_key_tamper_title
            "farero_logging_stopped" -> R.string.rule_logging_stopped_title
            "farero_appop_sideloaded_mic_camera" -> R.string.rule_appop_sideloaded_title
            "farero_appop_sideloaded_sms" -> R.string.rule_appop_sms_title
            "farero_appop_background_mic_camera" -> R.string.rule_appop_background_title
            "farero_crash_system_server" -> R.string.rule_crash_system_title
            "farero_crash_tombstone_system" -> R.string.rule_crash_tombstone_title
            "farero_input_usb_keyboard" -> R.string.rule_usb_keyboard_title
            "farero_input_bluetooth_keyboard" -> R.string.rule_bt_keyboard_title
            "farero_bluetooth_connect_burst" -> R.string.rule_bt_burst_title
            "farero_posture_exploited_fix_missing" -> R.string.rule_exploited_missing_title
            "farero_crash_memory_missing_fix" -> R.string.rule_crash_missing_fix_title
            "farero_crash_memory_attack_surface" -> R.string.rule_crash_memory_surface_title
            "farero_crash_mte_fault" -> R.string.rule_crash_mte_title
            "farero_crash_memory_system" -> R.string.rule_crash_memory_system_title
            "farero_crash_burst" -> R.string.rule_crash_burst_title
            "farero_app_adb_installed_accessibility" -> R.string.rule_adb_a11y_title
            "farero_app_adb_installed_notification" -> R.string.rule_adb_notif_title
            "farero_app_sideloaded_sms_receiver" -> R.string.rule_sms_receiver_title
            "farero_app_sideloaded_call_receiver" -> R.string.rule_call_receiver_title
            "farero_app_sideloaded_install_apps" -> R.string.rule_install_apps_title
            "farero_app_sideloaded_overlay_accessibility" -> R.string.rule_overlay_a11y_title
            "farero_app_sideloaded_hce" -> R.string.rule_hce_title
            "farero_app_sideloaded_vpn" -> R.string.rule_vpn_title
            "farero_app_sideloaded_default_sms" -> R.string.rule_default_sms_title
            "farero_app_installer_spoofed" -> R.string.rule_installer_spoofed_title
            "farero_app_impersonation" -> R.string.rule_impersonation_title
            "farero_security_log_gap" -> R.string.rule_log_gap_title
            "farero_usb_emulated_version" -> R.string.rule_usb_emulated_title
            "farero_usb_exploit_chain_device" -> R.string.rule_usb_chain_title
            "farero_usb_device_connected" -> R.string.rule_usb_connected_title
            "farero_bluetooth_bonded_keyboard" -> R.string.rule_bt_keyboard_paired_title
            "farero_posture_user_ca" -> R.string.rule_user_ca_title
            "farero_posture_proxy_set" -> R.string.rule_proxy_title
            "farero_seq_unknown_sources_then_install" -> R.string.rule_seq_unknown_install_title
            "farero_sms_link_bad_domain" -> R.string.rule_sms_link_bad_title
            "farero_sms_link_feed_domain" -> R.string.rule_sms_link_feed_title
            "farero_seq_new_app_gets_accessibility" -> R.string.rule_seq_a11y_title
            "farero_seq_new_app_gets_device_admin" -> R.string.rule_seq_admin_title
            "farero_posture_other_device_owner" -> R.string.rule_other_owner_title
            "farero_removed_stalkerware" -> R.string.rule_removed_stalkerware_title
            "farero_removed_feed_package" -> R.string.rule_removed_feed_title
            "farero_posture_boot_not_green" -> R.string.rule_boot_not_green_title
            "farero_app_root_manager" -> R.string.rule_root_manager_title
            "farero_posture_patch_outdated" -> R.string.rule_patch_old_title
            "farero_app_known_bad_apk" -> R.string.rule_known_apk_title
            "farero_app_feed_apk" -> R.string.rule_feed_apk_inventory_title
            else -> null
        }

        fun ruleAdviceRes(id: String): Int? = when (id) {
            "farero_cert_authority_installed" -> R.string.rule_ca_advice
            "farero_verified_boot_not_green" -> R.string.rule_boot_advice
            "farero_unknown_sources_restriction_removed" -> R.string.rule_unknown_sources_advice
            "farero_keyguard_bruteforce" -> R.string.rule_bruteforce_advice
            "farero_dns_stalkerware_domain", "farero_connect_stalkerware_ip" -> R.string.rule_stalkerware_network_advice
            "farero_app_stalkerware_package", "farero_pkg_install_stalkerware", "farero_app_stalkerware_cert",
            "farero_process_known_bad_apk" -> R.string.rule_stalkerware_app_advice
            "farero_app_hidden_accessibility" -> R.string.rule_hidden_a11y_advice
            "farero_app_sideloaded_admin" -> R.string.rule_sideloaded_admin_advice
            "farero_posture_adb_enabled" -> R.string.rule_adb_enabled_advice
            "farero_dns_feed_domain", "farero_dns_feed_resolved_ip", "farero_connect_feed_ip",
            "farero_app_feed_package", "farero_app_feed_cert_sha1", "farero_app_feed_cert_sha256",
            "farero_process_feed_apk" -> R.string.rule_feed_advice
            ExploitTraces.UNLOCK_WITHOUT_AUTH -> R.string.rule_unlock_no_auth_advice
            ExploitTraces.ADB_WHILE_LOCKED -> R.string.rule_adb_locked_advice
            ExploitTraces.RESTART_WITHOUT_SHUTDOWN -> R.string.rule_restart_no_shutdown_advice
            ExploitTraces.BROWSER_HTTP_THEN_NEW_DOMAIN -> R.string.rule_browser_http_advice
            "farero_app_installed_by_browser" -> R.string.rule_browser_install_advice
            "farero_restart_burst" -> R.string.rule_restart_burst_advice
            "farero_key_integrity_violation", "farero_crypto_self_test_failed" -> R.string.rule_key_tamper_advice
            "farero_logging_stopped" -> R.string.rule_logging_stopped_advice
            "farero_appop_sideloaded_mic_camera" -> R.string.rule_appop_sideloaded_advice
            "farero_appop_sideloaded_sms" -> R.string.rule_appop_sms_advice
            "farero_appop_background_mic_camera" -> R.string.rule_appop_background_advice
            "farero_crash_system_server" -> R.string.rule_crash_system_advice
            "farero_crash_tombstone_system" -> R.string.rule_crash_tombstone_advice
            "farero_input_usb_keyboard" -> R.string.rule_usb_keyboard_advice
            "farero_input_bluetooth_keyboard" -> R.string.rule_bt_keyboard_advice
            "farero_bluetooth_connect_burst" -> R.string.rule_bt_burst_advice
            "farero_posture_exploited_fix_missing" -> R.string.rule_exploited_missing_advice
            "farero_crash_memory_missing_fix" -> R.string.rule_crash_missing_fix_advice
            "farero_crash_memory_attack_surface" -> R.string.rule_crash_memory_surface_advice
            "farero_crash_mte_fault" -> R.string.rule_crash_mte_advice
            "farero_crash_memory_system" -> R.string.rule_crash_memory_system_advice
            "farero_crash_burst" -> R.string.rule_crash_burst_advice
            "farero_app_adb_installed_accessibility" -> R.string.rule_adb_a11y_advice
            "farero_app_adb_installed_notification" -> R.string.rule_adb_notif_advice
            "farero_app_sideloaded_sms_receiver" -> R.string.rule_sms_receiver_advice
            "farero_app_sideloaded_call_receiver" -> R.string.rule_call_receiver_advice
            "farero_app_sideloaded_install_apps" -> R.string.rule_install_apps_advice
            "farero_app_sideloaded_overlay_accessibility" -> R.string.rule_overlay_a11y_advice
            "farero_app_sideloaded_hce" -> R.string.rule_hce_advice
            "farero_app_sideloaded_vpn" -> R.string.rule_vpn_advice
            "farero_app_sideloaded_default_sms" -> R.string.rule_default_sms_advice
            "farero_app_installer_spoofed" -> R.string.rule_installer_spoofed_advice
            "farero_app_impersonation" -> R.string.rule_impersonation_advice
            "farero_security_log_gap" -> R.string.rule_log_gap_advice
            "farero_usb_emulated_version" -> R.string.rule_usb_emulated_advice
            "farero_usb_exploit_chain_device" -> R.string.rule_usb_chain_advice
            "farero_usb_device_connected" -> R.string.rule_usb_connected_advice
            "farero_bluetooth_bonded_keyboard" -> R.string.rule_bt_keyboard_paired_advice
            "farero_posture_user_ca" -> R.string.rule_user_ca_advice
            "farero_posture_proxy_set" -> R.string.rule_proxy_advice
            "farero_seq_unknown_sources_then_install" -> R.string.rule_seq_unknown_install_advice
            "farero_sms_link_bad_domain" -> R.string.rule_sms_link_bad_advice
            "farero_sms_link_feed_domain" -> R.string.rule_sms_link_feed_advice
            "farero_seq_new_app_gets_accessibility" -> R.string.rule_seq_a11y_advice
            "farero_seq_new_app_gets_device_admin" -> R.string.rule_seq_admin_advice
            "farero_posture_other_device_owner" -> R.string.rule_other_owner_advice
            "farero_removed_stalkerware" -> R.string.rule_removed_stalkerware_advice
            "farero_removed_feed_package" -> R.string.rule_removed_feed_advice
            "farero_posture_boot_not_green" -> R.string.rule_boot_not_green_advice
            "farero_app_root_manager" -> R.string.rule_root_manager_advice
            "farero_posture_patch_outdated" -> R.string.rule_patch_old_advice
            "farero_app_known_bad_apk" -> R.string.rule_stalkerware_app_advice
            "farero_app_feed_apk" -> R.string.rule_feed_advice
            else -> null
        }

        private fun signalLabelRes(s: Signal) = when (s) {
            Signal.REBOOT -> R.string.signal_reboot
            Signal.BOOT_NOT_GREEN -> R.string.signal_boot_not_green
            Signal.UNLOCK_FAILED -> R.string.signal_unlock_failed
            Signal.ADB -> R.string.signal_adb
            Signal.FILE_COPY -> R.string.signal_file_copy
            Signal.USB_STORAGE -> R.string.signal_usb_storage
            Signal.NEW_CA -> R.string.signal_new_ca
            Signal.NEW_APP -> R.string.signal_new_app
            Signal.PASSWORD_CHANGED -> R.string.signal_password_changed
            Signal.RESTRICTION_REMOVED -> R.string.signal_restriction_removed
            Signal.LOGGING_GAP -> R.string.signal_logging_gap
            Signal.KEY_TAMPER -> R.string.signal_key_tamper
            Signal.WIPE_FAILED -> R.string.signal_wipe_failed
        }

        private fun signalMeaningRes(s: Signal) = when (s) {
            Signal.REBOOT -> R.string.signal_reboot_meaning
            Signal.BOOT_NOT_GREEN -> R.string.signal_boot_not_green_meaning
            Signal.UNLOCK_FAILED -> R.string.signal_unlock_failed_meaning
            Signal.ADB -> R.string.signal_adb_meaning
            Signal.FILE_COPY -> R.string.signal_file_copy_meaning
            Signal.USB_STORAGE -> R.string.signal_usb_storage_meaning
            Signal.NEW_CA -> R.string.signal_new_ca_meaning
            Signal.NEW_APP -> R.string.signal_new_app_meaning
            Signal.PASSWORD_CHANGED -> R.string.signal_password_changed_meaning
            Signal.RESTRICTION_REMOVED -> R.string.signal_restriction_removed_meaning
            Signal.LOGGING_GAP -> R.string.signal_logging_gap_meaning
            Signal.KEY_TAMPER -> R.string.signal_key_tamper_meaning
            Signal.WIPE_FAILED -> R.string.signal_wipe_failed_meaning
        }
    }
}
