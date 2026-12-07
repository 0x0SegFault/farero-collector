// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.store

import android.content.Context
import androidx.core.content.edit

/**
 * Small, non-sensitive UI flags (consent given, app lock on, secure screen on). Kept in a
 * plain prefs file on purpose: these hold no events and no secrets. Everything sensitive
 * (events, tokens, sink config) lives in the encrypted [EventStore].
 */
class Settings(context: Context) {
    private val prefs = context.applicationContext.getSharedPreferences("farero_settings", Context.MODE_PRIVATE)

    /**
     * Alerts on the phone when a rule flags something. DISCREET by default: the notice is
     * hidden on the lock screen and says only "new findings", so a person who watches the
     * phone learns nothing from it.
     */
    var alertMode: AlertMode
        get() = runCatching { AlertMode.valueOf(prefs.getString(ALERTS, null) ?: AlertMode.DISCREET.name) }
            .getOrDefault(AlertMode.DISCREET)
        set(v) = prefs.edit { putString(ALERTS, v.name) }

    /**
     * Network logging (Device Owner): every DNS lookup and TCP connection, per app. ON by
     * default: it is the best trace of spyware that calls home. Stays on the phone unless
     * you set up a SIEM; kept [networkRetainDays] days.
     */
    var networkLogging: Boolean
        get() = prefs.getBoolean(NET_LOG, true)
        set(v) = prefs.edit { putBoolean(NET_LOG, v) }

    /** Scan of installed apps, device settings and data use per app. ON by default. */
    var appScan: Boolean
        get() = prefs.getBoolean(APP_SCAN, true)
        set(v) = prefs.edit { putBoolean(APP_SCAN, v) }

    /** Days the phone keeps security, app and settings events. */
    var retainDays: Int
        get() = prefs.getInt(RETAIN, 365)
        set(v) = prefs.edit { putInt(RETAIN, v) }

    /** Days the phone keeps network and data-use events (they are many). */
    var networkRetainDays: Int
        get() = prefs.getInt(NET_RETAIN, 30)
        set(v) = prefs.edit { putInt(NET_RETAIN, v) }

    /** The first-run tour was shown (or skipped). */
    /** The version code whose "What's new" the person saw. 0: never. */
    /** The local DNS monitor (dns/DnsVpnService) is on. */
    var dnsMonitor: Boolean
        get() = prefs.getBoolean("dns_monitor", false)
        set(v) = prefs.edit { putBoolean("dns_monitor", v) }

    /** The DNS monitor answers "no such name" for domains in the indicators. */
    var dnsBlock: Boolean
        get() = prefs.getBoolean("dns_block", false)
        set(v) = prefs.edit { putBoolean("dns_block", v) }

    var whatsNewSeen: Int
        get() = prefs.getInt("whats_new_seen", 0)
        set(v) = prefs.edit { putInt("whats_new_seen", v) }

    var introDone: Boolean
        get() = prefs.getBoolean(INTRO, false)
        set(v) = prefs.edit { putBoolean(INTRO, v) }

    var consentGiven: Boolean
        get() = prefs.getBoolean(CONSENT, false)
        set(v) = prefs.edit { putBoolean(CONSENT, v) }

    /** App lock is ON by default. */
    var appLock: Boolean
        get() = prefs.getBoolean(APP_LOCK, true)
        set(v) = prefs.edit { putBoolean(APP_LOCK, v) }

    /** Block screenshots of the event list; ON by default. */
    var secureScreen: Boolean
        get() = prefs.getBoolean(SECURE_SCREEN, true)
        set(v) = prefs.edit { putBoolean(SECURE_SCREEN, v) }

    /** The MDM locked the server and log settings (managed configuration lock_settings). */
    var managedLocked: Boolean
        get() = prefs.getBoolean(MANAGED_LOCKED, false)
        set(v) = prefs.edit { putBoolean(MANAGED_LOCKED, v) }

    /** The server settings come from the MDM. */
    var managedServer: Boolean
        get() = prefs.getBoolean(MANAGED_SERVER, false)
        set(v) = prefs.edit { putBoolean(MANAGED_SERVER, v) }

    /**
     * The rule ids of the version that last checked the stored events. Null until the first
     * scan. An app update with new rules runs them on the stored events once.
     */
    var knownRuleIds: Set<String>?
        get() = prefs.getStringSet(KNOWN_RULES, null)?.toSet()
        set(v) = prefs.edit { if (v == null) remove(KNOWN_RULES) else putStringSet(KNOWN_RULES, v) }

    private companion object {
        const val KNOWN_RULES = "known_rule_ids"
        const val MANAGED_LOCKED = "managed_locked"
        const val MANAGED_SERVER = "managed_server"
        const val ALERTS = "alert_mode"
        const val NET_LOG = "network_logging"
        const val APP_SCAN = "app_scan"
        const val RETAIN = "retain_days"
        const val NET_RETAIN = "network_retain_days"
        const val INTRO = "intro_done"
        const val CONSENT = "consent_given"
        const val APP_LOCK = "app_lock"
        const val SECURE_SCREEN = "secure_screen"
    }
}

/** How the phone shows a new flag. */
enum class AlertMode { OFF, DISCREET, DETAILED }
