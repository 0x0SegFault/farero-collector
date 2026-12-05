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

    /** The first-run tour was shown (or skipped). */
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

    private companion object {
        const val INTRO = "intro_done"
        const val CONSENT = "consent_given"
        const val APP_LOCK = "app_lock"
        const val SECURE_SCREEN = "secure_screen"
    }
}
