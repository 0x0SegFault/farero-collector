// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.report

import io.github.x0x0segfault.farero.model.FareroEvent
import kotlin.time.ExperimentalTime
import kotlin.time.Instant

/**
 * Notable things in the security log, for people without a SIEM: a journalist after a
 * trip or a border crossing, a helpline checking a phone. Each is a trace that someone
 * may have had the phone in their hands or changed it. None of them proves spyware alone;
 * the report says what each one can mean and what to check.
 */
enum class Signal {
    /** The phone started: a restart during a trip can mean it was taken and examined. */
    REBOOT,
    /** Verified boot was not green: the system may be modified. */
    BOOT_NOT_GREEN,
    /** A wrong PIN, pattern or password at the lock screen. */
    UNLOCK_FAILED,
    /** A computer used adb (developer access) on the phone. */
    ADB,
    /** Files were copied to or from the phone over adb. */
    FILE_COPY,
    /** USB storage or an SD card was connected. */
    USB_STORAGE,
    /** A new trusted certificate authority: traffic can be read. */
    NEW_CA,
    /** An app was installed (Android 14+ logs this). */
    NEW_APP,
    /** The lock-screen secret was changed. */
    PASSWORD_CHANGED,
    /** A device restriction was removed, for example installs from unknown sources. */
    RESTRICTION_REMOVED,
    /** The log stopped or overflowed: a gap where nothing was recorded. */
    LOGGING_GAP,
    /** A keystore key failed its integrity check, or the crypto self-test failed. */
    KEY_TAMPER,
    /** A remote wipe failed. */
    WIPE_FAILED,
}

/** One notable event, oldest first in a [Findings.Summary]. */
data class Notable(val signal: Signal, val timestamp: String, val epochSeconds: Long, val detail: String?)

object Findings {

    /** The signal an event carries, or null when it is routine. */
    fun signalOf(e: FareroEvent): Signal? = when (e.tag) {
        "OS_STARTUP" -> if (e.verifiedBootState != null && e.verifiedBootState != "green") Signal.BOOT_NOT_GREEN else Signal.REBOOT
        "KEYGUARD_DISMISS_AUTH_ATTEMPT" -> if (e.outcome == "failure") Signal.UNLOCK_FAILED else null
        "ADB_SHELL_CMD", "ADB_SHELL_INTERACTIVE" -> Signal.ADB
        "SYNC_SEND_FILE", "SYNC_RECV_FILE" -> Signal.FILE_COPY
        "MEDIA_MOUNT" -> Signal.USB_STORAGE
        "CERT_AUTHORITY_INSTALLED" -> if (e.outcome == "success") Signal.NEW_CA else null
        "PACKAGE_INSTALLED" -> Signal.NEW_APP
        // The app scan sees installs on every Android version; system updates are routine.
        "APP_INVENTORY" -> if (e.change == "new" && e.systemApp != true) Signal.NEW_APP else null
        "PASSWORD_CHANGED" -> Signal.PASSWORD_CHANGED
        "USER_RESTRICTION_REMOVED" -> Signal.RESTRICTION_REMOVED
        "LOGGING_STOPPED", "LOG_BUFFER_SIZE_CRITICAL" -> Signal.LOGGING_GAP
        "KEY_INTEGRITY_VIOLATION" -> Signal.KEY_TAMPER
        "CRYPTO_SELF_TEST_COMPLETED" -> if (e.outcome == "failure") Signal.KEY_TAMPER else null
        "WIPE_FAILURE" -> Signal.WIPE_FAILED
        else -> null
    }

    /** Short detail for the timeline: the app, file, mount point or command involved. */
    fun detailOf(e: FareroEvent): String? = when (e.tag) {
        "OS_STARTUP" -> e.verifiedBootState?.let { "verified boot: $it" }
        "ADB_SHELL_CMD" -> e.command?.takeIf { it.isNotBlank() }
        "SYNC_SEND_FILE", "SYNC_RECV_FILE" -> e.path
        "MEDIA_MOUNT" -> listOfNotNull(e.mountPoint, e.volumeLabel?.takeIf { it.isNotBlank() }).joinToString(" ").ifBlank { null }
        "CERT_AUTHORITY_INSTALLED" -> e.certSubject
        "PACKAGE_INSTALLED" -> e.packageName
        "APP_INVENTORY" -> listOfNotNull(e.appLabel, e.packageName?.let { "($it)" }).joinToString(" ").ifBlank { null }
        "USER_RESTRICTION_REMOVED" -> e.restriction
        "KEY_INTEGRITY_VIOLATION" -> e.keyAlias
        else -> null
    }

    data class Summary(
        /** Events in the period, notable or not. */
        val eventCount: Int,
        /** How many times each signal appeared (only signals that appeared). */
        val counts: Map<Signal, Int>,
        /** Every notable event, oldest first. */
        val timeline: List<Notable>,
        /** First and last event time seen in the period, or null when there is none. */
        val firstEpoch: Long?,
        val lastEpoch: Long?,
    )

    /**
     * Summarises [events] inside [fromEpoch]..[toEpoch] (seconds, inclusive; null = open).
     * Event time is used, not collection time: the log arrives late, in batches.
     */
    @OptIn(ExperimentalTime::class)
    fun summarize(events: List<FareroEvent>, fromEpoch: Long? = null, toEpoch: Long? = null): Summary {
        val inWindow = events.mapNotNull { e ->
            val t = runCatching { Instant.parse(e.timestamp).epochSeconds }.getOrNull() ?: return@mapNotNull null
            if ((fromEpoch != null && t < fromEpoch) || (toEpoch != null && t > toEpoch)) null else e to t
        }
        val timeline = inWindow.mapNotNull { (e, t) -> signalOf(e)?.let { Notable(it, e.timestamp, t, detailOf(e)) } }
            .sortedBy { it.epochSeconds }
        return Summary(
            eventCount = inWindow.size,
            counts = timeline.groupingBy { it.signal }.eachCount(),
            timeline = timeline,
            firstEpoch = inWindow.minOfOrNull { it.second },
            lastEpoch = inWindow.maxOfOrNull { it.second },
        )
    }
}
