// SPDX-License-Identifier: EUPL-1.2
package io.github.x0x0segfault.farero.ui

import android.app.Application
import android.content.Context
import android.net.Uri
import androidx.core.content.FileProvider
import androidx.lifecycle.AndroidViewModel
import io.github.x0x0segfault.farero.crypto.NotABackupException
import io.github.x0x0segfault.farero.crypto.WrongPasswordException
import io.github.x0x0segfault.farero.store.Backup
import io.github.x0x0segfault.farero.store.UnsupportedBackupException
import java.io.File
import java.time.LocalDate
import androidx.lifecycle.viewModelScope
import io.github.x0x0segfault.farero.R
import io.github.x0x0segfault.farero.intel.FeedConfig
import io.github.x0x0segfault.farero.intel.FeedStatus
import io.github.x0x0segfault.farero.intel.FeedStore
import io.github.x0x0segfault.farero.hunt.Hunt
import io.github.x0x0segfault.farero.hunt.BugReportRequest
import io.github.x0x0segfault.farero.hunt.CaptureReader
import io.github.x0x0segfault.farero.report.CaptureReport
import io.github.x0x0segfault.farero.inventory.AppInfo
import io.github.x0x0segfault.farero.match.IocIndex
import io.github.x0x0segfault.farero.match.Rules
import kotlinx.serialization.builtins.MapSerializer
import kotlinx.serialization.builtins.serializer
import io.github.x0x0segfault.farero.collect.Access
import io.github.x0x0segfault.farero.collect.CrashLogReader
import io.github.x0x0segfault.farero.collect.Logging
import io.github.x0x0segfault.farero.managed.ManagedConfig
import io.github.x0x0segfault.farero.net.SinkConfig
import io.github.x0x0segfault.farero.net.TlsFactory
import io.github.x0x0segfault.farero.store.AlertRow
import io.github.x0x0segfault.farero.store.EventStore
import io.github.x0x0segfault.farero.store.FareroEventRow
import io.github.x0x0segfault.farero.store.Settings
import io.github.x0x0segfault.farero.store.AlertMode
import io.github.x0x0segfault.farero.alert.Alerts
import io.github.x0x0segfault.farero.report.ReportPeriod
import io.github.x0x0segfault.farero.report.ReportTexts
import io.github.x0x0segfault.farero.report.ReportWriter
import io.github.x0x0segfault.farero.model.FareroEvent
import io.github.x0x0segfault.farero.data.DataQuery
import io.github.x0x0segfault.farero.DeviceId
import io.github.x0x0segfault.farero.vpn.AlwaysOnVpn
import io.github.x0x0segfault.farero.work.Work
import androidx.work.WorkManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class FareroUiState(
    val introDone: Boolean = false,
    val consentGiven: Boolean = false,
    /** A backup or restore is running (the PBKDF2 step takes a few seconds). */
    val busy: Boolean = false,
    val appVersion: String = "",
    /** Farero can read at least one log: as device owner or as the MDM's delegate. */
    val logAccess: Boolean = false,
    val deviceOwner: Boolean = false,
    val securityLogAccess: Boolean = false,
    val networkLogAccess: Boolean = false,
    /** READ_LOGS and usage access, granted with adb: the crash records are read. */
    val crashLogAccess: Boolean = false,
    /** What Farero did (reads, sends, downloads), newest first. */
    val activity: List<io.github.x0x0segfault.farero.audit.Audit.Entry> = emptyList(),
    val signer: io.github.x0x0segfault.farero.selfcheck.SelfCheck.Signer = io.github.x0x0segfault.farero.selfcheck.SelfCheck.Signer.UNKNOWN,
    val accessMode: String = "NONE",
    val dnsMonitor: Boolean = false,
    /** The DNS monitor VPN runs now (not only wanted). */
    val dnsRunning: Boolean = false,
    val dnsBlock: Boolean = false,
    val managedLocked: Boolean = false,
    val managedServer: Boolean = false,
    val appLock: Boolean = true,
    val secureScreen: Boolean = true,
    val sinkConfigured: Boolean = false,
    val pending: Long = 0,
    val total: Long = 0,
    val alerts: List<AlertRow> = emptyList(),
    val events: List<FareroEventRow> = emptyList(),
    val vpnApps: List<AlwaysOnVpn.VpnApp> = emptyList(),
    val alwaysOnVpn: String? = null,
    /** Why forwarding is stopped (bad token, untrusted certificate, ...), or null. */
    val forwardBlocked: String? = null,
    val alertMode: AlertMode = AlertMode.DISCREET,
    /** Android lets the app show notices (Android 13+ asks the user). */
    val alertsAllowed: Boolean = false,
    /** Network logging wanted (setting) and really on (Android). */
    val networkLogging: Boolean = true,
    val networkLogOn: Boolean = false,
    val appScan: Boolean = true,
    /** Threat-intel feeds the user added, with their last update. */
    val feeds: List<Pair<FeedConfig, FeedStatus>> = emptyList(),
    /** IOCs that ship with the app, and their sources. */
    val builtInIocs: Int = 0,
    val builtInSources: String = "",
    /** Short result line for the last user action (e.g. why the VPN could not be set). */
    val message: String? = null,
)

/** Holds UI state backed by the encrypted store and the device-owner status. */
class FareroViewModel(app: Application) : AndroidViewModel(app) {

    private val settings = Settings(app)
    // Read the first-run flags now, so the tour or consent does not flash for a returning user.
    private val _state = MutableStateFlow(
        FareroUiState(
            introDone = settings.introDone,
            consentGiven = settings.consentGiven,
            appLock = settings.appLock,
            secureScreen = settings.secureScreen,
        ),
    )
    val state: StateFlow<FareroUiState> = _state.asStateFlow()

    /** A backup file ready for the share menu; the UI opens the chooser and clears it. */
    val shareBackupUri = MutableStateFlow<Uri?>(null)

    fun finishIntro() {
        settings.introDone = true
        _state.value = _state.value.copy(introDone = true)
    }

    /** Writes an encrypted backup to a file the user picked. */
    fun backupToFile(uri: Uri, password: CharArray, includeEvents: Boolean) = busy {
        val ctx = getApplication<Application>()
        try {
            val blob = withContext(Dispatchers.IO) { Backup.export(ctx, password, includeEvents) }
            withContext(Dispatchers.IO) {
                ctx.contentResolver.openOutputStream(uri, "wt")?.use { it.write(blob) }
                    ?: throw java.io.IOException("cannot open the file")
            }
            io.github.x0x0segfault.farero.audit.Audit.add(ctx, io.github.x0x0segfault.farero.audit.Audit.Kind.BACKUP)
            say(R.string.backup_done)
        } catch (_: Exception) {
            say(R.string.backup_failed)
        } finally {
            password.fill('\u0000')
        }
    }

    /** Makes an encrypted backup in the private cache and offers it to the share menu. */
    fun shareBackup(password: CharArray, includeEvents: Boolean) = busy {
        val ctx = getApplication<Application>()
        try {
            val blob = withContext(Dispatchers.IO) { Backup.export(ctx, password, includeEvents) }
            val file = withContext(Dispatchers.IO) {
                val dir = File(ctx.cacheDir, "backups").apply { mkdirs() }
                dir.listFiles()?.forEach { it.delete() } // keep only the newest
                File(dir, "farero-backup-${LocalDate.now()}.farero").apply { writeBytes(blob) }
            }
            shareBackupUri.value = FileProvider.getUriForFile(ctx, "${ctx.packageName}.backups", file)
            io.github.x0x0segfault.farero.audit.Audit.add(ctx, io.github.x0x0segfault.farero.audit.Audit.Kind.BACKUP)
        } catch (_: Exception) {
            say(R.string.backup_failed)
        } finally {
            password.fill('\u0000')
        }
    }

    /** Reads, decrypts and restores a backup file. */
    fun restoreFrom(uri: Uri, password: CharArray) = busy {
        val ctx = getApplication<Application>()
        try {
            val result = withContext(Dispatchers.IO) {
                val blob = ctx.contentResolver.openInputStream(uri)?.use { it.readBytes() }
                    ?: throw java.io.IOException("cannot open the file")
                Backup.restore(ctx, Backup.read(blob, password))
            }
            _state.value = _state.value.copy(
                message = ctx.getString(R.string.restore_done, result.events, result.alerts),
            )
            refresh()
        } catch (_: WrongPasswordException) {
            say(R.string.restore_wrong_password)
        } catch (_: NotABackupException) {
            say(R.string.restore_not_backup)
        } catch (_: UnsupportedBackupException) {
            say(R.string.restore_too_new)
        } catch (_: Exception) {
            say(R.string.restore_failed)
        } finally {
            password.fill('\u0000')
        }
    }

    fun setAlertMode(mode: AlertMode) {
        settings.alertMode = mode
        _state.value = _state.value.copy(alertMode = mode)
        refresh()
    }

    /** The Hunt tab: apps to check, domains, uploads. Loaded when the tab opens. */
    data class HuntState(
        val loading: Boolean = true,
        val apps: List<Hunt.AppFinding> = emptyList(),
        val appsScanned: Boolean = false,
        val domains: List<Hunt.DomainStat> = emptyList(),
        val newSince: Long = 0,
        val uploads: List<Hunt.Upload> = emptyList(),
        val iocCount: Int = 0,
        /** Crash records Farero read from Android's DropBox (needs the adb grants), newest first. */
        val crashes: List<FareroEvent> = emptyList(),
    )

    val hunt = MutableStateFlow(HuntState())

    fun loadHunt() = viewModelScope.launch {
        val ctx = getApplication<Application>()
        hunt.value = hunt.value.copy(loading = true)
        hunt.value = withContext(Dispatchers.IO) {
            val store = EventStore.get(ctx)
            val index = IocIndex(Rules.iocs(ctx))
            val apps = store.getState("inventory_v1")?.let { j ->
                runCatching {
                    EventStore.json.decodeFromString(MapSerializer(String.serializer(), AppInfo.serializer()), j).values.toList()
                }.getOrNull()
            }
            val now = java.time.Instant.now().epochSecond
            val newSince = now - 86_400
            HuntState(
                loading = false,
                apps = apps?.let { Hunt.appsToCheck(it, index, ctx.packageName) }.orEmpty(),
                appsScanned = apps != null,
                domains = Hunt.rankDomains(store.domainStats(), index, newSince).take(200),
                newSince = newSince,
                uploads = Hunt.rankUploads(store.uploadsSince(now - 7 * 86_400)),
                iocCount = index.size,
                crashes = store.recentByTags(setOf("SYSTEM_CRASH"), Long.MAX_VALUE, 300).filter { it.source == "dropbox" },
            )
        }
    }

    /** A report or log file ready for the share menu: the file and its MIME type. */
    val shareFile = MutableStateFlow<Pair<Uri, String>?>(null)

    // ---------------------------------------------------------------- boot check (attestation)

    data class BootCheck(val busy: Boolean = false, val result: io.github.x0x0segfault.farero.attest.Attestation.Result? = null)

    val bootCheck = MutableStateFlow(BootCheck())
    val bootShare = MutableStateFlow<Uri?>(null)

    /** Makes a new attested key with [code] as the challenge, and checks the chain on the phone. */
    fun runBootCheck(code: String) = viewModelScope.launch {
        if (bootCheck.value.busy) return@launch
        bootCheck.value = BootCheck(busy = true)
        val ctx = getApplication<Application>()
        val r = withContext(Dispatchers.IO) { io.github.x0x0segfault.farero.attest.Attestation.make(ctx, code) }
        bootCheck.value = BootCheck(result = r)
        io.github.x0x0segfault.farero.audit.Audit.add(ctx, io.github.x0x0segfault.farero.audit.Audit.Kind.BOOT_CHECK, ok = r.error == null)
    }

    /** Offers the certificate chain (PEM) to the share menu, to check it on a computer. */
    fun shareBootCheck() = viewModelScope.launch {
        val pem = bootCheck.value.result?.pem?.takeIf { it.isNotEmpty() } ?: return@launch
        val ctx = getApplication<Application>()
        val file = withContext(Dispatchers.IO) {
            val dir = File(ctx.cacheDir, "reports").apply { mkdirs() }
            File(dir, "farero-attestation.pem").apply { writeText(pem) }
        }
        bootShare.value = FileProvider.getUriForFile(ctx, "${ctx.packageName}.backups", file)
    }

    // ---------------------------------------------------------------- bug-report check

    /**
     * A one-time check of a bug report or an AndroidQF archive. The events of the last check
     * are kept in the encrypted store, so the result is still there after a restart.
     */
    data class CaptureState(
        val reading: Boolean = false,
        /** Farero asked Android for a bug report and waits for it. */
        val waiting: Boolean = false,
        val result: CaptureReader.Result? = null,
        val error: Int? = null,
        /** What the check does now (step, count), while [reading]. */
        val progress: CaptureReader.Progress? = null,
        /** When the wait for a bug report started (epoch ms), to show the time passed. */
        val waitingSince: Long = 0,
    )

    val capture = MutableStateFlow(CaptureState())

    /** The last check, in short, for the start screen: format, report time, check time, flags. */
    @kotlinx.serialization.Serializable
    data class LastCheck(val format: String, val madeAt: String, val checkedAt: Long, val flags: Int, val hits: Int)

    val lastCheck = MutableStateFlow<LastCheck?>(null)

    /** The user went to make a bug report (Developer options): wait for it to be shared here. */
    fun waitForReport() {
        capture.value = CaptureState(waiting = true, waitingSince = System.currentTimeMillis())
    }

    /** Set when a bug report was shared to Farero: the UI opens the Hunt tab. */
    val openHunt = MutableStateFlow(false)

    /** A file for the share menu from the bug-report check (uri, mime type). */
    val captureShare = MutableStateFlow<Pair<Uri, String>?>(null)

    fun checkCapture(uri: Uri) = viewModelScope.launch {
        val ctx = getApplication<Application>()
        openHunt.value = true
        capture.value = CaptureState(reading = true)
        capture.value = withContext(Dispatchers.Default) {
            try {
                CaptureState(result = CaptureReader.read(ctx, uri) { p -> capture.value = capture.value.copy(progress = p) }.also {
                    saveCapture(it)
                    val info = LastCheck(it.format, it.summary.capturedAt, System.currentTimeMillis(), it.summary.flags.size, it.summary.hits)
                    lastCheck.value = info
                    runCatching { EventStore.get(ctx).putState(KEY_LAST_CHECK, EventStore.json.encodeToString(LastCheck.serializer(), info)) }
                    io.github.x0x0segfault.farero.audit.Audit.add(ctx, io.github.x0x0segfault.farero.audit.Audit.Kind.HUNT, it.events.size)
                })
            } catch (_: CaptureReader.NotACapture) {
                CaptureState(error = R.string.capture_error)
            } catch (_: CaptureReader.NoAppList) {
                CaptureState(error = R.string.capture_error_pick_zip)
            } catch (_: io.github.x0x0segfault.farero.hunt.AndroidBackup.Encrypted) {
                CaptureState(error = R.string.capture_error_backup_password)
            } catch (_: CaptureReader.NoLinks) {
                CaptureState(error = R.string.capture_error_backup_no_links)
            } catch (e: Exception) {
                android.util.Log.w("FareroCapture", "cannot read the capture", e)
                CaptureState(error = R.string.capture_error_read)
            } catch (_: OutOfMemoryError) {
                CaptureState(error = R.string.capture_error_read)
            }
        }
    }

    fun clearCapture() {
        capture.value = CaptureState()
        val ctx = getApplication<Application>()
        viewModelScope.launch(Dispatchers.IO) { runCatching { EventStore.get(ctx).putState(KEY_CAPTURE, "") } }
    }

    private fun saveCapture(r: CaptureReader.Result) {
        val ctx = getApplication<Application>()
        runCatching {
            EventStore.get(ctx).putState(KEY_CAPTURE, EventStore.json.encodeToString(SavedCapture.serializer(), SavedCapture(r.format, r.events)))
        }.onFailure { android.util.Log.w("FareroCapture", "cannot keep the result", it) }
    }

    /** The last check, read again with today's rules and indicators. */
    private fun loadSavedCapture() = viewModelScope.launch {
        val ctx = getApplication<Application>()
        lastCheck.value = withContext(Dispatchers.IO) {
            runCatching {
                EventStore.get(ctx).getState(KEY_LAST_CHECK)?.takeIf { it.isNotEmpty() }
                    ?.let { EventStore.json.decodeFromString(LastCheck.serializer(), it) }
            }.getOrNull()
        }
        val r = withContext(Dispatchers.Default) {
            runCatching {
                val j = EventStore.get(ctx).getState(KEY_CAPTURE)?.takeIf { it.isNotEmpty() } ?: return@runCatching null
                val saved = EventStore.json.decodeFromString(SavedCapture.serializer(), j)
                CaptureReader.result(ctx, saved.format, saved.events)
            }.getOrNull()
        }
        if (r != null && capture.value.result == null && !capture.value.reading) capture.value = CaptureState(result = r)
    }

    @kotlinx.serialization.Serializable
    private class SavedCapture(val format: String, val events: List<FareroEvent>)

    private fun captureText(): String? {
        val r = capture.value.result ?: return null
        val ctx = getApplication<Application>()
        val version = _state.value.appVersion.ifBlank { "?" }
        return CaptureReport.write(
            sum = r.summary,
            appLine = ctx.getString(R.string.report_app_line, ctx.getString(R.string.app_name), version),
            madeAt = java.time.Instant.now().toString().take(16).replace('T', ' '),
            s = { id, args -> ctx.getString(id, *args) },
            ruleTitle = { id -> ReportTexts.ruleTitleRes(id)?.let(ctx::getString) ?: id },
            ruleAdvice = { id -> ReportTexts.ruleAdviceRes(id)?.let(ctx::getString).orEmpty() },
        )
    }

    private fun captureNdjson(): String? =
        capture.value.result?.events?.joinToString("") { EventStore.json.encodeToString(FareroEvent.serializer(), it) + "\n" }

    fun captureFileName(raw: Boolean) =
        if (raw) "farero-bugreport-events-${LocalDate.now()}.ndjson" else "farero-bugreport-check-${LocalDate.now()}.txt"

    /** Shares the findings-only report, or (raw) all events, through the share menu. */
    fun shareCapture(raw: Boolean) = busy {
        val ctx = getApplication<Application>()
        try {
            val text = withContext(Dispatchers.Default) { if (raw) captureNdjson() else captureText() } ?: return@busy
            val file = withContext(Dispatchers.IO) {
                val dir = File(ctx.cacheDir, "reports").apply { mkdirs() }
                dir.listFiles()?.forEach { it.delete() }
                File(dir, captureFileName(raw)).apply { writeText(text, Charsets.UTF_8) }
            }
            val uri = FileProvider.getUriForFile(ctx, "${ctx.packageName}.backups", file)
            captureShare.value = uri to (if (raw) "application/x-ndjson" else "text/plain")
        } catch (_: Exception) {
            say(R.string.report_failed)
        }
    }

    /** Saves the report, or (raw) all events, to a file the user picked. */
    fun saveCapture(uri: Uri, raw: Boolean) = busy {
        val ctx = getApplication<Application>()
        try {
            val text = withContext(Dispatchers.Default) { if (raw) captureNdjson() else captureText() } ?: return@busy
            withContext(Dispatchers.IO) {
                ctx.contentResolver.openOutputStream(uri, "wt")?.bufferedWriter(Charsets.UTF_8)?.use { it.write(text) }
                    ?: throw java.io.IOException("cannot open the file")
            }
            say(if (raw) R.string.report_log_saved else R.string.report_saved)
        } catch (_: Exception) {
            say(R.string.report_failed)
        }
    }

    /**
     * Writes the readable report, or the raw NDJSON log, for [period]. The report reads the
     * period without the network log (counted only); the raw log is streamed.
     */
    private fun writeReport(period: ReportPeriod, raw: Boolean, out: java.io.Writer) {
        val ctx = getApplication<Application>()
        val store = EventStore.get(ctx)
        if (raw) {
            store.writeNdjsonBetween(period.fromEpoch, period.toEpoch, out)
            return
        }
        val version = _state.value.appVersion.ifBlank { "?" }
        out.write(
            ReportWriter.write(
                texts = ReportTexts.fromResources(ctx, version),
                deviceId = DeviceId.get(ctx),
                madeAt = java.time.Instant.now(),
                period = period,
                events = store.eventsBetweenExceptNetwork(period.fromEpoch, period.toEpoch),
                alerts = store.alertsBetween(period.fromEpoch, period.toEpoch),
                totalEvents = store.countBetween(period.fromEpoch, period.toEpoch),
            ),
        )
    }

    /** File name for a report: farero-report-2026-12-05.txt or farero-log-2026-12-05.ndjson. */
    fun reportFileName(raw: Boolean) =
        if (raw) "farero-log-${LocalDate.now()}.ndjson" else "farero-report-${LocalDate.now()}.txt"

    /** Writes the report (or raw log) to a file the user picked. */
    fun saveReport(uri: Uri, period: ReportPeriod, raw: Boolean) = busy {
        val ctx = getApplication<Application>()
        try {
            withContext(Dispatchers.IO) {
                ctx.contentResolver.openOutputStream(uri, "wt")?.bufferedWriter(Charsets.UTF_8)?.use { writeReport(period, raw, it) }
                    ?: throw java.io.IOException("cannot open the file")
            }
            say(if (raw) R.string.report_log_saved else R.string.report_saved)
        } catch (_: Exception) {
            say(R.string.report_failed)
        }
    }

    /** Writes the report (or raw log) to the private cache and offers it to the share menu. */
    fun shareReport(period: ReportPeriod, raw: Boolean) = busy {
        val ctx = getApplication<Application>()
        try {
            val file = withContext(Dispatchers.IO) {
                val dir = File(ctx.cacheDir, "reports").apply { mkdirs() }
                dir.listFiles()?.forEach { it.delete() } // keep only the newest
                File(dir, reportFileName(raw)).apply { bufferedWriter(Charsets.UTF_8).use { writeReport(period, raw, it) } }
            }
            val uri = FileProvider.getUriForFile(ctx, "${ctx.packageName}.backups", file)
            shareFile.value = uri to (if (raw) "application/x-ndjson" else "text/plain")
            io.github.x0x0segfault.farero.audit.Audit.add(ctx, io.github.x0x0segfault.farero.audit.Audit.Kind.REPORT)
        } catch (_: Exception) {
            say(R.string.report_failed)
        }
    }

    fun clearMessage() {
        _state.value = _state.value.copy(message = null)
    }

    private fun say(id: Int) {
        _state.value = _state.value.copy(message = getApplication<Application>().getString(id))
    }

    private fun busy(block: suspend () -> Unit) = viewModelScope.launch {
        _state.value = _state.value.copy(busy = true)
        try { block() } finally { _state.value = _state.value.copy(busy = false) }
    }

    private companion object {
        const val PAGE = 200
        const val KEY_CAPTURE = "last_capture_v1"
        const val KEY_LAST_CHECK = "last_check_v1"
    }

    /** "What's new" in this version: once after an update, and from About. */
    val whatsNew = MutableStateFlow(false)

    fun whatsNewText(): String = runCatching {
        getApplication<Application>().assets.open("whats-new.txt").bufferedReader().use { it.readText() }
    }.getOrDefault("")

    fun closeWhatsNew() {
        whatsNew.value = false
        settings.whatsNewSeen = io.github.x0x0segfault.farero.BuildConfig.VERSION_CODE
    }

    init {
        refresh()
        loadSavedCapture()
        // New flags come from background work (log batches, scans, the DNS monitor): show them
        // when a collect run ends while the app is open.
        viewModelScope.launch {
            var done = -1
            WorkManager.getInstance(getApplication())
                .getWorkInfosByTagFlow(io.github.x0x0segfault.farero.work.CollectWorker::class.java.name)
                .collect { infos ->
                    val n = infos.count { it.state.isFinished }
                    if (done >= 0 && n != done) refresh()
                    done = n
                }
        }
        // After an update (not on a first install: the intro comes first there).
        if (settings.introDone && settings.whatsNewSeen != io.github.x0x0segfault.farero.BuildConfig.VERSION_CODE) whatsNew.value = true
        if (!settings.introDone) settings.whatsNewSeen = io.github.x0x0segfault.farero.BuildConfig.VERSION_CODE
        // A bug report that Farero asked for (as device owner) and the user allowed.
        viewModelScope.launch {
            BugReportRequest.ready.collect { uri ->
                if (uri != null) {
                    BugReportRequest.ready.value = null
                    checkCapture(uri)
                }
            }
        }
        viewModelScope.launch {
            BugReportRequest.failed.collect { if (it) capture.value = CaptureState(error = R.string.capture_request_failed) }
        }
    }

    // --- Data tab ----------------------------------------------------------------------

    /** The Data tab: a search over the stored events, newest first. */
    data class DataState(
        val query: String = "",
        val source: String? = null,
        val rows: List<FareroEventRow> = emptyList(),
        val sources: List<Pair<String, Long>> = emptyList(),
        val more: Boolean = false,
        val loading: Boolean = false,
    )

    /** One event opened in the Data tab, with the local rule hits on it. */
    data class EventDetail(val row: FareroEventRow, val event: FareroEvent, val alerts: List<AlertRow>)

    val data = MutableStateFlow(DataState())
    val detail = MutableStateFlow<EventDetail?>(null)

    fun searchData(query: String = data.value.query, source: String? = data.value.source, more: Boolean = false) = viewModelScope.launch {
        val before = if (more) data.value.rows.lastOrNull()?.rowId ?: 0 else 0
        data.value = data.value.copy(query = query, source = source, loading = true)
        val (page, sources) = withContext(Dispatchers.IO) {
            val store = EventStore.get(getApplication())
            store.search(DataQuery.parse(query).text, source?.split(',')?.toSet(), null, before, PAGE) to
                (if (more) data.value.sources else store.sourceCounts())
        }
        // Stale: the user typed again while this ran.
        if (data.value.query != query || data.value.source != source) return@launch
        val f = DataQuery.parse(query)
        val rows = page.filter { f.matches(it.toEventOrNull(), it.json) }
        data.value = data.value.copy(rows = if (more) data.value.rows + rows else rows, sources = sources,
            more = page.size == PAGE, loading = false)
    }

    fun openEvent(row: FareroEventRow) = viewModelScope.launch {
        val e = row.toEventOrNull() ?: return@launch
        val alerts = withContext(Dispatchers.IO) { EventStore.get(getApplication()).alertsFor(e.eventId, e.timestamp) }
        detail.value = EventDetail(row, e, alerts)
    }

    /** Opens the event behind a flag of the Home tab, if it is still stored. */
    fun openAlert(a: AlertRow) = viewModelScope.launch {
        val row = withContext(Dispatchers.IO) { EventStore.get(getApplication()).eventFor(a.eventId, a.timestamp) } ?: return@launch
        openEvent(row)
    }

    fun closeEvent() { detail.value = null }

    /** Asks the screen to show a tab (HOME, DATA, HUNT, RULES, SETTINGS); the screen clears it. */
    val tabRequest = MutableStateFlow<String?>(null)

    /** Searches the Data tab for one field value and shows it: a pivot from an event or a rule. */
    fun pivot(field: String, value: String) {
        detail.value = null
        val v = value.trim()
        val term = if (v.any { it.isWhitespace() }) v.split(Regex("\\s+")).first() else "$field=$v"
        searchData(query = term, source = null)
        tabRequest.value = "DATA"
    }

    // --- Rules tab -------------------------------------------------------------------

    val rules = MutableStateFlow<List<io.github.x0x0segfault.farero.match.RuleDef>>(emptyList())
    val iocSources = MutableStateFlow<List<Rules.IocSource>>(emptyList())
    val iocLookup = MutableStateFlow<Pair<String, List<Rules.IocHit>>?>(null)

    fun loadRules() = viewModelScope.launch {
        val ctx = getApplication<Application>()
        val (r, s) = withContext(Dispatchers.IO) { Rules.load(ctx).rules to Rules.iocSources(ctx) }
        rules.value = r
        iocSources.value = s
    }

    fun lookupIoc(value: String) = viewModelScope.launch {
        val v = value.trim()
        if (v.isEmpty()) { iocLookup.value = null; return@launch }
        val hits = withContext(Dispatchers.Default) { Rules.lookup(iocSources.value, v) }
        iocLookup.value = v to hits
    }

    /** True when Android accepted the request; the user still allows it in Android's notice. */
    fun requestBugReport(): Boolean {
        val ok = BugReportRequest.request(getApplication())
        capture.value = CaptureState(waiting = ok, error = if (ok) null else R.string.capture_request_failed,
            waitingSince = System.currentTimeMillis())
        return ok
    }

    fun refresh() = viewModelScope.launch {
        val ctx = getApplication<Application>()
        val snapshot = withContext(Dispatchers.IO) {
            val store = EventStore.get(ctx)
            runCatching { ManagedConfig.apply(ctx) }
            val rights = Access.of(ctx)
            val crashLog = CrashLogReader.works(ctx)
            io.github.x0x0segfault.farero.selfcheck.SelfCheck.recordAccess(ctx, rights)
            // The app and settings scan needs no rights: it runs for everyone after consent.
            if (rights.anyLog || crashLog || settings.consentGiven) Work.schedulePeriodicScan(ctx)
            // The DNS monitor after a restart of the app (Android keeps the VPN permission).
            if (settings.dnsMonitor && !io.github.x0x0segfault.farero.dns.DnsVpnService.running &&
                android.net.VpnService.prepare(ctx) == null) io.github.x0x0segfault.farero.dns.DnsVpnService.start(ctx)
            FareroUiState(
                introDone = settings.introDone,
                consentGiven = settings.consentGiven,
                busy = _state.value.busy,
                appVersion = runCatching {
                    ctx.packageManager.getPackageInfo(ctx.packageName, 0).versionName
                }.getOrNull().orEmpty(),
                logAccess = rights.anyLog,
                deviceOwner = rights.mode == Access.Mode.DEVICE_OWNER,
                securityLogAccess = rights.securityLog,
                networkLogAccess = rights.networkLog,
                crashLogAccess = crashLog,
                activity = io.github.x0x0segfault.farero.audit.Audit.recent(ctx, 50),
                signer = io.github.x0x0segfault.farero.selfcheck.SelfCheck.signer(ctx),
                accessMode = rights.mode.name,
                dnsMonitor = settings.dnsMonitor,
                dnsRunning = io.github.x0x0segfault.farero.dns.DnsVpnService.running,
                dnsBlock = settings.dnsBlock,
                managedLocked = settings.managedLocked,
                managedServer = settings.managedServer,
                appLock = settings.appLock,
                secureScreen = settings.secureScreen,
                sinkConfigured = store.loadSinkConfigJson()?.let {
                    runCatching { EventStore.json.decodeFromString(SinkConfig.serializer(), it).isValid() }
                        .getOrDefault(false)
                } ?: false,
                pending = store.pendingCount(),
                total = store.totalCount(),
                alerts = store.recentAlerts(100),
                events = store.recentEvents(200),
                vpnApps = AlwaysOnVpn.installedVpnApps(ctx),
                alwaysOnVpn = AlwaysOnVpn.current(ctx),
                forwardBlocked = store.forwardBlockedReason(),
                alertMode = settings.alertMode,
                alertsAllowed = Alerts.allowed(ctx),
                networkLogging = settings.networkLogging,
                networkLogOn = Logging.apply(ctx).networkLog,
                appScan = settings.appScan,
                feeds = FeedStore(store).let { fs -> fs.all().map { it to fs.status(it.id) } },
                builtInIocs = Rules.builtInIocs(ctx).let { p -> p.lists.values.sumOf { it.entries.size } },
                builtInSources = Rules.builtInIocs(ctx).attribution.joinToString(", ") { a ->
                    listOfNotNull(a.name, a.license).joinToString(", ")
                },
                message = _state.value.message,
            )
        }
        _state.value = snapshot
    }

    fun setNetworkLogging(on: Boolean) {
        if (settings.managedLocked) return
        settings.networkLogging = on
        refresh() // applies it through Logging.apply
    }

    fun setAppScan(on: Boolean) {
        if (settings.managedLocked) return
        settings.appScan = on
        if (on) scanNow() else refresh()
    }

    /** Adds or replaces a feed, then downloads it now and every day after. */
    fun saveFeed(feed: FeedConfig) {
        val ctx = getApplication<Application>()
        if (!feed.isValid()) { say(R.string.feeds_invalid); return }
        viewModelScope.launch {
            withContext(Dispatchers.IO) { FeedStore(EventStore.get(ctx)).save(feed) }
            Work.scheduleFeeds(ctx)
            val work = Work.updateFeedsNow(ctx, feed.id)
            say(R.string.feeds_updating)
            refresh()
            refreshWhenDone(work)
        }
    }

    fun removeFeed(id: String) = viewModelScope.launch {
        val ctx = getApplication<Application>()
        withContext(Dispatchers.IO) { FeedStore(EventStore.get(ctx)).remove(id) }
        Rules.invalidateIocs()
        refresh()
    }

    fun updateFeeds() {
        val ctx = getApplication<Application>()
        val work = Work.updateFeedsNow(ctx, null)
        say(R.string.feeds_updating)
        refreshWhenDone(work)
    }

    /** Shows the new feed status (indicator count, last update, error) when the download ends. */
    private fun refreshWhenDone(work: java.util.UUID) = viewModelScope.launch {
        WorkManager.getInstance(getApplication()).getWorkInfoByIdFlow(work)
            .first { it == null || it.state.isFinished }
        refresh()
    }

    /** Turns the local DNS monitor on (after Android's VPN dialog said yes) or off. */
    fun setDnsMonitor(on: Boolean) {
        val ctx = getApplication<Application>()
        settings.dnsMonitor = on
        if (on) io.github.x0x0segfault.farero.dns.DnsVpnService.start(ctx)
        else io.github.x0x0segfault.farero.dns.DnsVpnService.stop(ctx)
        refresh()
        // The service writes its "started" or "stopped" entry a moment later: show it.
        viewModelScope.launch { kotlinx.coroutines.delay(1000); refresh() }
    }

    fun setDnsBlock(on: Boolean) {
        settings.dnsBlock = on
        refresh()
    }

    /** Reads the apps, settings and data use now; results arrive as events. */
    fun scanNow() {
        val ctx = getApplication<Application>()
        Work.schedulePeriodicScan(ctx)
        Work.scanNow(ctx)
        say(R.string.sources_scan_started)
        refresh()
    }

    /** Sets or clears ([packageName] null) the Device Owner always-on VPN. */
    fun applyVpn(packageName: String?, lockdown: Boolean) = viewModelScope.launch {
        val ctx = getApplication<Application>()
        val error = withContext(Dispatchers.IO) { AlwaysOnVpn.apply(ctx, packageName, lockdown) }
        _state.value = _state.value.copy(
            message = error?.let { ctx.getString(io.github.x0x0segfault.farero.R.string.vpn_failed, it) }
                ?: ctx.getString(io.github.x0x0segfault.farero.R.string.vpn_saved),
        )
        refresh()
    }

    fun giveConsent() {
        settings.consentGiven = true
        enableLoggingIfOwner()
        refresh()
    }

    fun setAppLock(on: Boolean) { settings.appLock = on; refresh() }
    fun setSecureScreen(on: Boolean) { settings.secureScreen = on; refresh() }

    /**
     * Validates and saves the server config. The pinned CA and the mTLS certificate are
     * loaded once here, so a wrong file or password is reported now, not later in a worker.
     * [onResult] gets true when the config was saved.
     */
    fun saveSink(config: SinkConfig, onResult: (Boolean) -> Unit = {}) = viewModelScope.launch {
        if (settings.managedLocked) { onResult(false); return@launch }
        val ctx = getApplication<Application>()
        val problem = withContext(Dispatchers.IO) {
            if (!config.isValid()) {
                ctx.getString(R.string.sink_invalid)
            } else {
                runCatching {
                    TlsFactory.trustManager(config.pinnedCaPem)
                    TlsFactory.keyManagers(config.clientCertP12, config.clientCertPassword)
                }.exceptionOrNull()?.let {
                    ctx.getString(R.string.sink_bad_tls, it.message ?: it.javaClass.simpleName)
                }
            }
        }
        if (problem == null) {
            withContext(Dispatchers.IO) {
                val store = EventStore.get(ctx)
                store.saveSinkConfig(EventStore.json.encodeToString(SinkConfig.serializer(), config))
                // New settings: lift a stop caused by the old ones and send the queue now.
                store.clearForwardBlocked()
            }
            Work.enqueueForward(ctx)
        }
        _state.value = _state.value.copy(message = problem ?: ctx.getString(R.string.sink_saved))
        refresh()
        onResult(problem == null)
    }

    fun clearSink() = viewModelScope.launch {
        if (settings.managedLocked) return@launch
        withContext(Dispatchers.IO) { EventStore.get(getApplication()).clearSinkConfig() }
        refresh()
    }

    fun currentSink(onLoaded: (SinkConfig?) -> Unit) = viewModelScope.launch {
        val cfg = withContext(Dispatchers.IO) {
            EventStore.get(getApplication()).loadSinkConfigJson()?.let {
                runCatching { EventStore.json.decodeFromString(SinkConfig.serializer(), it) }.getOrNull()
            }
        }
        onLoaded(cfg)
    }

    private fun enableLoggingIfOwner() {
        Logging.apply(getApplication())
    }
}
