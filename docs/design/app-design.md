# farero-collector — app design

The on-device Android agent of **Farero** (CabaneLab / 0x0SegFault). It turns
`DevicePolicyManager` security logging into the normalized Farero event model, runs a
small on-device rule subset for a fast "this looks weird" flag, and forwards or exports
events. It couples to the other Farero repos only through shared data: it emits the model
in `farero-detect/schema/` and evaluates a subset of the Sigma rules in
`farero-detect/sigma/rules/`.

This is a **managed-device security tool**, not a Play consumer app. It is Kotlin,
offline-capable, no Google services, F-Droid-ready.

---

## 1. Provisioning and honest limits

A normal app **cannot** read security logs. `DevicePolicyManager.setSecurityLoggingEnabled`
and `retrieveSecurityLogs` are gated to a **Device Owner** (DO), or the profile owner of
an organization-owned managed profile. There is no runtime permission, no "grant" dialog:
the app must *be* the device policy controller. So farero-collector ships a
`DeviceAdminReceiver` and must be enrolled as DO before it can collect anything.

Two enrollment paths:

- **Self / single phone (the main Farero case):** on a freshly reset device with **no
  accounts added**, run
  `adb shell dpm set-device-owner io.github.x0x0segfault.farero/.FareroAdminReceiver`.
  This is one-time, cannot be done if any Google/other account exists, and makes the app
  very hard to uninstall by design.
- **Fleet / org:** QR-code or NFC provisioning during the setup wizard
  (`android.app.extra.PROVISIONING_DEVICE_ADMIN_COMPONENT_NAME` + a download URL and
  checksum), which the IT admin bakes into an enrollment QR.

**Batching latency — be honest.** `DeviceAdminReceiver.onSecurityLogsAvailable` is **not
real time**. The OS buffers `SecurityEvent`s and fires the callback periodically (on the
order of a couple of hours, or sooner when the kernel buffer nears capacity — the
`TAG_LOG_BUFFER_SIZE_CRITICAL` event). The app cannot pull on demand; it can only call
`retrieveSecurityLogs` once per callback. So the on-device "weird" flag is **near-time,
minutes-to-hours behind**, not an IDS. We say this plainly in the UI. After a reboot,
`retrievePreRebootSecurityLogs` recovers the previous boot's tail.

---

## 2. Architecture and modules

Kotlin, single app, logic in a `shared/` KMP module (no `java.*`) so the normalizer and
rule engine are testable off-device and reusable by iOS later. Android-only parts (DO
APIs, DB, UI) stay in `app/`.

| Module | Role |
|---|---|
| `SecurityLogCollector` (`app/`) | `FareroAdminReceiver : DeviceAdminReceiver`; on `onSecurityLogsAvailable`, calls `retrieveSecurityLogs`, hands the raw `List<SecurityEvent>` to the normalizer. Also `retrievePreRebootSecurityLogs` on `onEnabled`/boot. |
| `Normalizer` (`shared/`) | Maps each `SecurityEvent` to a `FareroEvent` (section 4). Pure, table-driven, unit-tested. |
| `RuleEngine` (`shared/`) | Evaluates the on-device rule subset over `FareroEvent`s (section 5). |
| `EventStore` (`app/`) | Encrypted SQLCipher DB: append-only event log + a forward queue with delivery state. |
| `SiemForwarder` (`app/`) | Splunk HEC / syslog-over-TLS sink, batched, with backpressure (section 6). |
| `LogExporter` (`app/`) | Writes NDJSON (one `FareroEvent` per line) to a user-chosen file via the Storage Access Framework; optional password-encrypted export (reuse Ondea `BackupCrypto`). |
| `Settings/Consent UI` (Compose) | Enrollment status, consent, sink config, app lock, rule toggles, a live event/alert list. |

**Threading & flow.** The receiver callback runs briefly; it enqueues a one-shot
`WorkManager` job and returns. That worker, on `Dispatchers.IO`, does retrieve → normalize
→ persist → evaluate → enqueue-for-forward in a transaction. The DB is the single source
of truth, so a crash mid-forward never loses events.

**Offline buffering & retry.** Events persist first, forward second. The forwarder is a
`CoroutineWorker` with a `NetworkType.CONNECTED` constraint and exponential backoff. Rows
carry `delivery_state` (`pending`/`sent`/`failed`) and are deleted only after the sink
acks. A size/age cap trims the oldest *forwarded* rows; unforwarded rows are kept and the
UI warns if the buffer grows. No network sink configured → events just accumulate locally
for export (fully offline mode).

---

## 3. Normalization and the data-model mapping

Each `SecurityEvent` gives `getTag()` (an int `TAG_*`), `getData()` (an `Object` or
`Object[]`), `getTimestampNanos()` (long), `getId()` (long), and `getLogLevel()`
(API 34+). Normalization: drop the `TAG_` prefix for `tag`, assign `category`, set
`source = security_log`, format the timestamp as RFC3339/UTC, and unpack `getData()` by
position.

```kotlin
fun normalize(e: SecurityLog.SecurityEvent, deviceId: String, ver: String): FareroEvent {
    val d = e.data as? Array<*>            // Object[] for structured tags, else scalar
    return when (e.tag) {
        SecurityLog.TAG_CERT_AUTHORITY_INSTALLED -> FareroEvent(
            tag = "CERT_AUTHORITY_INSTALLED", category = "admin",
            outcome = if (d!![0] == 1) "success" else "failure",
            certSubject = d[1] as String,
            userId = d.getOrNull(2) as Int?,      // API 30+ only
            ...)
        ...
    }.withEnvelope(e.id, e.timestampNanos, deviceId, ver)
}
```

### Mapping table (SecurityLog → Farero)

`result`/`success` Integers (0/1) map to `outcome` (`failure`/`success`). "min API" is the
API level at which the tag exists.

| SecurityLog tag | min API | getData() layout | Farero tag / category | Farero fields | Notes / mismatch |
|---|---|---|---|---|---|
| `APP_PROCESS_START` | 24 | [name, startTime(Long), uid, pid, seinfo, apkSha256] | `APP_PROCESS_START` / process | process_name, uid, pid, seinfo, apk_sha256 | OK. startTime[1] ignored (envelope timestamp covers it). |
| `PACKAGE_INSTALLED` | **34** | [name, versionCode(Long), userId] | `PACKAGE_INSTALLED` / package | package_name, version_code, (user_id) | **version_code is Long; model types it `integer`. Model has no `user_id` for package events — Android provides it. Tag is API 34+ only.** |
| `PACKAGE_UPDATED` | **34** | same | `PACKAGE_UPDATED` / package | same | same |
| `PACKAGE_UNINSTALLED` | **34** | same | `PACKAGE_UNINSTALLED` / package | same | same |
| `CERT_AUTHORITY_INSTALLED` | 28 | [result, subject, userId] | `CERT_AUTHORITY_INSTALLED` / admin | outcome, cert_subject, user_id | `user_id` is **API 30+**; absent on 28–29. |
| `CERT_AUTHORITY_REMOVED` | 28 | [result, subject, userId] | `CERT_AUTHORITY_REMOVED` / admin | outcome, cert_subject, user_id | same |
| `USER_RESTRICTION_ADDED` | 28 | [adminPkg, adminUserId, restriction] | `USER_RESTRICTION_ADDED` / admin | admin_package, restriction | Model drops **adminUserId[1]**. |
| `USER_RESTRICTION_REMOVED` | 28 | [adminPkg, adminUserId, restriction] | `USER_RESTRICTION_REMOVED` / admin | admin_package, restriction | same |
| `REMOTE_LOCK` | 28 | [adminPkg, adminUserId, targetUserId] | `REMOTE_LOCK` / admin | admin_package | Model drops the two user ids. |
| `ADB_SHELL_CMD` | 24 | String command | `ADB_SHELL_CMD` / admin | command | Redacted to "" on org-owned managed profiles. |
| `ADB_SHELL_INTERACTIVE` | 24 | — | `ADB_SHELL_INTERACTIVE` / admin | — | OK. |
| `KEYGUARD_DISMISS_AUTH_ATTEMPT` | 24 | [result, strength] | `KEYGUARD_DISMISS_AUTH_ATTEMPT` / auth | outcome | Model drops **strength[1]** (strong-auth flag) — useful. |
| `KEYGUARD_DISMISSED` / `KEYGUARD_SECURED` | 24 | — | same / auth | — | OK. |
| `KEY_GENERATED` / `KEY_IMPORT` / `KEY_DESTRUCTION` | 28 | [result, alias, owner] | same / crypto | outcome, key_alias, uid | **`owner`[2] is NOT always a uid**: if the top bit is set it is an SELinux label id. Model's `uid` name is misleading here. |
| `KEY_INTEGRITY_VIOLATION` | 28 | [alias, owner] | same / crypto | key_alias, uid | same owner caveat; no outcome (correct). |
| `CERT_VALIDATION_FAILURE` | 28 | String reason | same / crypto | reason | OK. |
| `WIFI_CONNECTION` | **33** | [bssidLast2(String), type, reason] | `WIFI_CONNECTION` / network | bssid, reason | **bssid is only the last 2 octets** ("xx:xx:xx:xx:AA:BB"), not a full BSSID. Model drops **type[1]** (CONNECTED/ASSOCIATING/EAP_FAILURE/…), which is the richer signal. Managed Wi-Fi only. API 33+. |
| `WIFI_DISCONNECTION` | **33** | [bssidLast2, reason] | `WIFI_DISCONNECTION` / network | bssid, reason | bssid partial; API 33+. |
| `BLUETOOTH_CONNECTION` | **33** | [mac, success, reason] | `BLUETOOTH_CONNECTION` / network | address, reason | Model drops **success[1]** (could map to `outcome`). API 33+. |
| `BLUETOOTH_DISCONNECTION` | **33** | [mac, reason] | `BLUETOOTH_DISCONNECTION` / network | address, reason | API 33+. |
| `MEDIA_MOUNT` / `MEDIA_UNMOUNT` | 28 | [mountPoint, volumeLabel] | same / media | mount_point, volume_label | volume_label redacted to "" on org-owned managed profiles. |
| `OS_STARTUP` | 28 | [vbState, dmVerityMode] | `OS_STARTUP` / system | verified_boot_state, verity_mode | **The API doc enumerates only `green`/`yellow`/`orange`. The model's enum also has `red`, which SecurityLog does not emit — remove or document it.** |
| `OS_SHUTDOWN` / `WIPE_FAILURE` / `LOGGING_STARTED` / `LOGGING_STOPPED` / `LOG_BUFFER_SIZE_CRITICAL` | 28 | — | same / system | — | OK. |

**Rule impact:** the known-stalkerware rule keys on `PACKAGE_INSTALLED`, which is
**only emitted on Android 14+ (API 34)**. On older devices that rule cannot fire from
`security_log` at all — a real coverage gap worth stating in `detections.md`. The
CA-install, verified-boot, and restriction rules work from API 28+.

---

## 4. On-device Sigma evaluation

The device runs a **small, fixed subset** of the farero-detect rules for a low-confidence
local flag; the SIEM runs the full set plus cross-device correlation. v1 local subset:
CA installed, verified boot not green, unknown-sources restriction removed, and the
keyguard brute-force correlation. (The two IOC rules — known-bad APK, known stalkerware —
need the farero-intel feed and a current package/hash list; see sync below.)

**Approach — a compact matcher, not a full interpreter.** Options:

1. *Embed a Sigma interpreter* — too heavy; most of Sigma (backends, pipelines,
   placeholders) is irrelevant on-device, and pulling a parser bloats the APK.
2. *Precompile rules to Kotlin predicates* — fastest, but the rules then live in two
   places and drift from farero-detect.
3. **Convert the rule subset to a compact JSON matcher** (chosen). A tiny build step in
   farero-detect emits `farero-rules.json`: each rule as `{id, tag, level, equals{}, in{},
   not{}, correlation{}}` — exactly the field-equality / in-list / count-over-window
   forms these rules actually use. The app ships one `SigmaMatcher` (a few hundred lines)
   that evaluates that JSON against a `FareroEvent`'s fields. This keeps farero-detect the
   single source of truth, keeps the APK small and deterministic (good for reproducible
   builds), and the matcher is trivially unit-tested against the atomic traces.

**Correlation** (brute-force: ≥5 `KEYGUARD_DISMISS_AUTH_ATTEMPT` failures / 5 min /
device) runs over a short in-memory + DB-backed sliding window keyed by `device_id`.

**Sync from farero-detect.** The rules and the event-model field names are a build-time
dependency, not a runtime fetch (offline-first). `farero-rules.json` and a generated
`FareroEventFields` constant set are vendored into the app at build time, pinned to a
farero-detect git tag recorded in `collector_version`. IOC values (`%farero_known_bad_apk%`
etc.) are the one thing that may update out-of-band: v1 ships them bundled; a later
version may let the user import a signed feed file (no silent network).

---

## 5. SIEM forwarding

Events leave the device **only** to a sink the user explicitly configures. Two sinks:

- **Splunk HEC (primary).** HTTPS POST to `/services/collector/event`, header
  `Authorization: Splunk <token>`, body one JSON `{ "event": <FareroEvent>, "time":
  <epoch>, "sourcetype": "farero:android", "host": <device_id> }` per line, batched (newline
  framing). TLS required; the forwarder supports pinning a CA/cert the user supplies (so a
  self-hosted Splunk with a private CA works without trusting a rogue public CA — fitting
  for an anti-surveillance tool). Backpressure: HEC `503`/`429` or a full queue →
  exponential backoff, cap the in-flight batch size, never drop unacked rows.
- **Generic syslog / HTTPS fallback.** RFC 5424 syslog over TLS (TCP), or a plain
  HTTPS-POST-NDJSON endpoint, for users without Splunk. Same batching and retry.

Config (in the encrypted store): sink type, URL, token/secret, optional pinned cert,
batch size, max buffer age/size. Tokens are written only to the SQLCipher DB, never to
logs or exports.

---

## 6. Privacy and security

- **What leaves the device, and where.** Nothing, unless a sink is configured. Then only
  normalized `FareroEvent`s go to that one user-named endpoint over TLS. No telemetry, no
  analytics, no Google/Firebase, no account.
- **`device_id`** is a random UUID generated at enrollment, stored locally. Never IMEI,
  serial, MAC, phone number or account — enforced in code and asserted in tests.
- **Data minimization.** The model carries no message/content bodies. Known
  content-bearing fields are redacted by the OS on org-owned profiles (`ADB_SHELL_CMD`,
  media `volume_label`); we surface that in docs rather than trying to re-expand them.
- **Encrypted store:** SQLCipher (AES-256), key wrapped by an Android Keystore key
  (StrongBox when available) — reuse the Ondea `KeystoreCipher` pattern. Excluded from
  Android cloud backup (`allowBackup=false`, backup rules). Exports are optional and
  password-encrypted (PBKDF2-HMAC-SHA256 600k + AES-GCM, the Ondea `BackupCrypto`).
- **App lock:** `BiometricPrompt` (biometric or device credential), on by default;
  `FLAG_SECURE` to block screenshots of the event list.
- **Consent flow:** a first-run screen states plainly that the app is Device Owner, reads
  system security logs, what a configured sink will transmit and to where, and the
  batching delay — before any collection or forwarding is enabled. Forwarding is off until
  the user configures and confirms a sink.

---

## 7. Tech stack

- **Kotlin**, Jetpack Compose UI, `shared/` KMP module for normalizer + matcher.
- **minSdk 28** (Android 9) — the floor where most security-log tags and
  `getId`/`getTimestampNanos` exist. Full v1 fidelity (package events, Wi-Fi/Bluetooth,
  `getLogLevel`) needs **API 33–34**; below that those tags are simply absent and the UI
  says so. **targetSdk 35**.
- **WorkManager** for the collect and forward workers; Coroutines/`Dispatchers.IO`.
- **SQLCipher** (`net.zetetic:android-database-sqlcipher`) + Room.
- **No GMS, no Firebase.** Networking via OkHttp (no Google transitive deps) or
  `HttpURLConnection`.
- **F-Droid + reproducible builds:** deterministic `farero-rules.json` vendoring, pinned
  dependency versions, no non-free libs, `verify_reproducible.sh` in CI, permissions
  allowlist (`INTERNET` is the only networking permission; it is *required* here and
  disclosed, unlike a typical offline Farero/Ondea app). Binds `BIND_DEVICE_ADMIN` for the
  receiver.

---

## 8. Testing

- **Emulator with Device Owner.** AOSP image (no Google services); set DO with
  `adb shell dpm set-device-owner <pkg>/.FareroAdminReceiver` on a clean user, then
  `setSecurityLoggingEnabled(true)`.
- **Benign atomic trigger set** (one action → one expected event → one expected rule),
  shared with farero-detect's planned atomic corpus:
  - Install a test CA via Settings → expect `CERT_AUTHORITY_INSTALLED`, CA rule fires.
  - `dpm` clear `no_install_unknown_sources` → expect `USER_RESTRICTION_REMOVED`,
    unknown-sources rule fires.
  - Force a non-green boot (unlocked-bootloader/ userdebug image) → expect `OS_STARTUP`
    with `verified_boot_state != green`, verified-boot rule fires.
  - 5 wrong lockscreen unlocks in 5 min → `KEYGUARD_DISMISS_AUTH_ATTEMPT` failures,
    brute-force correlation fires.
  - Install a test APK → (API 34+ only) `PACKAGE_INSTALLED`.
- **Unit tests** (`:shared:jvmTest`): normalizer per tag against captured `getData()`
  fixtures; `SigmaMatcher` against labeled atomic traces; `device_id` is-not-a-hardware-id
  assertion. A fixed-latency note: tests fast-path the normalize/evaluate chain; the real
  `onSecurityLogsAvailable` cadence is validated manually on the emulator.
- Report what ran vs. what did not; never claim an unrun check.

---

## 9. v1 scope vs. later

**v1 (tight):** DO enrollment + security logging; the mapping table above (as far as the
device's API level provides); the 4-rule local matcher subset; SQLCipher store; Splunk HEC
+ syslog/HTTPS fallback; NDJSON export; app lock, consent, settings.

**Later:** `logcat` source (needs adb-granted `READ_LOGS`) and Intrusion-Log / MVT JSON
import; the two IOC rules with a signed, user-importable farero-intel feed; a richer local
engine (more rules, in-app alert triage); KMP iOS reuse of the shared module; QR fleet
enrollment polish.

---

## Appendix — event-model corrections for farero-detect

Found against the real `SecurityLog` API (verified on developer.android.com). Fix the
model in farero-detect first, then the collector and rules.

1. **`version_code` must allow 64-bit.** `PACKAGE_*` version code is a `Long`; the schema
   types `version_code` as `integer`. Use int64 / long.
2. **`event_id` is a `long`** (`SecurityEvent.getId()`), not a bounded int — risk of
   overflow over device lifetime. Type it as int64.
3. **`OS_STARTUP.verified_boot_state` has no `red`.** SecurityLog enumerates only
   `green`/`yellow`/`orange`. Drop `red` from the enum (or document that it never occurs).
4. **`KEY_*.uid` is not always a uid.** The owner field's top bit can flag an SELinux
   label id. Rename to `key_owner` (or add a flag), so a rule does not treat it as a uid.
5. **`WIFI_CONNECTION/DISCONNECTION.bssid` is only the last 2 octets**, OS-redacted. The
   field name should say so; full-BSSID rules are impossible.
6. **Package events need Android 14 (API 34).** The known-stalkerware rule's
   `logsource: security_log` cannot fire below API 34. State this limit in `detections.md`.
7. **`user_id` on `CERT_AUTHORITY_*` is API 30+**; nullable on 28–29.

**Useful fields Android provides that the model is missing** (consider adding):
- `log_level` from `SecurityEvent.getLogLevel()` (INFO/WARNING/ERROR, API 34) — the OS's
  own severity hint, cheap to carry on every event.
- `user_id` on `PACKAGE_*` and `admin_user_id` on `USER_RESTRICTION_*` / `REMOTE_LOCK`.
- `wifi_event_type` on `WIFI_CONNECTION` (CONNECTED/ASSOCIATING/EAP_FAILURE/…) — the real
  signal; the `WIFI_DISCONNECTION` tag is largely redundant with it.
- `auth_strength` on `KEYGUARD_DISMISS_AUTH_ATTEMPT` (strong-auth flag).
- `outcome` on `BLUETOOTH_CONNECTION` (has a success Integer the model drops).

**Security-relevant tags the model omits entirely** (candidate v1.1 additions):
`SYNC_SEND_FILE` / `SYNC_RECV_FILE` (adb push/pull file paths — direct exfil signal),
`PASSWORD_CHANGED` (attacker changed the lockscreen secret), `BACKUP_SERVICE_TOGGLED`,
`CAMERA_POLICY_SET`, `NFC_ENABLED` / `NFC_DISABLED`, `CRYPTO_SELF_TEST_COMPLETED`.
