# Privacy

farero-collector is built to hold sensitive security data and reveal as little as possible.

## What it reads

The device's **system security log** (via Device Owner `DevicePolicyManager` security
logging): app process starts, package install/update/removal, certificate-authority
changes, adb commands, screen-unlock attempts, keystore events, boot integrity, and the
other events in the [event model](../farero-detect/schema/event-model.md). It does **not**
read message bodies, files, contacts or media content. Some content-bearing fields are
redacted by the OS on organization-owned profiles; farero-collector never tries to re-expand
them.

It also reads, each on by default and each with a switch in Settings:

- **Network log** (Device Owner network logging): the host name of each DNS lookup, the
  addresses returned, and the address and port of each TCP connection, with the app that
  made it. Not the content of the traffic. Android shows that the network is monitored.
  Kept on the phone for 30 days.
- **App scan**: each installed app, who installed it, its signing certificate, the
  sensitive permissions it asks for, and whether it has accessibility, device admin,
  notification or keyboard access. Also device settings (USB debugging, developer options,
  security patch, user certificates, screen lock set or not) and data use per app per day.
  Only changes are recorded.

- **DNS monitor** (off by default): with no device owner, Farero can run a local VPN that
  carries only DNS. It reads the name each app looks up, the addresses in the answer and
  the app that asked. Not the content of any other traffic: only DNS goes into this VPN.
  Kept on the phone for 30 days, as the network log.

The app scan also reads settings that any app can read: the names of user CA
certificates, the proxy and Private DNS of the network in use, whether another VPN is on,
and which apps are device or profile owner.

Security, app and settings events are kept 365 days on the phone. With a SIEM, events that
wait for delivery are kept until sent, up to a fixed limit, so the phone never fills up.

## What leaves the device

Nothing, unless you configure a SIEM sink. Then only normalized events, and the flags the
phone raised from them, go to that **one endpoint you named**, over TLS. No telemetry, no analytics, no crash reporting, no
Google/Firebase, no account. With no sink, events stay on the device (encrypted) for local
export only.

**Threat-intel feeds** you add (MISP, OpenCTI/TAXII, STIX, plain lists): the phone
downloads them once a day over HTTPS, through the SIEM proxy if you set one. The request
carries only the API key or token you gave for that feed. Matching happens on the phone;
no event, app list or domain from the phone goes to the feed server.

**DNS monitor**: each lookup goes on, unchanged, to the DNS servers of the network the
phone uses, the same servers it uses without Farero. Farero adds no server of its own.
With **Block known bad domains** on, a lookup of a domain in the indicators does not
leave the phone: Farero answers "no such domain".

`device_id` is a **random UUID** generated at enrollment. It is never the IMEI, serial,
MAC, phone number or any account — enforced in code and asserted in tests.

## Permissions

| Permission | Why |
|---|---|
| `INTERNET` | Forward events to the SIEM you configure. **Off until you set up a sink.** Disclosed as the F-Droid `NonFreeNetwork` anti-feature. |
| `POST_NOTIFICATIONS` | Alerts on the phone when a rule fires. Android asks you first. Discreet by default: no details, hidden on the lock screen. |
| `QUERY_ALL_PACKAGES` | The app scan: see every installed app, its installer, signing certificate and powers (accessibility, device admin, keyboard). Stalkerware hides its icon, not its package. The list stays on the phone unless you set up a SIEM. |
| `READ_LOGS`, `READ_DROPBOX_DATA`, `PACKAGE_USAGE_STATS` (optional, adb only) | Read the crash records that Android keeps for a few days (DropBox): which process crashed, and how. A failed exploit often crashes the process it attacks. Android lets only a computer (adb) grant these. Farero does not read the general log (logcat) or your app use with them: only the crash records. |
| `RECEIVE_BOOT_COMPLETED` | Re-arm security logging and recover the pre-reboot log tail after a restart. |
| `BIND_DEVICE_ADMIN` (receiver) | Required to be Device Owner, which is the only way to read security logs. |
| `ACCESS_NETWORK_STATE` | Added by Android WorkManager: send only when a network is up. |
| `FOREGROUND_SERVICE`, `WAKE_LOCK` | Added by Android WorkManager: finish a long send or collection run safely. |
| `USE_BIOMETRIC`, `USE_FINGERPRINT` | App lock: unlock with your fingerprint or screen lock. Farero never sees your fingerprint. |
| `DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION` | Added by AndroidX: keeps internal app messages private to Farero. |

The DNS monitor needs no permission: Android shows its own dialog the first time, and a key
icon while it runs. `BIND_VPN_SERVICE` in the manifest protects the service, so that only
Android can start it.

CI fails if the app asks for a permission that is not in this list.

## Storage

Events and sink config (including tokens) are kept in an app-private **SQLCipher** (AES-256)
database, its key wrapped by an Android Keystore key (StrongBox when available). Excluded
from Android cloud backup (`allowBackup=false`). Optional exports are password-encrypted
(PBKDF2-HMAC-SHA256 + AES-GCM). Tokens are never written to logs or exports.

