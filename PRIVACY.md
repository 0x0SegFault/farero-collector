# Privacy

faro-collector is built to hold sensitive security data and reveal as little as possible.

## What it reads

The device's **system security log** (via Device Owner `DevicePolicyManager` security
logging): app process starts, package install/update/removal, certificate-authority
changes, adb commands, screen-unlock attempts, keystore events, boot integrity, and the
other events in the [event model](../faro-detect/schema/event-model.md). It does **not**
read message bodies, files, contacts or media content. Some content-bearing fields are
redacted by the OS on organization-owned profiles; faro-collector never tries to re-expand
them.

## What leaves the device

Nothing, unless you configure a SIEM sink. Then only normalized events go to that **one
endpoint you named**, over TLS. No telemetry, no analytics, no crash reporting, no
Google/Firebase, no account. With no sink, events stay on the device (encrypted) for local
export only.

`device_id` is a **random UUID** generated at enrollment. It is never the IMEI, serial,
MAC, phone number or any account — enforced in code and asserted in tests.

## Permissions

| Permission | Why |
|---|---|
| `INTERNET` | Forward events to the SIEM you configure. **Off until you set up a sink.** Disclosed as the F-Droid `NonFreeNetwork` anti-feature. |
| `RECEIVE_BOOT_COMPLETED` | Re-arm security logging and recover the pre-reboot log tail after a restart. |
| `BIND_DEVICE_ADMIN` (receiver) | Required to be Device Owner, which is the only way to read security logs. |

## Storage

Events and sink config (including tokens) are kept in an app-private **SQLCipher** (AES-256)
database, its key wrapped by an Android Keystore key (StrongBox when available). Excluded
from Android cloud backup (`allowBackup=false`). Optional exports are password-encrypted
(PBKDF2-HMAC-SHA256 + AES-GCM). Tokens are never written to logs or exports.

*(The encrypted store is being wired up; this file states the committed design.)*
