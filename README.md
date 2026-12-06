# farero-collector

<p align="center"><img src="fastlane/metadata/android/en-US/images/featureGraphic.png" alt="Farero: a lighthouse at night with its beam lit, and the name FARERO" width="720"></p>

**FARERO — Forensic Android Rule Engine & Remote Observability.**
*Farero* is Spanish for the lighthouse keeper: the one who watches the light through the night and raises the alarm.

The on-device agent of **Farero** — a FOSS toolset to find Android spyware. Built by
CabaneLab (`0x0SegFault`). One of three repos; see farero-detect (data model + Sigma rules)
and farero-intel (APK → IOC analysis).

farero-collector is a **Device Owner** Android app. It turns `DevicePolicyManager` security
logging into the normalized [Farero event model](../farero-detect/schema/event-model.md), runs
a small on-device rule subset for a fast "this looks weird" flag, and forwards events to a
SIEM the user configures. Farero does both: it ships the raw log, and on top of it its own
low-signal and IOC detections, as `FARERO_ALERT` events the SIEM can alert on directly.
Without a SIEM, it alerts on the phone and writes a plain report
(for example after a trip or a border check) that a person can send to a helpline.

It is a **managed-device security tool, not a Play consumer app**. Kotlin, offline-capable,
no Google services, F-Droid-ready. Full design: [`docs/design/app-design.md`](docs/design/app-design.md).

## Honest limits

- A normal app **cannot** read security logs. The app must be **Device Owner**:
  ```sh
  adb shell dpm set-device-owner io.github.x0x0segfault.farero/.FareroAdminReceiver
  ```
  one-time, on a device with **no accounts** added.
- `onSecurityLogsAvailable` is **batched — minutes to hours late, not real time**. The
  on-device flag is near-time, not an intrusion-detection alarm.
- It is **telemetry + light detection, not full EDR** — Android gives an agent little room
  to respond.

## Privacy

Nothing leaves the device unless you configure a sink; then only normalized events go to
that one endpoint over TLS. No telemetry, no Google/Firebase, no account. `device_id` is a
random UUID, never a hardware id. `INTERNET` is the only networking permission and is
required here (disclosed as an F-Droid `NonFreeNetwork` anti-feature). See [PRIVACY.md](PRIVACY.md).

## Status — v0.1, in progress

Works today (builds, lint clean, unit-tested, runs on an AOSP emulator):

- **Collection:** Device Owner `FareroAdminReceiver` enables security logging;
  `SecurityLogMapper` turns each `SecurityEvent` into the Farero event model.
- **More log sources (Device Owner):** the network log (DNS lookups and TCP connections per
  app), and a scan of installed apps (installer, signing certificate, accessibility, device
  admin, keyboard, hidden icon), device settings and data use per app. Only changes are
  recorded. See [docs/contract-v0.2.md](docs/contract-v0.2.md).
- **IOC matching:** package names, signing certificates, domains (with subdomains) and IPs
  from farero-detect, which includes Echap's stalkerware indicators (CC-BY 4.0).
- **Encrypted store:** SQLCipher database, passphrase wrapped by an Android Keystore key.
  Events wait in a queue until a server confirms them (at-least-once delivery).
- **On-device flags:** `SigmaMatcher` runs a small rule subset (`assets/farero-rules.json`).
- **Forwarding to any SIEM:** syslog RFC 5424 over TLS (default), Splunk HEC, NDJSON or
  CEF. Optional pinned CA, client certificate (mTLS), and HTTP or SOCKS5 proxy. The server
  host name is always checked. See [docs/NETWORK.md](docs/NETWORK.md).
- **No SIEM needed:** discreet alerts on the phone (no details, hidden on the lock
  screen), a plain-text report for a period or for trip dates (what may need a look, flags,
  timeline), and a raw NDJSON log export for an analyst.
- **Always-on VPN:** as Device Owner, Farero can lock traffic to a VPN app you choose.
- **Privacy UI:** consent first, app lock, screenshot blocking in release builds.

Also done: intro tour, encrypted backup and restore, tests and CI.

## Build

```sh
./gradlew :shared:jvmTest   # run the matcher/model tests off-device
./gradlew assembleDebug     # build the debug APK
```

## Data credits

The app ships indicators from [Echap's stalkerware-indicators](https://github.com/AssoEchap/stalkerware-indicators)
(CC-BY 4.0), converted by farero-detect into `app/src/main/assets/farero-iocs.json`. The
app shows this source in Settings, under threat-intel feeds.

Fonts: [Fraunces](https://github.com/undercasetype/Fraunces) and
[IBM Plex Sans and Plex Mono](https://github.com/IBM/plex), under the SIL Open Font License
1.1 ([`docs/fonts/`](docs/fonts/)). The app ships static Latin subsets of them in
`app/src/main/res/font/`.

## License

EUPL-1.2.

## How this was made

Farero is AI-assisted. The code was written with an AI coding assistant. The maintainer sets the requirements, reviews and tests every change, and is responsible for each release.
