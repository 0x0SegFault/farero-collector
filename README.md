# farero-collector

<p align="center"><img src="fastlane/metadata/android/en-US/images/featureGraphic.png" alt="The Farero badge, a lighthouse in a brass ring, next to the name FARERO and the words: keep watch on every Android phone" width="720"></p>

<p align="center">
  <a href="https://github.com/0x0SegFault/farero-collector/actions/workflows/build.yml"><img alt="Build" src="https://github.com/0x0SegFault/farero-collector/actions/workflows/build.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="Licence: EUPL-1.2" src="https://img.shields.io/badge/licence-EUPL--1.2-1E2A3A?style=flat-square"></a>
  <img alt="Android 9 or later" src="https://img.shields.io/badge/Android-9%2B%20(API%2028)-1E2A3A?style=flat-square&logo=android&logoColor=white">
  <img alt="Kotlin and Jetpack Compose" src="https://img.shields.io/badge/Kotlin-Compose-1E2A3A?style=flat-square&logo=kotlin&logoColor=white">
  <img alt="No Google services" src="https://img.shields.io/badge/Google%20services-none-C9A15A?style=flat-square">
  <img alt="Device Owner, no root" src="https://img.shields.io/badge/Device%20Owner-no%20root-C9A15A?style=flat-square">
  <img alt="Sigma rules" src="https://img.shields.io/badge/rules-Sigma-C9A15A?style=flat-square">
  <img alt="Status: experimental" src="https://img.shields.io/badge/status-experimental-A8382C?style=flat-square">
  <a href="https://farero.org"><img alt="Website: farero.org" src="https://img.shields.io/badge/web-farero.org-1E2A3A?style=flat-square"></a>
</p>
<p align="center">
  <a href="https://github.com/0x0SegFault/farero-collector/releases"><img alt="Latest release" src="https://img.shields.io/github/v/release/0x0SegFault/farero-collector?include_prereleases&sort=semver&style=flat-square&color=1E2A3A"></a>
  <a href="https://github.com/0x0SegFault/farero-collector/commits/main"><img alt="Last commit" src="https://img.shields.io/github/last-commit/0x0SegFault/farero-collector?style=flat-square&color=1E2A3A"></a>
  <a href="https://github.com/0x0SegFault/farero-collector/issues"><img alt="Open issues" src="https://img.shields.io/github/issues/0x0SegFault/farero-collector?style=flat-square&color=1E2A3A"></a>
  <a href="CONTRIBUTING.md"><img alt="Pull requests welcome" src="https://img.shields.io/badge/PRs-welcome-C9A15A?style=flat-square"></a>
  <a href="PRIVACY.md"><img alt="No telemetry" src="https://img.shields.io/badge/telemetry-none-C9A15A?style=flat-square"></a>
</p>

**FARERO — Forensic Android Rule Engine & Remote Observability.**
*Farero* is Spanish for the lighthouse keeper: the one who watches the light through the night and raises the alarm.

farero-collector is the Android app of **Farero**, free and open-source threat detection
and logging for Android phones. As **Device Owner** it reads the security log, the network
log and the list of apps. It flags tampering, exploit traces, malware and spyware on the
phone with Sigma rules and threat indicators. It ships the raw log and its own alerts
(`FARERO_ALERT`) to your SIEM, or works alone with alerts and a report on the phone.

No root, no account, no Google services, no telemetry. Built by CabaneLab (`0x0SegFault`).

## Screenshots

<p align="center">
  <img src="fastlane/metadata/android/en-US/images/phoneScreenshots/1_opening.png" width="150" alt="Opening screen: the Farero badge over a drawn sea">
  <img src="fastlane/metadata/android/en-US/images/phoneScreenshots/2_home.png" width="150" alt="Home: the flags and the report card">
  <img src="fastlane/metadata/android/en-US/images/phoneScreenshots/3_hunt.png" width="150" alt="Hunt: apps to check and new domains, without a SIEM">
  <img src="fastlane/metadata/android/en-US/images/phoneScreenshots/4_home-night.png" width="150" alt="Home at night">
  <img src="fastlane/metadata/android/en-US/images/phoneScreenshots/5_settings.png" width="150" alt="Settings: the server and what Farero records">
</p>

## The Farero project

| Repository | What it is |
|---|---|
| **farero-collector** (this one) | The Android app: logs, rules and indicators on the phone, forwarding to a SIEM, reports |
| [farero-detect](https://github.com/0x0SegFault/farero-detect) | The event model, the Sigma rules, the pySigma pipelines for Splunk and Elastic, the indicator pack and feed importers. The app's rules are exported from here. |
| [farero-intel](https://github.com/0x0SegFault/farero-intel) | Static analysis of malicious APKs, to turn them into indicators (design stage) |
| [farero.org](https://farero.org) | The website: how it works, a story of one phone over one week, the status |

The repositories share data models, not code: the event model and the indicator pack are
defined in farero-detect.

```mermaid
flowchart LR
  intel["farero-intel<br/>APKs → indicators"] --> detect
  echap["Echap indicators"] --> detect
  detect["farero-detect<br/>Sigma rules · IOC pack"] -- "device rules + IOC pack" --> app
  feeds["Your feeds<br/>MISP · OpenCTI · STIX"] --> app
  subgraph phone["The phone"]
    logs["Security log · network log<br/>app scan · settings"] --> app["farero-collector<br/>encrypted store · rules · traces"]
  end
  app -- "raw log + FARERO_ALERT<br/>syslog TLS · HEC · CEF · NDJSON" --> siem["Your SIEM"]
  app -. "no SIEM" .-> report["Alerts and a report<br/>on the phone"]
```

## Three ways to use it

| Who | How | What you need |
|---|---|---|
| **Company phones** | Always on. Your MDM (Fleet, or any Android Management API MDM) stays the device owner, installs Farero as a required app, gives it the log rights and pushes the server settings, locked. See [docs/MDM.md](docs/MDM.md). | An MDM. No adb. |
| **One-shot check** (journalists, people at risk, helplines) | Make an Android bug report and hunt in it with the same rules and indicators, including MVT STIX files. Works today on a computer with [farero-detect](https://github.com/0x0SegFault/farero-detect#hunt-in-a-bug-report). In the app: in progress. | No adb, no device owner. Developer options on. |
| **Your own phone, always on** | Farero is the device owner. It reads the security and network log all the time. | adb once, on a phone with no accounts. |

### adb commands

```sh
adb devices                                     # the phone must show as "device"
adb install farero-collector-0.1.0.apk          # install (or update) the app

# Always on: make Farero the device owner (the phone must have no accounts)
adb shell dpm set-device-owner io.github.x0x0segfault.farero/.FareroAdminReceiver
adb shell dumpsys device_policy | grep -A3 "Device Owner"   # check

# One-shot check: take a bug report, then hunt in it with farero-detect
adb bugreport farero-check.zip
python3 farero-detect/scripts/bugreport_hunt.py farero-check.zip
```

A bug report holds personal data. Keep it on your computer, and delete it when you are done.

## What it does

- **Collect.** The security log (app starts with APK hash, installs, CA certificates,
  unlock attempts, boot state, adb, USB storage, restarts, log gaps), including the part
  Android keeps from just before a restart. The network log (DNS lookups and connections
  per app). A scan of installed apps (installer, signer, accessibility, device admin,
  keyboard, hidden icon), device settings and data use per app. Only changes are recorded.
  See [docs/contract-v0.2.md](docs/contract-v0.2.md).
- **Detect on the phone.** 25 Sigma rules exported from farero-detect
  (`app/src/main/assets/farero-rules.json`), and 4 exploit-trace rules in code: an unlock
  with no PIN after a restart, adb used before the owner unlocked, a restart with no clean
  shutdown, and a browser that loads a plain-HTTP page and then a never-seen domain. They
  follow public cases from Amnesty International, Citizen Lab and Google.
- **Indicators.** Packages, signing certificates, APK hashes, domains (with subdomains) and
  IP addresses. Bundled: Echap's stalkerware indicators. Yours: MISP (API or feed), OpenCTI
  over TAXII 2.1, STIX 2.1 files (for example MVT indicators) or plain lists. When a feed
  changes, stored events are checked again.
- **Forward.** Syslog RFC 5424 over TLS (default), Splunk HEC, NDJSON or CEF. Optional
  pinned CA, client certificate (mTLS), HTTP or SOCKS5 proxy (Tor through Orbot) and
  always-on VPN. Events wait in an encrypted queue until the server confirms them. See
  [docs/NETWORK.md](docs/NETWORK.md).
- **Without a SIEM.** Discreet alerts on the phone, a Hunt tab, a plain-text report for a
  period or for trip dates, and a raw NDJSON export for an analyst.
- **Protect the data.** SQLCipher store with a key in the Android Keystore, encrypted
  backup and restore, app lock with fingerprint or PIN, screenshot blocking in release
  builds, consent first, intro tour with a safety page.

## Honest limits

- A normal app **cannot** read these logs. For the always-on watch the app must be
  **Device Owner**, set once with adb on a phone with **no accounts**:
  ```sh
  adb shell dpm set-device-owner io.github.x0x0segfault.farero/.FareroAdminReceiver
  ```
- **With an MDM**, the MDM stays the device owner and gives Farero the security-log and
  network-log rights, then pushes the server settings. No adb. See [docs/MDM.md](docs/MDM.md).
- Android hands over the security log in **batches, minutes to hours late**. Farero is not
  a live alarm.
- No app can see an exploit in memory or in the kernel. Farero sees the traces around it.
  A clean report does not prove a clean phone.

## Privacy

Nothing leaves the phone unless you set a server; then events go only to that server over
TLS. No telemetry, no Google or Firebase, no account. `device_id` is a random UUID, never a
hardware id. `INTERNET` is needed for forwarding and feeds (disclosed as an F-Droid
`NonFreeNetwork` anti-feature). See [PRIVACY.md](PRIVACY.md).

## Build

```sh
./gradlew :shared:jvmTest :app:testDebugUnitTest   # tests (rules, model, report, wire formats)
./gradlew :app:lintDebug                           # lint: no warnings allowed
./gradlew :app:assembleDebug                       # debug APK
python3 scripts/check_translations.py              # strings and store texts
```

## Releases

Download the signed APK from the
[Releases](https://github.com/0x0SegFault/farero-collector/releases) page. From 0.2, each
release also has an Android App Bundle (`.aab`), signed with the same key. Install the
`.apk` on a phone. Version 0.1.0 is
the first release. It is experimental: rules and the report format can change. Changes are
in [CHANGELOG.md](CHANGELOG.md).

Check the APK before you install it:

```sh
sha256sum -c farero-collector-0.1.0.apk.sha256
apksigner verify --print-certs farero-collector-0.1.0.apk
```

The certificate must be `CN=Farero` with this SHA-256 fingerprint:

```
a68aeb0fd30562d60a3649a111947cba5334e7b03bb2f058a81341385007c9be
```

Builds are reproducible: the same commit gives the same APK
(`scripts/verify_reproducible.sh`). To get a notice of new releases, use
**Watch → Custom → Releases** on GitHub. How releases are made: [docs/RELEASING.md](docs/RELEASING.md).

## Contributing

Contributions are welcome: code, rules, translations, tests on real phones and bug reports.
Read [CONTRIBUTING.md](CONTRIBUTING.md) first. In short:

- Detection rules go to [farero-detect](https://github.com/0x0SegFault/farero-detect), then
  are exported to this app. Do not edit `farero-rules.json` by hand.
- Every change keeps the tests, lint and the translation check green.
- Write docs and app text in plain English (short sentences, active voice).
- Never put real victim data, real indicators of a private case, or personal details in an
  issue, a test or a commit.

Security problems: do not open a public issue. See [SECURITY.md](SECURITY.md).

If someone may be watching your phone, read the safety page first:
[Coalition Against Stalkerware](https://stopstalkerware.org/) or the
[Access Now Digital Security Helpline](https://www.accessnow.org/help/).

## Credits

- Indicators: [Echap's stalkerware-indicators](https://github.com/AssoEchap/stalkerware-indicators)
  (CC-BY 4.0), converted by farero-detect into `app/src/main/assets/farero-iocs.json`. The
  app shows this source in Settings, under threat-intel feeds.
- Fonts: [Fraunces](https://github.com/undercasetype/Fraunces) and
  [IBM Plex Sans and Plex Mono](https://github.com/IBM/plex), under the SIL Open Font
  License 1.1 ([`docs/fonts/`](docs/fonts/)). The app ships static Latin subsets in
  `app/src/main/res/font/`.

## Contact

- Email: [lacabanelab@farero.org](mailto:lacabanelab@farero.org): questions, deployment in an organisation, helplines and
  NGOs that want to test Farero, press.
- Bugs and ideas: a GitHub issue. Security problems: see [SECURITY.md](SECURITY.md).
- If you are at risk, we cannot check your phone. Contact a support service such as the
  [Access Now Digital Security Helpline](https://www.accessnow.org/help/). Do not put
  personal details in an issue or an email about a case.
- Website: [farero.org](https://farero.org/#contact).

## Licence

EUPL-1.2.

## How this was made

Farero is AI-assisted. The code was written with an AI coding assistant. The maintainer sets the requirements, reviews and tests every change, and is responsible for each release.
