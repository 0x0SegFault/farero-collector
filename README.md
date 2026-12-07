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

## How to use it

Pick one of three ways. All three use the same rules and indicators.

| | Always on, with an MDM | Always on, with adb | One-time check of a bug report |
|---|---|---|---|
| **For** | Company and NGO phones | Your own or a dedicated phone | Anyone, now: journalists, people at risk, helplines |
| **You need** | An MDM (Fleet or any Android Management API MDM) | A computer with adb, once; a phone with no accounts | Only the phone |
| **Farero sees** | Security log, network log, apps, settings | Security log, network log, apps, settings | Apps, their powers, microphone and camera use, crashes, settings |
| **Time** | 10 minutes for the MDM admin | 5 minutes | About a minute, plus 1 to 3 minutes for Android |

### 1. Always on, with an MDM

1. In your MDM, add Farero Collector as a **required app**, so the user cannot remove it.
2. Give Farero the **security logging** and **network logging** rights (delegated scopes).
3. Push the server settings as **managed configuration**, locked if you want.
4. Open the app once on the phone.

Your MDM stays the device owner. No adb. Full steps, keys and an example: [docs/MDM.md](docs/MDM.md).

**What you get:** Settings shows "Your organisation's MDM gave Farero access to the logs".
Events and alerts go to your SIEM, or stay on the phone.

### 2. Always on, with adb

1. Remove all accounts from the phone (Android sets a device owner only without accounts).
   A fresh or dedicated phone is best.
2. On the phone: **Settings → About phone → tap Build number 7 times**, then
   **Developer options → USB debugging** on.
3. Connect the phone with a USB **data** cable (a charge-only cable shows no device), or
   without a cable, over Wi-Fi (Android 11 or later, phone and computer on the same network):
   **Developer options → Wireless debugging → Pair device with pairing code**, then
   `adb pair <ip>:<pairing port>` (type the code) and `adb connect <ip>:<port>`.
4. Run:
   ```sh
   adb devices                                     # the phone must show as "device"
   adb install farero-collector-0.3.0.apk
   adb shell dpm set-device-owner io.github.x0x0segfault.farero/.FareroAdminReceiver
   adb shell dumpsys device_policy | grep -A3 "Device Owner"   # check
   # Optional: crash records (how a process crashed: memory error, bug, stopped by a person)
   adb shell pm grant io.github.x0x0segfault.farero android.permission.READ_LOGS
   adb shell pm grant io.github.x0x0segfault.farero android.permission.READ_DROPBOX_DATA   # Android 14+
   adb shell appops set io.github.x0x0segfault.farero GET_USAGE_STATS allow
   ```
4. Open Farero, read the tour and the safety page, and turn on logging. Add your accounts
   back if you want, and a server later if you want.

**What you get:** the Home screen with flags and the report, Hunt with the apps and domains
to check, and alerts. Android gives the security log in batches, minutes to hours late.
Each batch is checked when it arrives, and stored events are checked again when an
indicator feed changes. You do nothing.

<p align="center">
  <img src="fastlane/metadata/android/en-US/images/phoneScreenshots/2_home.png" width="180" alt="Home: the flags and the report card">
  <img src="fastlane/metadata/android/en-US/images/phoneScreenshots/3_hunt.png" width="180" alt="Hunt: apps to check and new domains">
  <img src="fastlane/metadata/android/en-US/images/phoneScreenshots/5_settings.png" width="180" alt="Settings: the server and what Farero records">
</p>

### 3. One-time check of a bug report (Hunt)

In the app (0.2 and later). No computer and no rights needed. The buttons open the right
screens:

1. Install Farero and open **Hunt → Check a bug report**.
2. **Open About phone** and tap Build number 7 times. Come back: the step shows ✓.
3. **Open Developer options** → **Take bug report** → **Full report**. Full report has all
   that Farero reads. Interactive report also works, but asks more.
4. After 1 to 5 minutes, the notice says the report is ready: tap it → **Share** → **Farero**.
   Or tap **Pick the bug report ZIP file**. Android saves several files: pick the `.zip`
   (the biggest, 10 to 50 MB), not the `.txt` files or the screenshot.
   If Farero is device owner, one button does all this: **Make a bug report now**.
5. Read the result in **Hunt**. Share the report, or export the events for an analyst.
6. Turn Developer options off, and delete the bug report and its screenshot (Android takes
   one of your screen with each report).

On a computer, with [farero-detect](https://github.com/0x0SegFault/farero-detect#hunt-in-a-bug-report-or-an-androidqf-archive):

```sh
adb bugreport farero-check.zip
python3 farero-detect/scripts/hunt.py farero-check.zip
python3 farero-detect/scripts/hunt.py farero-check.zip --iocs my-iocs.json   # plus MVT STIX indicators
```

AndroidQF archives work the same way.

**Android 16 intrusion log.** With Advanced Protection on, Android can keep an intrusion log:
DNS lookups, connections and security events, for months. Export it, then pick it in
**Hunt → Pick the bug report ZIP file** (a `.txt` file or a ZIP of them). Farero checks it
with the same rules and indicators. It has no app list: for apps with spy powers, check a
bug report too.

<p align="center">
  <img src="fastlane/metadata/android/en-US/images/phoneScreenshots/6_bugreport_check.png" width="180" alt="Hunt: result of a bug report, 2 flags need a look, with the counts of flags, apps with powers and private data uses">
  <img src="fastlane/metadata/android/en-US/images/phoneScreenshots/7_bugreport_flags.png" width="180" alt="Hunt: the flags of a bug report, an app from outside a store that is a device admin, and USB debugging on">
</p>

**What you get:** a result with
- the flags, each with what it means and what to check;
- the apps with special powers (device admin, accessibility, notification access) and
  where each came from;
- the apps that used the microphone, camera, location, SMS or other private data, when,
  and if it was in the background;
- crashes: crash records of core Android services, and the crash files (tombstones) with
  the process, system or app, the signal and the cause;
- the phone settings (security patch and its age, last system update, last backup by
  Android, verified boot, adb).

The report you share holds only these findings, not the full app list. A bug report has
no security log and no network log, so it cannot show unlocks, restarts or domains: use
way 1 or 2 for those. The bug report itself holds personal data: keep it private.

### Without device owner: the DNS monitor

Settings → **Watch DNS lookups**. Farero uses Android's VPN slot for DNS only: the phone
gets one DNS server inside Farero and one route to it. All other traffic goes out as before.
Each lookup goes on to the DNS servers your network gives, and Android tells Farero which
app made it (Android 10 and later). The lookups go into **Hunt → Domains contacted** and
are checked with the same domain indicators and rules as the network log.
**Block known bad domains** answers "no such domain" for a domain in the indicators.

Limits:
- Android has one VPN slot. With another VPN app on (Proton VPN or others), the DNS
  monitor cannot run, and Android stops it when the other VPN starts.
- With Private DNS set to a provider name (strict mode), Android encrypts lookups to that
  provider and they do not come to Farero.
- An app with its own encrypted DNS (DNS over HTTPS) is not seen.
- With device owner or an MDM, the network log already has all this, next to any VPN: the
  DNS monitor is not needed.

**In all these ways**, a clean result does not prove a clean phone. No app can see an
exploit in memory or in the kernel; Farero sees the traces around it. If someone may watch
your phone, read the safety page in the app first, and talk to a support service before
you remove anything.

## What it does

- **Collect.** The security log (app starts with APK hash, installs, CA certificates,
  unlock attempts, boot state, adb, USB storage, restarts, log gaps), including the part
  Android keeps from just before a restart. The network log (DNS lookups and connections
  per app). A scan of installed apps (installer, signer, accessibility, device admin,
  keyboard, hidden icon), device settings and data use per app. Only changes are recorded.
  The settings include what any app can read with no special access: user CA
  certificates, a proxy, Private DNS, a VPN, and an app other than Farero as device or
  profile owner. See [docs/contract-v0.2.md](docs/contract-v0.2.md).
- **DNS monitor (optional, no device owner needed).** See below.
- **Detect on the phone.** 65 Sigma rules exported from farero-detect
  (`app/src/main/assets/farero-rules.json`), and 4 exploit-trace rules in code: an unlock
  with no PIN after a restart, adb used before the owner unlocked, a restart with no clean
  shutdown, and a browser that loads a plain-HTTP page and then a never-seen domain. They
  follow public cases from Amnesty International, Citizen Lab and Google.
- **Indicators.** Packages, signing certificates, APK hashes, domains (with subdomains) and
  IP addresses. Bundled: Echap's stalkerware indicators and the MVT indicators for
  mercenary spyware (Predator, Candiru, RCS Lab, Cellebrite, BTMOB, Spyrtacus and others).
  Yours: MISP (API or feed), OpenCTI over TAXII 2.1, STIX 2.1 files (for example the
  Pegasus file of Amnesty, which we cannot bundle) or plain lists. When a feed
  changes, stored events are checked again.
- **Forward.** Syslog RFC 5424 over TLS (default), Splunk HEC, NDJSON or CEF. Optional
  pinned CA, client certificate (mTLS), HTTP or SOCKS5 proxy (Tor through Orbot) and
  always-on VPN. Events wait in an encrypted queue until the server confirms them. See
  [docs/NETWORK.md](docs/NETWORK.md).
- **Boot check.** The secure hardware of the phone signs a record of how the phone
  started (key attestation): verified boot, bootloader lock, patch levels. The phone checks
  the chain against the Google roots, and you can share it to check it on a computer with
  farero-detect `scripts/verify_attestation.py` and a code you choose.
- **Without a SIEM.** Discreet alerts on the phone, a Hunt tab, a plain-text report for a
  period or for trip dates, and a raw NDJSON export for an analyst.
- **Protect the data.** SQLCipher store with a key in the Android Keystore, encrypted
  backup and restore, app lock with fingerprint or PIN, screenshot blocking in release
  builds, consent first, intro tour with a safety page.

## The Farero project

| Repository | What it is |
|---|---|
| **farero-collector** (this one) | The Android app: logs, rules and indicators on the phone, forwarding to a SIEM, reports |
| [farero-detect](https://github.com/0x0SegFault/farero-detect) | The event model, the Sigma rules, the pySigma pipelines for Splunk and Elastic, the indicator pack and feed importers. The app's rules are exported from here. |
| [farero-intel](https://github.com/0x0SegFault/farero-intel) | Static analysis of malicious APKs, to turn them into indicators (v0.1, early) |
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
`.apk` on a phone. All 0.x versions are experimental: rules and the report format can
change. Changes are in [CHANGELOG.md](CHANGELOG.md).

To get updates, add Farero to [Obtainium](https://obtainium.imranr.dev/) with this link
and turn on **Include prereleases** (0.x versions are pre-releases):
`obtainium://add/https://github.com/0x0SegFault/farero-collector`

Check the APK before you install it:

```sh
sha256sum -c farero-collector-0.3.0.apk.sha256
apksigner verify --print-certs farero-collector-0.3.0.apk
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
- Indicators: [MVT indicators](https://github.com/mvt-project/mvt-indicators) (MIT,
  Copyright (c) 2022 MVT), the files hosted in that repository, converted by farero-detect
  into `app/src/main/assets/farero-mvt.json`. The MIT licence text is in
  [farero-detect NOTICE](https://github.com/0x0SegFault/farero-detect/blob/main/NOTICE).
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
