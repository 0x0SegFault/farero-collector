# Changelog

All releases are on the [Releases](https://github.com/0x0SegFault/farero-collector/releases)
page, with the signed APK, its SHA-256 and the signing certificate.

## Unreleased

- Fix: the first-run text said "Farero is the device owner" on every phone. It now says
  what Farero reads with each kind of right.

## 0.5.0 (experimental)

- **Data tab.** Every stored event, newest first, with a search (`word`, `field:word`,
  `field=value`, `-term`) and a filter by source. Tap an event for all its fields, the
  rules that fired on it and how to investigate. Tap a field to search all events with the
  same value.
- **Rules tab.** Every rule on the phone, with what it looks for, why it matters, the known
  false positives, the investigation steps, where it runs and its references. The
  indicator sources (built in and your feeds) with a lookup: type a value to see which
  source lists it and under which name.
- **Investigate a hit.** Flags in Hunt show the rule texts and, for crashes, the evidence:
  the dates and the causes (addresses hidden, so the same cause counts as one).
- **Hunt.** A progress bar with the step (of 4), the MB read and the events checked. The
  last check is shown. "Make a bug report" opens Developer options and waits, with a timer,
  for you to share the report to Farero.
- **DNS watch.** A lookup that Farero blocks now has `dns_blocked`, `ioc_list` and
  `ioc_name`, and gives a notice (discreet or detailed, as set for alerts).
- Home shows which sources run (DNS watch, crash log too) and says "Watching DNS" when only
  the DNS watch runs. The report card moved to the Data tab.
- Fix: after an update, the check of new rules on stored events flagged Farero's own DNS
  VPN service.
- **Grouped results (Hunt).** The same rule on the same app or process is now one flag,
  with the number of hits and the first and last time. A hit that repeats for months
  shows a note: this is more often a bug than an attack. A new "Overview" counts the hits
  by rule, by app or process and by indicator list, in the app and in the report.
- Long crash messages are cut to their first line.
- **Links in SMS (Hunt).** Pick an Android backup (`backup.ab`, from `adb backup` or
  AndroidQF "SMS only"), alone or in an AndroidQF archive. Farero checks the links in the
  SMS and MMS texts against the domain indicators. It keeps only the links, not the texts
  or the phone numbers. A backup with a password is refused.
- Rule types in "What was checked" no longer say "always-on only" for network and
  security log rules: an intrusion log has that data too.
- **Sequence rules.** Steps that are common alone but point to a spy app set up by hand
  when they come in order: unknown sources allowed, then an app installed within 30
  minutes; an app from outside a store that gets accessibility or device admin within
  24 hours. They run on the live logs and on checked files.
- After an app update, the next scan checks the stored events with the rules the update
  added.

## 0.4.0 (experimental)

- **Android 16 intrusion log (Hunt).** Pick an exported intrusion log (a .txt file or a ZIP
  of them): Farero reads its DNS lookups, connections and security events and checks them
  with the same rules and indicators. An AndroidQF archive with an `intrusion_logs/` folder
  is read with its intrusion log. Also read: Bluetooth connections, key integrity
  violations, crypto self-tests and "logging stopped".
- New flags show on Home and Hunt as soon as a background check ends, with no restart.
- Rules that count events in a time window (many wrong unlocks, restarts or crashes in a
  few minutes) now work on a checked file: each event is counted at its own time.
- Fixed: in a checked file, these rules could fire on events far apart in time (for
  example 3 crashes of one process over weeks).
- Fixed: an intrusion log showed its first event as "Last event".
- Library update: AndroidX Biometric 1.4.0 (app lock).

- **DNS monitor (Settings, optional).** For phones with no device owner: a local VPN for
  DNS only shows the domains each app looks up, in Hunt, and checks them with the domain
  indicators and rules. Optional: block known bad domains. Lookups go on to the DNS
  servers of the network, as before. Stops when another VPN app starts.
- **More settings in the app scan**, readable with no special access: user CA
  certificates by name, a proxy, Private DNS, another VPN, another device or profile owner.
  New flags (medium): a user CA certificate, a proxy, another app as device owner.

- **Paired Bluetooth devices (Hunt).** The bug report lists the devices paired with the
  phone. A flag (low) for a paired keyboard: a pairing stays after a restart, so this also
  shows a keyboard that is not connected now.
- **Self-check** in Settings: is this app signed with the published Farero key, and what log
  access it has. A change of log access (for example an MDM removed the delegation) goes to
  "What Farero did".

## 0.3.0 (experimental)

- **Boot check (Hunt).** Key attestation: the secure hardware signs a record of how the
  phone started (verified boot state, bootloader lock, patch levels). Farero checks the
  chain against the Google roots and shows the result. Share the chain as a file and check
  it on a computer with farero-detect `scripts/verify_attestation.py`, with a code you
  choose so the file cannot be an old one.
- Library updates: Kotlin 2.5.0, coroutines 1.11.0, OkHttp 4.12.1, Fragment 1.9.1,
  WorkManager 2.12.0.
- Store text: Hunt and the boot check are in the description.

## 0.2.9 (experimental)

- **Banking malware.** A flag for an app from outside a store that reads the screen and can
  draw over other apps (fake login screens), and one when the default SMS app is not from a
  store.
- **NFC relay.** A flag for an app from outside a store that can act as an NFC bank card.
- **Fake apps.** A flag for an app with the name of WhatsApp, Signal, Telegram, Chrome, the
  Play Store or Google Play services that is not the real app (live scan), and one for an
  app that gives a store as its installer but was installed over USB (adb).
- A flag for a VPN app from outside a store (low).
- Hunt lists these powers for apps from outside a store.
- **USB devices (Hunt).** The bug report logs (system log, kernel log, kernel log from
  before the last restart) show each USB device connected. A flag for a device that gives
  the version 12.34 (a sign of an emulated device), one for devices seen in a known
  exploit chain, and a low entry for each USB device.
- **Gaps in the security log.** Each security log event has an id one above the last. A
  jump means events were lost or removed: Farero flags it with the number of lost events.
- **What Farero did.** A list in Settings of each scan, crash record read, send to your
  server, feed download, Hunt, backup and report. It stays on the phone.
- Hunt shows the crash records it found, with readable names, and goes to the top when a
  new result arrives. The last Hunt result is kept after a restart.
- "What's new" in About, also shown once after an update.
- Settings shows the new feed status when a feed download ends.
- 61 rules now.

## 0.2.8 (experimental)

- **Exploited bugs you are not patched for.** Farero knows the Android bugs that are
  exploited in the wild (CISA list) and the patch level that fixes each one (Android
  security bulletins). Live and in Hunt it says how many your phone lacks, with the CVE ids.
  A bug in one chip vendor's code counts only on a phone with that vendor.
- **Crash in context.** A memory-error crash in a part of Android with such an unfixed bug
  (media, images, framework, kernel...) raises a high flag. It says the crash matches; a
  crash cannot prove which bug it was.
- **Kernel crashes.** Hunt reads the kernel log kept from before the last restart, and the
  live crash reader reads the same from DropBox: a kernel panic or a KASAN memory error is
  now a crash too.
- **USB and Bluetooth.** Hunt lists keyboards connected over USB or Bluetooth (a fake
  keyboard can type commands). Live, on Android 15 and later, Farero records Bluetooth
  connections and NFC on or off, and flags many failed Bluetooth connections in a short time.
- **Known feeds.** One tap adds an Amnesty indicator file (Pegasus, NoviSpy and others).
  Farero cannot include these files; the phone downloads them from Amnesty.
- 51 rules now.

## 0.2.7 (experimental)

- **Crash triage.** For each crash, Farero shows what it most likely is: a memory error (this
  can be an attack), a memory error stopped by memory tagging (MTE), stopped by another
  process (a person or a tool), or a null pointer (most often a bug). A process that reads
  data from outside (media, messages, Bluetooth, NFC, radio) is marked.
- **Live crash records.** With three rights given once with adb (see the README), Farero
  reads the crash records that Android keeps (DropBox) at each scan, so the crash rules also
  run live, not only in Hunt.
- **New crash rules:** memory error in a process that reads data from outside (high), MTE
  fault (high), memory error in a system process (medium), 3 or more crashes of one system
  process in 10 minutes (medium).
- **New rules for apps installed over USB (adb)** that read the screen or the notifications
  (high). In 2024, spyware was installed this way on the phones of journalists and
  activists in Serbia after a forensic unlock. Farero records which app started each
  install (Android 11 and later), live and in Hunt.
- 46 rules now.

## 0.2.6 (experimental)

- **MVT indicators built in.** 1,507 indicators of mercenary spyware (Predator, Candiru,
  RCS Lab, Cellebrite, BTMOB, Spyrtacus and others) from mvt-indicators (MIT). The feed
  rules check them live and in Hunt, with no setup.
- **New rules for apps not from a store:** the app receives incoming SMS (medium), watches
  calls (low), can install other apps (low). The live scan counts a receiver also when it
  is turned off: the app can turn it on at any time.
- **Hunt: apps removed before the check.** The battery history keeps the names of removed
  apps. New rules: known stalkerware removed (high), an app from an indicator feed removed
  (high).
- **Hunt: battery use** of the 5 user apps that use the most.
- **New rules:** a root manager app is installed (medium), verified boot is not green
  (medium). Phone settings show a test or changed system build.
- **Crashes grouped by process**, with the count and the dates. A crash flag names the
  process.
- **Security:** a shared file must come from another app (no file:// path, no Farero
  uri). The bug report reader cuts very long lines.
- 40 rules now.

## 0.2.5 (experimental)

- **Hunt reads the crash files** (tombstones) in the bug report zip. Android keeps the last
  30 or so, sometimes for months, so Hunt now sees crashes older than the DropBox records.
  For each crash: the process, system process or app, the signal, what sent it, the cause or
  abort message, and the top of the backtrace.
- **New rule: a system process crashed** (low). A failed exploit often crashes the service
  it attacks. Bugs do too: the list helps to see a pattern.
- **New rule: the security patch is more than 6 months old** (medium).
- **Phone settings in Hunt:** the last system update (build date) and the last backup by
  Android. 33 rules now.

## 0.2.4 (experimental)

- **Hunt report starts with what was checked:** what rules and indicators look for, how
  many apply to a bug report, the data read, then the result.
- **The file picker opens in Bug reports** and shows only ZIP files. It says the ZIP
  appears 1 to 5 minutes after you start the report.
- **One line per app and sense:** images and videos no longer show "files and photos" twice.
- **Removed "Check these yourself":** Farero cannot check other apps, so the list did not help.

## 0.2.3 (experimental)

- **Hunt:** says which file to pick: the bug report ZIP, not the .txt files or the
  screenshot that Android saves next to it. A file with no app list now gives a clear error,
  never an empty "nothing found".
- **Hunt:** says that Android saves a screenshot with each bug report, so you can delete it.

## 0.2.2 (experimental)

- **Hunt result and report: "What was checked".** The rules by type and how many can apply
  to a bug report, the data the report held (apps, accessibility, device admins,
  notification access, private data uses, crashes, settings), what a bug report never holds
  (security log, network log, SMS), and the indicators by type and source.
- **New rule: an app not from a store read or sent SMS.** Phishing SMS (smishing) often
  leads to an APK file; malware installed this way steals login codes from SMS and can send
  SMS to spread. 31 rules now.
- **Check these yourself:** where to look for a linked device in WhatsApp, Signal, Telegram
  and the Google account. An account takeover often adds one, and Farero cannot see it.
- **Export advice:** share the report with a helpline, export the events for an analyst.

## 0.2.1 (experimental)

- **Hunt:** buttons open About phone and Developer options directly, and the step shows
  when Developer options are on. The card says which report to take (Full report).
- **Hunt as device owner:** one button asks Android for a bug report. After you tap Share
  in Android's notice, Farero checks it.
- **Hunt result and report:** how many rules and indicators were checked, and the
  indicator sources.
- **Fix:** events now record the real app version (0.2.0 recorded 0.1.0).

## 0.2.0 (experimental)

- **Check a bug report (Hunt).** Share an Android bug report or an AndroidQF archive to
  Farero, or pick the file. Farero reads it on the phone, with no rights, and runs the same
  rules and indicators. The result shows the flags with advice, the apps with special
  powers, the apps that used the microphone, camera, location or other private data, the
  crashes of core services and the phone settings. Share a findings-only report, save it,
  or export all events as NDJSON. The parsers come from farero-detect as data.
- **5 new rules:** an app not from a store used the microphone or camera, background
  microphone or camera use, a crash of the core Android service, and known-bad or feed APK
  hashes on the app list.
- **Deploy with an MDM:** the MDM gives Farero the log rights (delegated scopes) and pushes
  its settings as managed configuration, locked if wanted. See docs/MDM.md.
- **Hunt** says that rules run on each log batch by themselves when Farero has log access.
- **Releases** also have an Android App Bundle (.aab), signed with the same key.

## 0.1.0 (experimental)

First version. Everything is experimental: rules can change and the report format can change.

- **Collect** as device owner: the security log (with the part kept from before a restart),
  the network log (DNS lookups and connections per app), the app list, settings and data
  use per app. Only changes are recorded.
- **Detect on the phone:** 25 Sigma rules exported from farero-detect, and 4 exploit-trace
  rules: unlock with no PIN after a restart, adb before the owner unlocked, restart with no
  clean shutdown, plain-HTTP page then a never-seen domain.
- **Indicators:** packages, signers, APK hashes, domains and IP addresses. Bundled: Echap's
  stalkerware indicators. Yours: MISP, OpenCTI (TAXII 2.1), STIX 2.1 or plain lists.
- **Forward:** syslog RFC 5424 over TLS, Splunk HEC, NDJSON or CEF; pinned CA, mTLS,
  HTTP or SOCKS5 proxy, always-on VPN; an encrypted queue until the server confirms.
- **Without a SIEM:** discreet alerts, Hunt tab, plain-text report for a period or a trip,
  raw NDJSON export.
- **Protect the data:** SQLCipher store, encrypted backup and restore, app lock,
  screenshot blocking, consent first, intro tour with a safety page.

Known limits: Android delivers the security log in batches, minutes to hours late. No app
can see an exploit in memory; Farero sees traces around it. A clean report does not prove
a clean phone.
