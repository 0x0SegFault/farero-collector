# Changelog

All releases are on the [Releases](https://github.com/0x0SegFault/farero-collector/releases)
page, with the signed APK, its SHA-256 and the signing certificate.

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
