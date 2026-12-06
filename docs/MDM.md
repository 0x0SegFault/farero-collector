# Deploy Farero with an MDM

On a phone that your organisation manages, the MDM is the device owner. Farero does not
replace it. The MDM gives Farero two rights ("delegated scopes"), and pushes its settings.
The user does not need adb.

| Farero needs | Delegated scope | Android |
|---|---|---|
| The security log | security logging (`delegation-security-logging`) | 12 or later |
| The network log (DNS lookups and connections) | network logging (`delegation-network-logging`) | 10 or later |
| The number of installed CA certificates (optional) | certificate installation (`delegation-cert-install`) | 10 or later |

The app scan, device settings and the rules work without any scope.

## Steps

1. **Install Farero** with the MDM, as a required app. A required (force-installed) app
   cannot be uninstalled by the user.
2. **Give the scopes** to the package `io.github.x0x0segfault.farero`.
3. **Push the settings** (managed configuration, below). Use `lock_settings` so the user
   cannot change the server or turn the logs off in the app.
4. **Open Farero once** on the phone, or let the MDM launch it. Android sends no events to
   an app that was never opened. Farero then turns the logs on and starts its scan.

Farero raises a flag if logging stops or if the log has a gap. Other tampering (turning off
the MDM, factory reset) is for the MDM to block, for example with "factory reset disabled"
and "debugging disabled".

### Android Management API (AMAPI)

MDMs built on Google's Android Management API take a policy like this. Check that your MDM
lets you set `delegatedScopes` and `managedConfiguration`:

```json
{
  "applications": [{
    "packageName": "io.github.x0x0segfault.farero",
    "installType": "FORCE_INSTALLED",
    "delegatedScopes": ["SECURITY_LOGS", "NETWORK_ACTIVITY_LOGS"],
    "managedConfiguration": {
      "siem_type": "syslog_tls",
      "siem_host": "siem.example.com",
      "siem_port": 6514,
      "siem_ca_pem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----",
      "network_logging": true,
      "alert_mode": "OFF",
      "lock_settings": true
    }
  }]
}
```

AMAPI installs apps from managed Google Play. Your organisation can add the signed APK
there as a private app.

### Other MDMs and custom device owners

Any device-owner app can call `DevicePolicyManager.setDelegatedScopes(admin,
"io.github.x0x0segfault.farero", scopes)`. To try it without an MDM, use Google's
[TestDPC](https://github.com/googlesamples/android-testdpc) as the device owner:
**Generic delegation → Farero Collector → Access security logging, Access network
logging → Save.** This is how the delegate mode was tested (Android 15 emulator).

## Managed configuration keys

All keys are optional. A key that is not set keeps what the user chose in the app.

| Key | Type | Meaning |
|---|---|---|
| `siem_type` | `syslog_tls` or `https` | Turns on forwarding to your server |
| `siem_format` | `SYSLOG_RFC5424`, `NDJSON`, `SPLUNK_HEC`, `CEF` | Default: syslog for `syslog_tls`, NDJSON for `https` |
| `siem_host`, `siem_port` | text, number | For `syslog_tls` (port is often 6514) |
| `siem_url` | text | For `https`; must start with `https://` |
| `siem_token` | text | Splunk HEC token or bearer token |
| `siem_ca_pem` | text | Pinned CA: Farero trusts only this CA for the server |
| `client_cert_p12`, `client_cert_password` | text | Mutual TLS: base64 PKCS#12 and its password |
| `proxy_type`, `proxy_host`, `proxy_port` | `none`/`http`/`socks5`, text, number | Proxy to the server |
| `network_logging` | true/false | Network log on or off |
| `app_scan` | true/false | App scan on or off |
| `alert_mode` | `OFF`, `DISCREET`, `DETAILED` | Alerts on the phone; `OFF` suits a SOC fleet |
| `lock_settings` | true/false | The user cannot change these settings in the app |

Settings that are incomplete (for example `https` with an `http://` address) or a CA that
does not load are ignored and logged; the previous settings stay.

## Without an MDM

- **Farero as device owner:** once with adb on a phone with no accounts
  (`adb shell dpm set-device-owner io.github.x0x0segfault.farero/.FareroAdminReceiver`),
  or with a QR code at the first screen after a factory reset.
- No app can read the security log or the network log without one of these. That is an
  Android rule, not a Farero choice.
