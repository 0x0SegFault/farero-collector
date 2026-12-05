# Network: how events reach your SIEM

farero-collector only connects **out**. It opens no port on the phone, so there is nothing
on the device to attack from the network. This page is about the other end: how to reach
your SIEM without exposing it.

## What is always on

- **TLS on every link.** Syslog runs over TLS (RFC 5425). HTTPS rejects plain `http://`.
- **Host name check.** The server certificate must match the server name.
- **Optional CA pinning.** Paste your private CA, and Farero trusts only that CA.

With these, the event data is safe on any network, also on public Wi-Fi.

## Pick a setup

| Your SIEM | What to set in Farero |
|---|---|
| Cloud SIEM with TLS + token (for example Splunk Cloud HEC) | Server + token. Nothing more. |
| Self-hosted, private CA | Server + **pinned CA**. |
| Self-hosted, must stay off the internet | Put it on a private network. Use **always-on VPN** or a **proxy**. |
| Only your devices may send | Add a **client certificate (mTLS)**. |
| High-risk user (anonymity matters) | **SOCKS5 proxy** to Orbot (Tor), plus a pinned CA. |

## Options

### Always-on VPN (recommended for self-hosted)

Farero is device owner, so it can force all traffic through a VPN app you already use
(WireGuard, OpenVPN, …). With **Block traffic without VPN** on, nothing leaves the phone
outside the tunnel. Your SIEM then listens only on the private network.

Farero does not ship a VPN. Your VPN app does the tunnel; Farero only enforces it.

### Proxy

- **HTTP proxy:** Farero opens a `CONNECT` tunnel, then runs TLS inside it.
- **SOCKS5 proxy:** user and password are optional. The **proxy resolves the SIEM name**,
  so there is no DNS leak. This works with Orbot (`127.0.0.1:9050`).

The proxy only sees encrypted bytes.

### Client certificate (mTLS)

Import a `.p12` file with the device certificate and key. The SIEM then rejects any
client without a valid certificate. This is stronger than a token alone, and lets you keep
the ingest port closed to everybody else.

## Server side checklist

- Listen on TLS only (syslog `6514`, HEC `8088`/`443`).
- Do not open the ingest port to the internet if you can avoid it: use the VPN.
- If you must expose it: require mTLS, limit source IPs, rotate tokens.
- Keep the SIEM's CA private and pin it in Farero.
