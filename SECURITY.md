# Security policy

## Report a problem

Do not open a public issue for a security problem. Use GitHub's private reporting:
**Security** tab, **Report a vulnerability**, in this repository. If you cannot use
GitHub, write to [lacabanelab@farero.org](mailto:lacabanelab@farero.org).

Tell us:

- what the problem is and what an attacker can do with it;
- the steps to reproduce it, and the Android version and phone;
- the commit or version you tested.

Do not include real personal data or logs from a real person's phone.

We answer within 7 days. We fix confirmed problems as fast as we can and credit you in the
changelog, unless you ask us not to.

## Scope

In scope: the app, its encrypted store and backups, forwarding (TLS, certificate pinning,
mTLS, proxy), feed parsing, the on-phone rules, and anything that lets an attacker hide
events from Farero or read what Farero collected.

Out of scope: problems that need root or an unlocked boot loader on the phone, and
problems in Android itself (report those to the Android security team).

## Supported versions

There is no release yet. Until v0.1, fixes go to the `main` branch only.
