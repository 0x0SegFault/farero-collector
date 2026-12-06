# Contributing to farero-collector

Thank you for your help. Farero protects people whose phones may be watched, so we keep
the bar high for privacy and for honest claims.

## Where things go

| You want to | Go to |
|---|---|
| Add or change a detection rule | [farero-detect](https://github.com/0x0SegFault/farero-detect): write the Sigma rule there, then run `scripts/export_device_rules.py --collector ../farero-collector` |
| Add indicators | farero-detect (`iocs/`, importers in `scripts/`) |
| Analyse an APK into indicators | [farero-intel](https://github.com/0x0SegFault/farero-intel) |
| Change the app, collection, forwarding or the report | this repository |
| Translate the app | this repository: `python3 scripts/new_language.py <code>` |

## Before you open a pull request

Run the same checks as CI:

```sh
./gradlew :shared:jvmTest :app:testDebugUnitTest :app:lintDebug :app:assembleDebug
python3 scripts/check_translations.py
```

- Tests pass and lint shows no warnings (hints are fine). Explain any new `lint.xml`
  entry in the pull request.
- Logic goes in `shared/` (Kotlin Multiplatform, no `java.*` imports) with tests. Android
  code goes in `app/`.
- A new rule or trace comes with a test that shows when it fires and when it stays quiet.
- A new permission must be explained in `PRIVACY.md` and added to the CI permission
  allowlist in `.github/workflows/build.yml`.
- All user text is in `res/values/strings.xml`.

## Writing

Docs, app text, rule descriptions and commit messages use plain English: short sentences,
active voice, no marketing. Say what a signal can mean and what it cannot prove.

## Data you must not share

- No real victim data, screenshots of a real person's phone, or logs from a real case.
- No indicators from a private investigation unless the owner allows it.
- Use `example.com`, `example.net`, `192.0.2.0/24` and `198.51.100.0/24` in tests and docs.
- Do not resolve or visit indicator domains or addresses to "check" them.

## Commits

One topic per commit. The first line says what changes, in the imperative ("Add …",
"Fix …"). The body says why.

## Conduct

Be kind and direct. Harassment, doxxing or attempts to use Farero against a person are not
accepted and lead to a ban.
