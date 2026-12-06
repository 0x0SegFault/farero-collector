# Releasing

1. Set `versionCode` (+1) and `versionName` in `app/build.gradle.kts`.
2. Write `fastlane/metadata/android/en-US/changelogs/<versionCode>.txt` (500 characters
   at most) and a section in `CHANGELOG.md`.
3. Run the checks:
   ```sh
   ./gradlew :shared:jvmTest :app:testDebugUnitTest :app:lintDebug :app:assembleRelease :app:bundleRelease
   python3 scripts/check_translations.py
   scripts/check_permissions.sh app/build/outputs/apk/release/app-release.apk
   scripts/verify_reproducible.sh .
   ```
4. Install the previous release, add data, install the new APK over it: the data stays.
5. Commit, push, then tag: `git tag -a vX.Y.Z -m "Farero Collector X.Y.Z" && git push origin vX.Y.Z`.
6. The `Release` workflow tests, builds, signs and publishes the APK, the Android App
   Bundle (`.aab`), their SHA-256 files and the certificate fingerprint. It stops if the
   bundle is not signed with the same certificate as the APK. Versions 0.x are marked as
   pre-releases.

## Signing key

The key is `farero-release.jks` with its passwords in `keystore.properties`. Both are
git-ignored. The release workflow gets them from the GitHub environment `release`
(secrets `KEYSTORE_BASE64`, `KEYSTORE_PASSWORD`, `KEY_ALIAS`, `KEY_PASSWORD`), which
accepts only `v*` tags.

If the key is lost, no update can install over the old app. Keep an offline backup of
both files.
