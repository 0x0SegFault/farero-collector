#!/bin/bash
# Fail if the APK asks for a permission that is not in this list. The merged manifest also
# holds permissions that libraries add (WorkManager, biometric). A change here must also go
# in PRIVACY.md and the in-app permission list.
# Usage: scripts/check_permissions.sh <apk>
set -euo pipefail
cd "$(dirname "$0")/.."
found=$(scripts/list_permissions.sh "$1" | sort)
allowed=$(printf '%s\n' \
  DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION \
  android.permission.ACCESS_NETWORK_STATE \
  android.permission.FOREGROUND_SERVICE \
  android.permission.INTERNET \
  android.permission.PACKAGE_USAGE_STATS \
  android.permission.POST_NOTIFICATIONS \
  android.permission.QUERY_ALL_PACKAGES \
  android.permission.READ_DROPBOX_DATA \
  android.permission.READ_LOGS \
  android.permission.RECEIVE_BOOT_COMPLETED \
  android.permission.USE_BIOMETRIC \
  android.permission.USE_FINGERPRINT \
  android.permission.WAKE_LOCK | sort)
if [ "$allowed" != "$found" ]; then
  diff <(echo "$allowed") <(echo "$found") || true
  echo "Permissions changed: update PRIVACY.md, the in-app list and scripts/check_permissions.sh"
  exit 1
fi
echo "Permissions match the allowlist."
