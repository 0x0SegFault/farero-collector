#!/bin/bash
# SPDX-License-Identifier: EUPL-1.2
# Print the permissions that a built APK requests, one per line, sorted.
# CI compares this list with the allowlist in .github/workflows/build.yml, which must
# match PRIVACY.md. The app's own package prefix is removed, so the list is the same
# for every build type.
# Usage: scripts/list_permissions.sh <apk>
set -euo pipefail
APK="${1:?usage: list_permissions.sh <apk>}"
SDK="${ANDROID_HOME:-$HOME/Android/Sdk}"
AAPT=$(ls "$SDK"/build-tools/*/aapt2 | sort -V | tail -1)
"$AAPT" dump permissions "$APK" \
  | sed -n "s/^uses-permission: name='\(.*\)'/\1/p" \
  | sed 's/^io\.github\.x0x0segfault\.farero\.//' \
  | sort
