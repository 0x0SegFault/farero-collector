#!/bin/bash
# Build the unsigned release APK twice from two separate copies of the project and compare.
# Usage: verify_reproducible.sh <project-dir>     (needs about 2 x the project build size on disk)
set -e
SRC=$(cd "${1:-.}" && pwd)
WORK=$(mktemp -d)
for d in a b; do
  rsync -a --exclude build --exclude .gradle --exclude .kotlin --exclude .git \
        --exclude '*.jks' --exclude keystore.properties "$SRC/" "$WORK/$d/"
  (cd "$WORK/$d" && ./gradlew assembleRelease --no-build-cache --no-configuration-cache --console=plain -q)
done
A=$(sha256sum "$WORK"/a/app/build/outputs/apk/release/*-unsigned.apk | cut -d' ' -f1)
B=$(sha256sum "$WORK"/b/app/build/outputs/apk/release/*-unsigned.apk | cut -d' ' -f1)
rm -rf "$WORK"
if [ "$A" = "$B" ]; then echo "REPRODUCIBLE $A"; else echo "NOT REPRODUCIBLE: $A vs $B"; exit 1; fi
