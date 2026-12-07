#!/bin/sh
set -eu

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
app="$work/MITRE-RAG Canlı Kanıt.app"
download_dir="$root/web/static/downloads"
archive="$download_dir/MITRE-RAG-Canli-Kanit-Mac.zip"

mkdir -p "$app/Contents/MacOS" "$download_dir"
cp "$root/desktop/Info.plist" "$app/Contents/Info.plist"
xcrun swiftc -parse-as-library -O -target "$(uname -m)-apple-macos13" \
  -module-cache-path "$work/module-cache" "$root/desktop/LiveEvidence.swift" "$root/desktop/SecurityAudit.swift" "$root/desktop/SystemMetrics.swift" \
  -o "$app/Contents/MacOS/LiveEvidence"
codesign --force --sign - "$app"
ditto -c -k --keepParent "$app" "$work/companion.zip"
mv "$work/companion.zip" "$archive"
sh "$root/scripts/prepare_mac_app_icons.sh"
printf '%s\n' "$archive"
