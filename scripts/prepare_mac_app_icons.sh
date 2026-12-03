#!/bin/sh
set -eu

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
icons="$root/web/static/downloads/app-icons"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$icons"

save_icon() {
  bundle=$1
  plist="$bundle/Contents/Info.plist"
  [ -r "$plist" ] || return 0
  id=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$plist") || return 0
  name=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIconFile' "$plist" 2>/dev/null) || return 0
  case "$name" in
    *.icns) ;;
    *) name="$name.icns" ;;
  esac
  source="$bundle/Contents/Resources/$name"
  [ -r "$source" ] || return 0
  /usr/bin/sips -s format png -Z 96 "$source" --out "$work/$id.png" >/dev/null
  mv -f "$work/$id.png" "$icons/$id.png"
}

save_icon /System/Applications/Notes.app
save_icon /System/Applications/Reminders.app
save_icon /System/Applications/Calculator.app
save_icon /System/Applications/Messages.app
save_icon /System/Applications/Photos.app
save_icon "/System/Applications/System Settings.app"
save_icon /System/Applications/Utilities/Terminal.app
save_icon /Applications/Safari.app
save_icon "$HOME/Applications/Visual Studio Code.app"
save_icon "$HOME/Applications/ChatGPT.app"
save_icon "/Applications/Visual Studio Code.app"
save_icon /Applications/ChatGPT.app
