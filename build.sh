#!/bin/zsh
# Builds "Torrent for Mac.app" and installs it in Applications. Needs the Xcode command line tools.
set -e
cd "$(dirname "$0")"
# Built in a temporary folder: synced folders add file attributes that break code signing.
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
app="$work/Torrent for Mac.app"
dest="${DEST:-/Applications}"
[[ -w "$dest" || -n "$DEST" ]] || dest="$HOME/Applications"
mkdir -p "$dest"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources/public" "$work/AppIcon.iconset"

swiftc -O macos/main.swift -o "$app/Contents/MacOS/TorrentForMac"
swiftc macos/icon.swift -o "$work/draw-icon"
"$work/draw-icon" "$work/icon.png"
for s in 16 32 128 256 512; do
  sips -z $s $s "$work/icon.png" --out "$work/AppIcon.iconset/icon_${s}x${s}.png" >/dev/null
  sips -z $((s*2)) $((s*2)) "$work/icon.png" --out "$work/AppIcon.iconset/icon_${s}x${s}@2x.png" >/dev/null
done
iconutil -c icns "$work/AppIcon.iconset" -o "$app/Contents/Resources/AppIcon.icns"

cp macos/Info.plist "$app/Contents/"
cp app.py antivirus.py "$app/Contents/Resources/"
cp public/index.html "$app/Contents/Resources/public/"
codesign --force --sign - "$app"
rm -rf "$dest/Torrent for Mac.app"
ditto "$app" "$dest/Torrent for Mac.app"
echo "Installed $dest/Torrent for Mac.app"
