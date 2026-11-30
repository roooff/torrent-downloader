#!/bin/zsh
# Makes dist/TorrentForMac.dmg: a copy of the app that needs nothing else installed.
# The result runs only on the same chip type and macOS version (or newer) as the Mac that built it.
set -e
cd "$(dirname "$0")"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/image" dist

DEST="$work/image" ./build.sh
app="$work/image/Torrent for Mac.app"
"$(brew --prefix)/bin/python3" -I macos/bundle.py "$app"
major="$(sw_vers -productVersion | cut -d. -f1)"
/usr/libexec/PlistBuddy -c "Set :LSMinimumSystemVersion $major.0" "$app/Contents/Info.plist"
codesign --force --sign - "$app"
codesign --verify --deep --strict "$app"

cp LICENSE "$work/image/LICENSE.txt"
cat > "$work/image/READ ME FIRST.txt" <<TXT
Torrent for Mac  (Apple Silicon, macOS $major or newer)

1. Drag "Torrent for Mac" onto the Applications folder.
2. Open it. macOS will say it cannot check the app, because it is not signed with a paid Apple account.
3. Open System Settings > Privacy & Security, scroll down and press "Open Anyway". Only needed once.

Download and share only what you have the right to.

Инсталиране: влачи програмата в Applications и я отвори. Ако macOS я спре, отиди в
System Settings > Privacy & Security и натисни "Open Anyway". Прави се само веднъж.
TXT
ln -s /Applications "$work/image/Applications"
name="dist/TorrentForMac-$(uname -m).dmg"
rm -f "$name"
hdiutil create -quiet -volname "Torrent for Mac" -srcfolder "$work/image" -format UDZO "$name"
shasum -a 256 "$name"
du -h "$name"
