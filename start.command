#!/bin/zsh
# Double-click to start Torrent Downloader.
cd "$(dirname "$0")"
export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"
exec python3 app.py
