# Torrent for Mac

A small torrent downloader for macOS with a built-in virus check. It is a regular Mac app that runs entirely on your own computer.

- Add a magnet link, a `.torrent` file or the web address of one
- See progress, speed and peers; pause, resume, remove
- See what is inside a torrent as soon as its file list arrives, with warnings for files that can run code (for example `movie.mp4.exe`)
- Speed limits, drag and drop, and the Mac stays awake while downloading
- Finished files get the same "downloaded from the internet" mark that browsers set, which macOS Gatekeeper looks at
- Magnet links and `.torrent` files opened from other apps ask before they start
- Every finished download is checked with [ClamAV](https://www.clamav.net/). A file with a threat is moved to quarantine and the torrent stops sharing

## Download (easiest)

For Macs with Apple Silicon (M1 or newer) and macOS 26 or newer. Nothing else to install.

1. Download `TorrentForMac-arm64.dmg` from the [latest release](https://github.com/roooff/torrent-downloader/releases/latest).
2. Open it and drag **Torrent for Mac** onto Applications.
3. Open the app. macOS will say it cannot check it, because it is not signed with a paid Apple account.
4. Go to System Settings > Privacy & Security, scroll down and press **Open Anyway**. Only needed once.

**🇧🇬** Свали `.dmg` файла, влачи програмата в Applications и я отвори. Ако macOS я спре: System Settings > Privacy & Security > **Open Anyway**.

## Build it yourself

For macOS 13 or newer. Open the **Terminal** app and run these one at a time.

1. Install [Homebrew](https://brew.sh) if you do not have it (the command is on its front page).
2. Install Apple's developer tools (skip if it says they are already installed):

```bash
xcode-select --install
```

3. Install the download engine and the antivirus:

```bash
brew install aria2 clamav
```

4. Download the app's code:

```bash
git clone https://github.com/roooff/torrent-downloader.git
```

5. Build it:

```bash
./torrent-downloader/build.sh
```

**Torrent for Mac** is now in Applications. On the first start the virus list is downloaded (about 110 MB).

To update later:

```bash
cd torrent-downloader && git pull && ./build.sh
```

## How to download a torrent

1. Open **Torrent for Mac**.
2. Paste a magnet link (or the web address of a `.torrent` file) and press **Download**. You can also press **Open .torrent file…** or drag the file into the window.
3. Wait. Press **What is inside** to see the files and any warnings.
4. When it finishes, wait for the virus check result. Then press **Show folder**; files are in `Downloads/Torrents`.

Closing the window keeps downloads running. Quit with Cmd+Q.

Without building the app, `start.command` runs the same thing in your browser at http://127.0.0.1:8765.

## 🇧🇬 На български

**Инсталиране** (macOS 13 или по-нов, в програмата Terminal):

1. Инсталирай [Homebrew](https://brew.sh), ако го нямаш.
2. `xcode-select --install`
3. `brew install aria2 clamav`
4. `git clone https://github.com/roooff/torrent-downloader.git`
5. `./torrent-downloader/build.sh`

Програмата **Torrent for Mac** се появява в Applications.

**Теглене:** отвори програмата, постави магнет линк и натисни **Download** (или влачи `.torrent` файл в прозореца). Изчакай проверката за вируси, после натисни **Show folder**. Файловете са в `Downloads/Torrents`. Тегли само неща, за които имаш право.

## What the virus check can and cannot do

- Files are checked **after** the download finishes. Half-downloaded files cannot be checked reliably. Warnings based on file names appear earlier.
- No antivirus catches everything. "No threats found" is not a guarantee.
- Files over 2 GB and password-protected archives are not fully checked, and the app says so.
- Quarantined files are kept in `~/.torrent-downloader/quarantine`.

## Faster downloads

Speed mostly depends on how many people share the torrent and on your connection. To let more of them reach you, you can forward TCP and UDP port 51413 on your router to your Mac, and allow `aria2c` if the macOS firewall asks.

## Privacy and the law

To find other peers the app contacts the public DHT node `dht.transmissionbt.com`.

Other people in a torrent can see your IP address. This app does not hide it.

Finished torrents keep sharing until they have uploaded as much as they downloaded, or for 60 minutes.

Download and share only what you have the right to. You are responsible for how you use this software.

## Tests

```bash
python3 -m unittest discover -s tests
```

## License

[MIT](LICENSE). aria2 and ClamAV are separate programs with their own licenses (GPL). The downloadable app includes them, Python and a few libraries; their licenses and source links are inside the app in `Contents/Resources/licenses`.
