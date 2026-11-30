# Torrent for Mac

A small torrent downloader for macOS with a built-in virus check. It is a regular Mac app that runs entirely on your own computer.

- Add a magnet link, a `.torrent` file or the web address of one
- See progress, speed and peers; pause, resume, remove
- See what is inside a torrent as soon as its file list arrives, with warnings for files that can run code (for example `movie.mp4.exe`)
- Every finished download is checked with [ClamAV](https://www.clamav.net/). A file with a threat is moved to quarantine and the torrent stops sharing

## Install

You need [Homebrew](https://brew.sh), the Xcode command line tools (`xcode-select --install`) and Python 3.9 or newer.

```bash
brew install aria2 clamav
```

```bash
git clone https://github.com/roooff/torrent-downloader.git
```

```bash
./torrent-downloader/build.sh
```

This builds **Torrent for Mac** and puts it in Applications. Open it like any other app. It also accepts `.torrent` files and magnet links. Closing the window keeps downloads running; quit with Cmd+Q.

Without building, `start.command` runs the same thing in your browser at http://127.0.0.1:8765.

Files are saved to `~/Downloads/Torrents`. On the first start the virus list is downloaded (about 110 MB) and updated on later starts.

## 🇧🇬 Накратко

Инсталирай с `brew install aria2 clamav`, изтегли проекта и пусни `build.sh`. Програмата **Torrent for Mac** се появява в Applications. Свалените файлове са в `Downloads/Torrents`. Всеки завършен торент се проверява за вируси.

## What the virus check can and cannot do

- Files are checked **after** the download finishes. Half-downloaded files cannot be checked reliably. Warnings based on file names appear earlier.
- No antivirus catches everything. "No threats found" is not a guarantee.
- Files over 2 GB are not checked, and the app says so.
- Quarantined files are kept in `~/.torrent-downloader/quarantine`.

## Privacy and the law

Other people in a torrent can see your IP address. This app does not hide it.

Finished torrents keep sharing until they have uploaded as much as they downloaded, or for 60 minutes.

Download and share only what you have the right to. You are responsible for how you use this software.

## Tests

```bash
python3 -m unittest discover -s tests
```

## License

[MIT](LICENSE). aria2 and ClamAV are separate programs with their own licenses (GPL).
