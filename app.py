#!/usr/bin/env python3
"""A small local torrent downloader: a web page on top of the aria2 engine."""
import base64
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from antivirus import Scanner, risk

HERE = Path(__file__).resolve().parent
DOWNLOADS = Path(os.environ.get("TD_DIR", Path.home() / "Downloads" / "Torrents"))
STATE = Path(os.environ.get("TD_STATE", Path.home() / ".torrent-downloader"))
PORT = int(os.environ.get("TD_PORT", "8765"))
ALLOWED_HOSTS = {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}
MAX_BODY = 15 * 1024 * 1024
PEER_PORTS = os.environ.get("TD_PEER_PORTS", "51413-51423")
CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
       "frame-ancestors 'none'; base-uri 'none'")

rpc_url = ""
rpc_secret = secrets.token_hex(24)
scanner = None
engine = None
awake = None
marked = set()  # downloads already flagged for Gatekeeper
stopping = threading.Event()


def rpc(method, *params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": f"aria2.{method}",
                       "params": [f"token:{rpc_secret}", *params]}).encode()
    try:
        with urllib.request.urlopen(rpc_url, body, timeout=10) as response:
            return json.load(response)["result"]
    except urllib.error.HTTPError as error:
        raise RuntimeError(json.load(error)["error"]["message"]) from None


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def load_limits():
    try:
        saved = json.loads((STATE / "settings.json").read_text())
        return {k: max(0, int(saved.get(k, 0))) for k in ("down", "up")}
    except (OSError, ValueError, TypeError, AttributeError):
        return {"down": 0, "up": 0}


def set_limits(data):
    limits = {k: int(data[k]) for k in ("down", "up")}
    if not all(0 <= v <= 10_000_000 for v in limits.values()):
        raise RuntimeError("That speed limit is not valid.")
    rpc("changeGlobalOption", {"max-overall-download-limit": f"{limits['down']}K",
                               "max-overall-upload-limit": f"{limits['up']}K"})
    (STATE / "settings.json").write_text(json.dumps(limits))


def start_engine():
    global rpc_url
    limits = load_limits()
    aria2 = shutil.which("aria2c") or shutil.which("aria2c", path="/opt/homebrew/bin:/usr/local/bin")
    if not aria2:
        sys.exit("aria2 is not installed. Run:  brew install aria2")
    DOWNLOADS.mkdir(parents=True, exist_ok=True)
    STATE.mkdir(parents=True, exist_ok=True)
    session = STATE / "session.txt"
    session.touch()
    port = free_port()
    rpc_url = f"http://127.0.0.1:{port}/jsonrpc"

    # The secret goes in a private file so it never shows up in the process list.
    config = STATE / "aria2.conf"
    config.touch(mode=0o600)
    config.chmod(0o600)
    config.write_text(f"rpc-secret={rpc_secret}\n")

    # The packaged app brings its own list of trusted certificates.
    certificates = [f"--ca-certificate={os.environ['TD_CA']}"] if os.environ.get("TD_CA") else []
    process = subprocess.Popen([
        aria2, *certificates, f"--conf-path={config}", "--enable-rpc", f"--rpc-listen-port={port}",
        "--rpc-max-request-size=25M", f"--dir={DOWNLOADS}",
        f"--input-file={session}", f"--save-session={session}", "--save-session-interval=5",
        "--continue=true", "--bt-save-metadata=true", "--bt-load-saved-metadata=true",
        "--seed-ratio=1.0", "--seed-time=60", "--bt-detach-seed-only=true",
        # Speed: more peers, a known way into DHT, fewer disk writes, no waiting for preallocation.
        "--bt-max-peers=128", "--bt-request-peer-speed-limit=10M", "--disk-cache=64M",
        "--file-allocation=none", "--dht-entry-point=dht.transmissionbt.com:6881",
        f"--listen-port={PEER_PORTS}", f"--dht-listen-port={PEER_PORTS}",
        # Protection: a downloaded list must not make aria2 fetch more, or send saved passwords.
        "--follow-metalink=false", "--no-netrc=true",
        f"--max-overall-download-limit={limits['down']}K", f"--max-overall-upload-limit={limits['up']}K",
        f"--dht-file-path={STATE / 'dht.dat'}", f"--stop-with-process={os.getpid()}",
        "--quiet=true",
    ])
    for _ in range(50):
        try:
            rpc("getVersion")
            return process
        except (OSError, RuntimeError):
            if process.poll() is not None:
                break
            time.sleep(0.1)
    sys.exit("Could not start the aria2 engine.")


def mark_from_internet(paths):
    """Flag files like a browser download, so macOS checks programs before opening them."""
    root = DOWNLOADS.resolve()
    targets = set()
    for path in map(Path, paths):
        if path.is_symlink() or root not in path.resolve().parents or not path.exists():
            continue
        targets.add(path)
        targets.update(p for p in path.parents
                       if p.suffix.lower() in (".app", ".pkg", ".workflow") and root in p.resolve().parents)
    value = f"0081;{int(time.time()):x};Torrent for Mac;"
    for target in targets:
        subprocess.run(["/usr/bin/xattr", "-w", "com.apple.quarantine", value, str(target)],
                       capture_output=True, check=False)


def all_items():
    return rpc("tellActive") + rpc("tellWaiting", 0, 200) + rpc("tellStopped", 0, 200)


def key_of(d):
    # The same torrent gets a new id after a restart, but keeps its info hash.
    return d.get("infoHash") or d["gid"]


def list_downloads():
    result = []
    for d in all_items():
        # A magnet link first fetches its file list, then hands over to the real download.
        if d.get("followedBy") or d["status"] == "removed":
            continue
        info = d.get("bittorrent", {}).get("info", {})
        files = d.get("files") or [{}]
        name = info.get("name") or Path(files[0].get("path", "")).name or "Getting torrent details…"
        total, done = int(d["totalLength"]), int(d["completedLength"])
        status = d["status"]
        if status == "active" and total and done == total:
            status = "seeding"
        contents, wanted = [], []
        for f in files:
            path, length = f.get("path", ""), int(f.get("length", 0))
            if not path or path.startswith("[METADATA]") or f.get("selected") == "false":
                continue
            wanted.append(path)
            shown_name = os.path.relpath(path, DOWNLOADS)
            contents.append({"name": shown_name, "size": length, "risk": risk(shown_name)})
        key = key_of(d)
        # Anything saved under the old id by an earlier version still counts.
        if scanner.infected(d["gid"]):
            key = d["gid"]
        finished = total and done == total and status in ("seeding", "complete", "paused")
        if finished and wanted:
            if key not in marked:
                mark_from_internet(wanted)
                marked.add(key)
            scan = scanner.submit(key, wanted)
        else:
            scan = scanner.verdict(key)
        if info and status in ("active", "seeding", "waiting") and scanner.infected(key):
            stop_infected(key)
        result.append({
            "files": sorted(contents, key=lambda c: not c["risk"])[:200], "fileCount": len(contents),
            "risky": sum(1 for c in contents if c["risk"]), "scan": scan,
            "id": d["gid"], "name": name, "status": status, "total": total, "done": done,
            "down": int(d["downloadSpeed"]), "up": int(d["uploadSpeed"]),
            "peers": int(d.get("connections", 0)), "error": d.get("errorMessage", ""),
        })
    return result


def stop_infected(key):
    """Stop sharing a download in which a threat was found."""
    try:
        for d in rpc("tellActive") + rpc("tellWaiting", 0, 200):
            if key in (d.get("infoHash"), d["gid"]) and d["status"] != "paused":
                rpc("forcePause", d["gid"])
        rpc("saveSession")
    except (OSError, RuntimeError):
        pass  # Already finished, so nothing is being shared.


def remove(gid):
    status = rpc("tellStatus", gid, ["status", "infoHash", "gid"])
    if status["status"] in ("active", "waiting", "paused"):
        rpc("forceRemove", gid)
    for _ in range(30):
        try:
            rpc("removeDownloadResult", gid)
            break
        except RuntimeError:
            time.sleep(0.1)
    rpc("saveSession")
    scanner.forget(key_of(status))
    marked.discard(key_of(status))


def keep_awake(needed):
    """Stop an idle Mac from sleeping while something is still downloading."""
    global awake
    running = awake is not None and awake.poll() is None
    if needed and not running and os.path.exists("/usr/bin/caffeinate"):
        awake = subprocess.Popen(["/usr/bin/caffeinate", "-i", "-w", str(engine.pid)])
    elif not needed and running:
        awake.terminate()
        awake.wait()


def monitor():
    """Checks finished downloads even when no window is open."""
    global engine
    restarts = 0
    while not stopping.wait(3):
        try:
            if engine.poll() is not None and restarts < 3:
                restarts += 1
                engine = start_engine()
            downloads = list_downloads()
            keep_awake(any(d["status"] == "active" for d in downloads))
        except (Exception, SystemExit) as error:  # keep watching whatever happens
            print(f"Monitor: {error}")


def act(path, data):
    if path == "/api/add":
        link = data["link"].strip()
        if not link.lower().startswith(("magnet:?", "http://", "https://")):
            raise RuntimeError("Paste a magnet link, or a web address of a .torrent file.")
        rpc("addUri", [link])
    elif path == "/api/add-file":
        base64.b64decode(data["content"], validate=True)
        rpc("addTorrent", data["content"])
    elif path == "/api/pause":
        rpc("forcePause", data["id"])
    elif path == "/api/resume":
        status = rpc("tellStatus", data["id"], ["infoHash", "gid"])
        if scanner.infected(key_of(status)) or scanner.infected(data["id"]):
            raise RuntimeError("A threat was found, so this download stays stopped.")
        rpc("unpause", data["id"])
    elif path == "/api/remove":
        remove(data["id"])
    elif path == "/api/limits":
        set_limits(data)
    elif path == "/api/open-folder":
        subprocess.run(["open", str(DOWNLOADS)], check=False)
    else:
        raise RuntimeError("Unknown action.")


class Handler(BaseHTTPRequestHandler):
    def send(self, code, body, kind="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        # No other page may put this one in a frame and trick clicks on it.
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def trusted_host(self):
        # Blocks other websites from reaching this app through DNS tricks.
        if self.headers.get("Host") in ALLOWED_HOSTS:
            return True
        self.send(403, {"error": "Forbidden"})
        return False

    def do_GET(self):
        if not self.trusted_host():
            return
        if self.path == "/":
            self.send(200, (HERE / "public" / "index.html").read_bytes(), "text/html; charset=utf-8")
        elif self.path == "/api/list":
            try:
                self.send(200, {"folder": str(DOWNLOADS), "antivirus": scanner.status(),
                                "limits": load_limits(), "downloads": list_downloads()})
            except (OSError, RuntimeError) as error:
                self.send(500, {"error": str(error)})
        else:
            self.send(404, {"error": "Not found"})

    def do_POST(self):
        if not self.trusted_host():
            return
        # Other websites cannot set this header without permission we never grant.
        if self.headers.get("X-Torrent-App") != "1":
            self.send(403, {"error": "Forbidden"})
            return
        try:
            length = int(self.headers.get("Content-Length", 0))
            if not 0 <= length <= MAX_BODY:
                raise RuntimeError("That file is too large.")
            act(self.path, json.loads(self.rfile.read(length) or b"{}"))
            self.send(200, {"ok": True})
        except (OSError, RuntimeError, ValueError, KeyError, TypeError, AttributeError) as error:
            self.send(400, {"error": str(error)})

    def log_message(self, *args):
        pass


def watch_parent(parent):
    """Quit if the Mac app that started us disappears without saying so."""
    while os.getppid() == parent:
        time.sleep(2)
    os.kill(os.getpid(), signal.SIGTERM)


def main():
    url = f"http://127.0.0.1:{PORT}"
    try:
        server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    except OSError:
        print(f"Port {PORT} is busy. The app may already be running: {url}")
        sys.exit(1)
    global engine, scanner
    engine = start_engine()
    scanner = Scanner(STATE, on_infected=stop_infected)

    def stop(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGHUP, stop)
    print(f"Torrent for Mac is running at {url}\nFiles are saved to {DOWNLOADS}\n"
          "Press Ctrl+C or close this window to quit.")
    if os.environ.get("TD_PARENT"):
        threading.Thread(target=watch_parent, args=(int(os.environ["TD_PARENT"]),), daemon=True).start()
    if "--no-browser" not in sys.argv:
        threading.Timer(0.3, webbrowser.open, [url]).start()
    watcher = threading.Thread(target=monitor, daemon=True)
    watcher.start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stopping.set()
        watcher.join(timeout=5)
        scanner.shutdown()
        keep_awake(False)
        try:
            rpc("saveSession")
            rpc("shutdown")
            engine.wait(timeout=10)
        except (OSError, RuntimeError, subprocess.TimeoutExpired):
            engine.kill()


if __name__ == "__main__":
    main()
