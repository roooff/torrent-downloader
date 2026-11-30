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

rpc_url = ""
rpc_secret = secrets.token_hex(24)
scanner = None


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


def start_engine():
    global rpc_url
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

    engine = subprocess.Popen([
        aria2, f"--conf-path={config}", "--enable-rpc", f"--rpc-listen-port={port}",
        "--rpc-max-request-size=25M", f"--dir={DOWNLOADS}",
        f"--input-file={session}", f"--save-session={session}", "--save-session-interval=5",
        "--continue=true", "--bt-save-metadata=true", "--bt-load-saved-metadata=true",
        "--seed-ratio=1.0", "--seed-time=60",
        f"--dht-file-path={STATE / 'dht.dat'}", f"--stop-with-process={os.getpid()}",
        "--quiet=true",
    ])
    for _ in range(50):
        try:
            rpc("getVersion")
            return engine
        except (OSError, RuntimeError):
            if engine.poll() is not None:
                break
            time.sleep(0.1)
    sys.exit("Could not start the aria2 engine.")


def list_downloads():
    items = (rpc("tellActive") + rpc("tellWaiting", 0, 200) + rpc("tellStopped", 0, 200))
    result = []
    for d in items:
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
        for f in files if info else []:
            path, length = f.get("path", ""), int(f.get("length", 0))
            if not path or f.get("selected") == "false":
                continue
            wanted.append(path)
            shown_name = os.path.relpath(path, DOWNLOADS)
            contents.append({"name": shown_name, "size": length, "risk": risk(shown_name)})
        if not info and total and files[0].get("path"):
            wanted.append(files[0]["path"])
        scan = scanner.results.get(d["gid"])
        if status in ("seeding", "complete") and wanted:
            scan = scanner.submit(d["gid"], wanted, stop_infected)
        result.append({
            "files": sorted(contents, key=lambda c: not c["risk"])[:200], "fileCount": len(contents),
            "risky": sum(1 for c in contents if c["risk"]), "scan": scan,
            "id": d["gid"], "name": name, "status": status, "total": total, "done": done,
            "down": int(d["downloadSpeed"]), "up": int(d["uploadSpeed"]),
            "peers": int(d.get("connections", 0)), "error": d.get("errorMessage", ""),
        })
    return result


def stop_infected(gid):
    """Stop sharing a download in which a threat was found."""
    try:
        rpc("forcePause", gid)
        rpc("saveSession")
    except (OSError, RuntimeError):
        pass  # Already finished, so nothing is being shared.


def remove(gid):
    if rpc("tellStatus", gid, ["status"])["status"] in ("active", "waiting", "paused"):
        rpc("forceRemove", gid)
    for _ in range(30):
        try:
            rpc("removeDownloadResult", gid)
            break
        except RuntimeError:
            time.sleep(0.1)
    rpc("saveSession")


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
        if scanner.results.get(data["id"], {}).get("state") == "infected":
            raise RuntimeError("A threat was found, so this download stays stopped.")
        rpc("unpause", data["id"])
    elif path == "/api/remove":
        remove(data["id"])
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
                self.send(200, {"folder": str(DOWNLOADS), "antivirus": scanner.status(), "downloads": list_downloads()})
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
    engine = start_engine()
    global scanner
    scanner = Scanner(STATE)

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
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        try:
            rpc("saveSession")
            rpc("shutdown")
            engine.wait(timeout=10)
        except (OSError, RuntimeError, subprocess.TimeoutExpired):
            engine.kill()


if __name__ == "__main__":
    main()
