"""File-type warnings and ClamAV scanning for finished downloads."""
import json
import os
import queue
import shutil
import subprocess
import threading
import time
from pathlib import Path

PATHS = os.environ.get("PATH", "") + ":/opt/homebrew/bin:/usr/local/bin"
MAX_SIZE = 2000 * 1024 * 1024  # ClamAV cannot reliably check bigger files.

PROGRAMS = {".exe", ".msi", ".bat", ".cmd", ".com", ".scr", ".pif", ".vbs", ".js", ".jse", ".wsf",
            ".ps1", ".jar", ".app", ".dmg", ".pkg", ".command", ".sh", ".scpt", ".apk", ".lnk",
            ".reg", ".dll", ".hta", ".terminal", ".workflow", ".mobileconfig"}
MACROS = {".docm", ".xlsm", ".pptm"}
MEDIA = {".mp4", ".mkv", ".avi", ".mov", ".mp3", ".flac", ".pdf", ".jpg", ".png", ".txt", ".doc", ".docx"}


def risk(name):
    path = Path(name.rstrip(" ."))
    suffixes = [s.lower().strip() for s in path.suffixes]
    last = suffixes[-1] if suffixes else ""
    if "\u202e" in name:
        return "Name is disguised to hide its real type"
    if last in PROGRAMS and len(suffixes) > 1 and suffixes[-2] in MEDIA:
        return f"Program posing as a {suffixes[-2][1:]} file"
    if last in PROGRAMS:
        return "Program: can run code on a computer"
    if last in MACROS:
        return "Document with macros"
    return ""


class Scanner:
    """Checks one finished download at a time in the background."""

    def __init__(self, state):
        self.database = state / "clamav-db"
        self.quarantine = state / "quarantine"
        self.config = state / "freshclam.conf"
        self.clamscan = shutil.which("clamscan", path=PATHS)
        self.freshclam = shutil.which("freshclam", path=PATHS)
        self.threats = state / "threats.json"
        try:  # Verdicts that found a threat survive a restart.
            self.results = json.loads(self.threats.read_text())
        except (OSError, ValueError):
            self.results = {}
        self.jobs = queue.Queue()
        self.updating = bool(self.clamscan)
        if self.clamscan:
            threading.Thread(target=self.work, daemon=True).start()

    def update(self):
        if not self.freshclam:
            return
        self.database.mkdir(parents=True, exist_ok=True)
        self.config.write_text(f'DatabaseDirectory "{self.database}"\nDatabaseMirror database.clamav.net\n')
        try:
            subprocess.run([self.freshclam, f"--config-file={self.config}", "--quiet"],
                           capture_output=True, timeout=1800, check=False)
        except (OSError, subprocess.TimeoutExpired):
            pass  # An older database, if there is one, is still used.

    def status(self):
        if not self.clamscan:
            return "missing"
        if self.updating:
            return "updating"
        return "ready" if any(self.database.glob("*.c[vl]d")) else "no-database"

    def submit(self, gid, paths, on_infected):
        """Queue a download once, and return what is known about it so far."""
        if not self.clamscan:
            return {"state": "unavailable"}
        if gid not in self.results:
            self.results[gid] = {"state": "scanning"}
            self.jobs.put((gid, paths, on_infected))
        return self.results[gid]

    def work(self):
        self.update()
        self.updating = False
        while True:
            gid, paths, on_infected = self.jobs.get()
            try:
                result = self.scan(paths)
                self.results[gid] = result
                if result["state"] == "infected":
                    self.remember()
                    on_infected(gid)
            except Exception as error:  # never let one download stop later checks
                if self.results[gid]["state"] != "infected":
                    self.results[gid] = {"state": "failed", "detail": str(error)}

    def remember(self):
        infected = {g: r for g, r in list(self.results.items()) if r["state"] == "infected"}
        self.threats.write_text(json.dumps(infected))

    def scan(self, paths):
        found, skipped, failed = [], 0, ""
        self.quarantine.mkdir(parents=True, exist_ok=True, mode=0o700)
        for path in paths:
            if not os.path.isfile(path):
                failed = "A file is missing"
                continue
            if os.path.getsize(path) > MAX_SIZE:
                skipped += 1
                continue
            run = subprocess.run(
                [self.clamscan, f"--database={self.database}", "--no-summary", "--infected",
                 "--max-filesize=2000M", "--max-scansize=2000M", "--", path],
                capture_output=True, text=True, errors="replace", timeout=3600, check=False)
            if run.returncode == 1:
                threat = run.stdout.strip().rsplit(": ", 1)[-1].removesuffix(" FOUND")
                target = self.quarantine / f"{time.time_ns()}-{os.path.basename(path)[-100:]}.quarantined"
                shutil.move(path, target)
                target.chmod(0o400)
                found.append(f"{os.path.basename(path)}: {threat}")
            elif run.returncode != 0:
                failed = (run.stderr.strip().splitlines() or ["Scanner error"])[-1]
        if found:
            return {"state": "infected", "detail": "; ".join(found)}
        if failed:
            return {"state": "failed", "detail": failed}
        if skipped:
            return {"state": "partial", "detail": f"{skipped} file(s) over 2 GB were not checked"}
        return {"state": "clean"}
