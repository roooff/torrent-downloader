"""File-type warnings and ClamAV scanning for finished downloads."""
import json
import os
import queue
import shutil
import subprocess
import threading
import time
from pathlib import Path

PATHS = os.environ.get("PATH", "")
if not os.environ.get("TD_BUNDLED"):
    PATHS += ":/opt/homebrew/bin:/usr/local/bin"
MAX_SIZE = 2000 * 1024 * 1024  # ClamAV cannot reliably check bigger files.
BATCH = 50  # Loading the virus list is slow, so many files share one run.
RETRY_AFTER = 600
UPDATE_EVERY = 24 * 3600

PROGRAMS = {".exe", ".msi", ".bat", ".cmd", ".com", ".scr", ".pif", ".vbs", ".js", ".jse", ".wsf",
            ".ps1", ".jar", ".app", ".dmg", ".pkg", ".command", ".sh", ".scpt", ".apk", ".lnk",
            ".reg", ".dll", ".hta", ".terminal", ".workflow", ".mobileconfig", ".mpkg", ".webloc",
            ".inetloc", ".fileloc", ".url", ".iso", ".img", ".py", ".applescript", ".tool",
            ".action", ".shortcut"}
BUNDLES = (".app", ".pkg", ".mpkg", ".workflow", ".prefpane", ".plugin", ".kext", ".scptd")
MACROS = {".docm", ".xlsm", ".pptm"}
MEDIA = {".mp4", ".mkv", ".avi", ".mov", ".mp3", ".flac", ".pdf", ".jpg", ".png", ".txt", ".doc", ".docx"}
# Characters that reorder text, used to make "gpj.exe" read as "exe.jpg".
DISGUISES = set("‪‫‬‭‮⁦⁧⁨⁩")


def risk(name):
    path = Path(name.rstrip(" ."))
    suffixes = [s.lower().strip() for s in path.suffixes]
    last = suffixes[-1] if suffixes else ""
    if DISGUISES.intersection(name):
        return "Name is disguised to hide its real type"
    if last in PROGRAMS and len(suffixes) > 1 and suffixes[-2] in MEDIA:
        return f"Program posing as a {suffixes[-2][1:]} file"
    if last in PROGRAMS or any(part.lower().endswith(BUNDLES) for part in path.parts):
        return "Program: can run code on a computer"
    if last in MACROS:
        return "Document with macros"
    return ""


class Scanner:
    """Checks one finished download at a time in the background.

    Unfinished checks and found threats are saved, so they survive a restart.
    Clean results are not saved: such files are simply checked again.
    """

    def __init__(self, state, on_infected=lambda key: None, start=True):
        self.database = state / "clamav-db"
        self.quarantine = state / "quarantine"
        self.config = state / "freshclam.conf"
        self.store = state / "scans.json"
        self.clamscan = shutil.which("clamscan", path=PATHS)
        self.freshclam = shutil.which("freshclam", path=PATHS)
        self.on_infected = on_infected
        self.lock = threading.RLock()
        self.jobs = queue.Queue()
        self.stopping = threading.Event()
        self.process = {}
        self.updating = False
        self.records = self.load(state)
        if start and self.clamscan:
            for key, record in self.records.items():
                if record["state"] == "scanning":
                    self.jobs.put(key)
            self.updating = bool(self.freshclam)
            threading.Thread(target=self.keep_updated, daemon=True).start()
            threading.Thread(target=self.work, daemon=True).start()

    def load(self, state):
        records = {}
        for name in ("threats.json", "scans.json"):  # threats.json: written by older versions
            try:
                records.update(json.loads((state / name).read_text()))
            except (OSError, ValueError):
                pass
        return records

    def save(self):
        with self.lock:
            keep = {k: r for k, r in self.records.items() if r["state"] in ("scanning", "infected")}
            temporary = self.store.with_suffix(".tmp")
            temporary.write_text(json.dumps(keep))
            os.replace(temporary, self.store)

    # --- virus list ---------------------------------------------------------

    def has_database(self):
        return any(self.database.glob("*.c[vl]d"))

    def keep_updated(self):
        while self.freshclam and not self.stopping.is_set():
            self.updating = True
            try:
                self.database.mkdir(parents=True, exist_ok=True)
                self.config.write_text(
                    f'DatabaseDirectory "{self.database}"\nDatabaseMirror database.clamav.net\n')
                self.run_tool("freshclam", [self.freshclam, f"--config-file={self.config}", "--quiet"], 1800)
            except (OSError, subprocess.TimeoutExpired):
                pass  # An older database, if there is one, is still used.
            self.updating = False
            # Try again soon if there is still no list at all.
            self.stopping.wait(UPDATE_EVERY if self.has_database() else RETRY_AFTER)

    def status(self):
        if not self.clamscan:
            return "missing"
        if self.has_database():
            return "ready"
        return "updating" if self.updating else "no-database"

    # --- checking -----------------------------------------------------------

    def run_tool(self, name, args, timeout):
        process = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   text=True, errors="replace")
        self.process[name] = process
        try:
            out, err = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            raise
        return process.returncode, out, err

    def shutdown(self):
        self.stopping.set()
        for process in list(self.process.values()):
            if process.poll() is None:
                process.kill()

    def verdict(self, key):
        record = self.records.get(key)
        if not record:
            return None
        return {k: record[k] for k in ("state", "detail") if k in record}

    def infected(self, key):
        return self.records.get(key, {}).get("state") == "infected"

    def forget(self, key):
        """A removed download is checked afresh if added again. Threats stay known."""
        with self.lock:
            if self.records.get(key, {}).get("state") in ("clean", "partial", "failed"):
                del self.records[key]

    def submit(self, key, paths):
        """Queue a download, and return what is known about it so far."""
        if not self.clamscan:
            return {"state": "unavailable"}
        with self.lock:
            record = self.records.get(key)
            retry = record and record["state"] == "failed" and time.time() - record["at"] > RETRY_AFTER
            if record is None or retry:
                self.records[key] = {"state": "scanning", "paths": paths}
                self.save()
                self.jobs.put(key)
            return self.verdict(key)

    def work(self):
        while not self.stopping.is_set():
            key = self.jobs.get()
            while not self.has_database() and not self.stopping.wait(5):
                pass  # Wait for the first virus list instead of failing the check.
            if not self.stopping.is_set():
                self.check(key)

    def check(self, key):
        record = self.records.get(key)
        if not record or record["state"] != "scanning":
            return

        def hit(found):
            with self.lock:
                self.records[key] = {"state": "infected", "detail": "; ".join(found)}
                self.save()
            self.on_infected(key)

        try:
            result = self.scan(record.get("paths", []), hit)
        except Exception as error:  # never let one download stop later checks
            result = {"state": "failed", "detail": str(error)}
        if self.stopping.is_set():
            return  # Still saved as "scanning", so it is checked at the next start.
        with self.lock:
            if self.infected(key):
                return
            self.records[key] = dict(result, at=time.time(), paths=record.get("paths", []))
            self.save()

    def scan(self, paths, on_hit=lambda found: None):
        found, limited, failed, usable = [], 0, "", []
        too_big = 0
        self.quarantine.mkdir(parents=True, exist_ok=True, mode=0o700)
        for path in paths:
            if os.path.islink(path) or not os.path.isfile(path):
                failed = "A file is missing"
            elif os.path.getsize(path) > MAX_SIZE:
                too_big += 1
            else:
                usable.append(path)

        # A name containing a line break would confuse the output, so it goes alone.
        odd = [[p] for p in usable if "\n" in p or "\r" in p]
        plain = [p for p in usable if "\n" not in p and "\r" not in p]
        batches = [plain[i:i + BATCH] for i in range(0, len(plain), BATCH)] + odd

        for batch in batches:
            if self.stopping.is_set():
                break
            try:
                code, out, err = self.run_tool("clamscan", [
                    self.clamscan, f"--database={self.database}", "--no-summary", "--infected",
                    "--max-filesize=2000M", "--max-scansize=2000M", "--max-scantime=600000",
                    "--alert-exceeds-max=yes", "--alert-encrypted=yes", "--", *batch], 3600)
                hits, unchecked = self.read_output(out, batch)
                limited += unchecked
                if code not in (0, 1):
                    failed = (err.strip().splitlines() or ["Scanner error"])[-1]
                elif code == 1 and not hits and not unchecked:
                    failed = "The scanner reported a problem that could not be read"
                for path, threat in hits:
                    name = os.path.basename(path)
                    try:
                        target = self.quarantine / f"{time.time_ns()}-{name[-60:]}.quarantined"
                        shutil.move(path, target)
                        target.chmod(0o400)
                        found.append(f"{name}: {threat}")
                    except OSError:
                        found.append(f"{name}: {threat} (could NOT be moved, delete it yourself)")
                    on_hit(found)
            except (OSError, subprocess.TimeoutExpired) as error:
                failed = str(error)

        if found:
            return {"state": "infected", "detail": "; ".join(found)}
        if failed:
            return {"state": "failed", "detail": failed}
        notes = []
        if too_big:
            notes.append(f"{too_big} file(s) over 2 GB were not checked")
        if limited:
            notes.append(f"{limited} file(s) are password-protected or too large to open fully")
        if notes:
            return {"state": "partial", "detail": "; ".join(notes)}
        return {"state": "clean"}

    @staticmethod
    def read_output(out, batch):
        """Split clamscan output into real threats and files it could not fully check."""
        known = {os.path.realpath(p): p for p in batch}
        known.update({p: p for p in batch})
        hits, unchecked = {}, set()
        if len(batch) == 1:  # The only possible file, whatever its name looks like.
            lines = [(batch[0], line) for line in out.splitlines() if line.endswith(" FOUND")]
        else:
            lines = [(known.get(line.rsplit(": ", 1)[0]), line)
                     for line in out.splitlines() if line.endswith(" FOUND")]
        for path, line in lines:
            if path is None:
                continue
            threat = line.rsplit(": ", 1)[-1].removesuffix(" FOUND")
            if threat.startswith(("Heuristics.Limits.Exceeded", "Heuristics.Encrypted")):
                unchecked.add(path)  # Not a virus: never quarantine for this.
            else:
                hits[path] = threat
        return list(hits.items()), len(unchecked - set(hits))
