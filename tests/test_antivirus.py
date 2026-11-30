import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import subprocess  # noqa: E402
import tempfile  # noqa: E402

from antivirus import Scanner, risk  # noqa: E402


class RiskTest(unittest.TestCase):
    def test_plain_media_is_not_flagged(self):
        for name in ("movie.mp4", "Album/01 song.flac", "book.pdf", "My.Show.S01E01.mkv"):
            self.assertEqual(risk(name), "", name)

    def test_programs_are_flagged(self):
        for name in ("setup.exe", "App.dmg", "run.command", "SETUP.EXE", "setup.exe. "):
            self.assertIn("Program", risk(name), name)

    def test_double_extension(self):
        self.assertEqual(risk("movie.mp4.exe"), "Program posing as a mp4 file")

    def test_disguised_name(self):
        self.assertIn("disguised", risk("photo‮gpj.exe"))

    def test_macros(self):
        self.assertEqual(risk("report.docm"), "Document with macros")

    def test_mac_traps(self):
        for name in ("Game.app/Contents/MacOS/Game", "a.webloc", "disk.iso", "x.py", "run.tool", "i.mpkg"):
            self.assertIn("Program", risk(name), name)
        self.assertIn("disguised", risk("a\u2067b.txt"))


class ScanTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.scanner = Scanner(self.folder, start=False)
        self.scanner.clamscan = "clamscan"

    def files(self, count):
        paths = [self.folder / f"f{i}.bin" for i in range(count)]
        for path in paths:
            path.write_bytes(b"x")
        return [str(p) for p in paths]

    def test_threat_survives_a_later_error(self):
        paths, hits = self.files(60), []

        def run_tool(name, args, timeout):
            if paths[0] in args:
                return 1, f"{paths[0]}: Test.Virus FOUND\n", ""
            raise subprocess.TimeoutExpired(args, timeout)

        self.scanner.run_tool = run_tool
        result = self.scanner.scan(paths, hits.append)
        self.assertEqual(result["state"], "infected")
        self.assertTrue(hits)
        self.assertFalse(Path(paths[0]).exists())

    def test_unreadable_archive_is_not_quarantined(self):
        paths = self.files(2)
        self.scanner.run_tool = lambda *a: (1, f"{paths[1]}: Heuristics.Encrypted.Zip FOUND\n", "")
        self.assertEqual(self.scanner.scan(paths)["state"], "partial")
        self.assertTrue(Path(paths[1]).exists())

    def test_unfinished_and_infected_survive_restart(self):
        self.scanner.submit("one", self.files(1))
        self.scanner.records["two"] = {"state": "infected", "detail": "x"}
        self.scanner.records["three"] = {"state": "clean"}
        self.scanner.save()
        again = Scanner(self.folder, start=False)
        self.assertEqual(sorted(again.records), ["one", "two"])


if __name__ == "__main__":
    unittest.main()
