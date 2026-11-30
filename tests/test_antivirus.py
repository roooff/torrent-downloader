import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from antivirus import risk  # noqa: E402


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


if __name__ == "__main__":
    unittest.main()
