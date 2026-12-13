import csv
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from logwatch import ROOT, matches_account, read_activity


class AccountActivityTests(unittest.TestCase):
    def test_watchlist_qualifiers(self):
        self.assertTrue(matches_account(r"lab\avery", "avery"))
        self.assertTrue(matches_account("avery@example.test", "avery"))
        self.assertFalse(matches_account(r"other\avery", r"lab\avery"))

    def test_local_sign_in_is_kept_without_ip(self):
        correlation, activity, exclusions = read_activity(ROOT / "sample/account-activity.csv")
        self.assertEqual(len(correlation), 2)
        self.assertEqual(len(activity), 5)
        self.assertEqual(exclusions["missing or invalid IP"], 1)
        self.assertEqual(activity[0].logon_type, "Interactive")

    def test_watch_and_csv_output(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            result = subprocess.run(
                [sys.executable, "-B", str(ROOT / "logwatch.py"), str(ROOT / "sample/account-activity.csv"),
                 "--watch-user", r"LAB\Avery", "--out", directory],
                check=True, capture_output=True, text=True,
            )
            self.assertIn("5 activity records", result.stdout)
            data = json.loads((out / "alerts.json").read_text(encoding="utf-8"))
            self.assertEqual(data["watched_count"], 2)
            self.assertEqual(data["watched_activity"][0]["logon_type"], "Remote Desktop")
            self.assertEqual(data["watched_activity"][1]["ip"], "")
            with (out / "activity.csv").open(encoding="utf-8", newline="") as csv_file:
                rows = list(csv.DictReader(csv_file))
            self.assertEqual(rows[3]["activity"], "Account locked out")
            with (out / "ip-summary.csv").open(encoding="utf-8", newline="") as csv_file:
                summary = list(csv.DictReader(csv_file))
            self.assertEqual(summary[0]["successful"], "1")
            self.assertEqual(summary[0]["failed"], "1")
            self.assertIn("Watched account activity", (out / "index.html").read_text(encoding="utf-8"))
