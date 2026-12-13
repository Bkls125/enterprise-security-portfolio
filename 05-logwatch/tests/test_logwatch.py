import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from logwatch import Event, ROOT, analyze, read


def event(minute, user="test", success=False, ip="192.0.2.1"):
    stamp = datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(minutes=minute)
    return Event(stamp, user, ip, success, minute + 1)


class DetectionTests(unittest.TestCase):
    def test_inclusive_boundary(self):
        self.assertEqual(len(analyze([event(0), event(10)], failures=2)), 1)
        self.assertFalse(analyze([event(0), event(11)], failures=2))

    def test_single_crossing(self):
        self.assertEqual(len(analyze([event(i) for i in range(8)])), 1)

    def test_success_resets_pair(self):
        items = [event(0), event(1, success=True), event(2)]
        self.assertFalse(analyze(items, failures=2))

    def test_separate_ips(self):
        self.assertFalse(analyze([event(0), event(1, ip="::1")], failures=2))

    def test_distinct_and_expired_accounts(self):
        items = [event(0), event(1), event(11, "jo"), event(12, "sam")]
        alerts = analyze(items, accounts=2)
        self.assertEqual([a["rows"] for a in alerts], [[2, 12], [12, 13]])

    def test_demo_evidence(self):
        events, skipped = read(ROOT / "sample/events.csv")
        self.assertFalse(skipped)
        alerts = analyze(events)
        self.assertEqual(len(alerts), 3)
        self.assertEqual(alerts[0]["rows"], [4, 5, 6, 8, 9, 10])
        self.assertEqual(alerts[0]["priority"], "High")


class InputTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.path = self.folder / "events.csv"

    def test_invalid_header(self):
        self.path.write_text("foo,bar")
        with self.assertRaises(ValueError):
            read(self.path)

    def test_normalization_and_skips(self):
        self.path.write_text("""TimeGenerated,EventID,TargetUserName,IpAddress
2026-01-01T09:10:00Z,4625,A,::ffff:192.0.2.1
2026-01-01T10:00:00+01:00,4625,a,192.0.2.1
bad,4625,a,192.0.2.1
2026-01-01T09:11:00Z,4624,b,-
""")
        events, skipped = read(self.path)
        self.assertEqual(sum(skipped.values()), 2)
        self.assertEqual(analyze(events, failures=2)[0]["rows"], [2, 1])

    def test_windows_xml(self):
        xml = self.path.with_suffix(".xml")
        xml.write_text("""<Events><Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
        <System><EventID>4624</EventID><TimeCreated SystemTime="2026-01-01T09:10:00Z"/></System>
        <EventData><Data Name="TargetUserName">Sam</Data><Data Name="TargetDomainName">LAB</Data>
        <Data Name="IpAddress">::1</Data></EventData></Event></Events>""")
        events, _ = read(xml)
        self.assertEqual(events[0].user, r"lab\sam")
        self.assertTrue(events[0].success)

    def test_automation_and_html_escaping(self):
        sample = (ROOT / "sample/events.csv").read_text(encoding="utf-8-sig")
        self.path.write_text(sample.replace("alex", "<script>").replace("Alex", "<script>"),
                             encoding="utf-8")
        result = subprocess.run([sys.executable, "-B", ROOT / "logwatch.py", self.path,
                                 "--out", self.folder, "--fail-on-high"], capture_output=True)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("&lt;script&gt;", (self.folder / "index.html").read_text(encoding="utf-8"))
        self.assertEqual(len(json.loads((self.folder / "alerts.json").read_text())["alerts"]), 3)
