"""Offline triage of Windows authentication exports."""
import argparse
import csv
import ipaddress
import json
import sys
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from xml.etree import ElementTree as ET

from report import render

ROOT = Path(__file__).resolve().parent
FIELDS = ("TimeGenerated", "EventID", "TargetUserName", "IpAddress")
EVENT_TYPES = {
    "4624": "Successful sign-in",
    "4625": "Failed sign-in",
    "4634": "Sign-out",
    "4647": "User-initiated sign-out",
    "4648": "Explicit credentials used",
    "4672": "Special privileges assigned",
    "4720": "Account created",
    "4740": "Account locked out",
}
LOGON_TYPES = {
    "0": "System", "2": "Interactive", "3": "Network", "4": "Batch",
    "5": "Service", "7": "Unlock", "8": "Network cleartext",
    "9": "New credentials", "10": "Remote Desktop", "11": "Cached interactive",
    "12": "Cached Remote Desktop", "13": "Cached unlock",
}


@dataclass(frozen=True)
class Event:
    time: datetime
    user: str
    ip: str
    success: bool
    row: int


@dataclass(frozen=True)
class Activity:
    time: datetime
    user: str
    ip: str
    code: str
    logon_type: str
    computer: str
    row: int

    def report(self, watches):
        return {
            "utc": iso(self.time), "event_id": self.code, "activity": EVENT_TYPES[self.code],
            "account": self.user, "ip": self.ip, "logon_type": self.logon_type,
            "computer": self.computer, "row": self.row,
            "watched": any(matches_account(self.user, name) for name in watches),
        }


def records(path):
    if path.suffix.lower() == ".xml":
        for _, node in ET.iterparse(path):
            if node.tag.split("}")[-1] != "Event":
                continue
            data = {v.get("Name"): v.text for v in node.findall("./{*}EventData/{*}Data")}
            stamp = node.find("./{*}System/{*}TimeCreated")
            data["TimeGenerated"] = stamp.get("SystemTime") if stamp is not None else ""
            data["EventID"] = node.findtext("./{*}System/{*}EventID")
            data["Computer"] = node.findtext("./{*}System/{*}Computer")
            yield data
            node.clear()
    elif path.suffix.lower() == ".csv":
        with path.open(encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream, strict=True)
            missing = set(FIELDS) - set(reader.fieldnames or [])
            if missing:
                raise ValueError("Missing CSV columns: " + ", ".join(sorted(missing)))
            yield from reader
    else:
        raise ValueError("Use a CSV or Windows event XML export")


def matches_account(account, watch):
    """Match a full account name or the username within a domain-qualified name."""
    if "\\" in watch or "@" in watch:
        return account == watch
    return account.rsplit("\\", 1)[-1].split("@", 1)[0] == watch


def read_activity(path):
    events, activity, skipped = [], [], Counter()
    for row, data in enumerate(records(path), 1):
        code, user, address, stamp, domain, logon_code, computer = (
            (data.get(k) or "").strip() for k in
            ("EventID", "TargetUserName", "IpAddress", "TimeGenerated", "TargetDomainName",
             "LogonType", "Computer")
        )
        if code not in EVENT_TYPES:
            skipped["other or missing event ID"] += 1
            continue
        if user in {"", "-"} and code in {"4647", "4672"}:
            user = (data.get("SubjectUserName") or "").strip()
            domain = (data.get("SubjectDomainName") or "").strip()
        if user in {"", "-"}:
            skipped["missing account"] += 1
            continue
        if domain and domain != "-" and "\\" not in user and "@" not in user:
            user = domain + "\\" + user
        user = user.casefold()
        try:
            ip = ipaddress.ip_address(address)
            ip = str(getattr(ip, "ipv4_mapped", None) or ip)
        except ValueError:
            ip = ""
        try:
            time = datetime.fromisoformat(stamp)
            if time.tzinfo is None:
                raise ValueError
            time = time.astimezone(timezone.utc)
        except (ValueError, OverflowError):
            skipped["invalid or unzoned time"] += 1
            continue
        logon_type = LOGON_TYPES.get(logon_code, f"Unknown ({logon_code})") if logon_code else ""
        activity.append(Activity(time, user, ip, code, logon_type, computer, row))
        if code in {"4624", "4625"}:
            if ip:
                events.append(Event(time, user, ip, code == "4624", row))
            else:
                skipped["missing or invalid IP"] += 1
    return sorted(events, key=lambda e: e.time), sorted(activity, key=lambda e: e.time), dict(skipped)


def read(path):
    """Read events eligible for IP-based correlation, as in the original CLI."""
    events, _, skipped = read_activity(path)
    return events, skipped


def iso(time):
    return time.isoformat().replace("+00:00", "Z")


def analyze(events, minutes=10, failures=5, accounts=4):
    window = timedelta(minutes=minutes)
    pairs, sources = defaultdict(deque), defaultdict(deque)
    counts = defaultdict(Counter)
    alerts = []

    def alert(rule, priority, evidence):
        alerts.append(dict(rule=rule, priority=priority, ip=evidence[-1].ip,
                           start=iso(evidence[0].time), end=iso(evidence[-1].time),
                           users=sorted({e.user for e in evidence}),
                           rows=[e.row for e in evidence]))

    for event in events:
        pair, source = pairs[event.ip, event.user], sources[event.ip]
        users = counts[event.ip]
        while pair and event.time - pair[0].time > window:
            pair.popleft()
        while source and event.time - source[0].time > window:
            old = source.popleft().user
            users[old] -= 1
            if not users[old]:
                del users[old]
        if event.success:
            if len(pair) >= failures and pair[-1].time < event.time:
                alert("Success after failures", "High", [*pair, event])
            pair.clear()
            continue
        pair.append(event)
        source.append(event)
        new_user = event.user not in users
        users[event.user] += 1
        if len(pair) == failures:
            alert("Repeated failures", "Medium", pair)
        if new_user and len(users) == accounts:
            alert("Multiple accounts", "Medium", source)
    return sorted(alerts, key=lambda a: a["priority"])


def positive(value):
    number = int(value)
    if not 1 <= number <= 1000000:
        raise argparse.ArgumentTypeError("Choose a number from 1 to 1000000")
    return number


def write_csv(path, fields, rows):
    def spreadsheet_value(value):
        if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
            return "'" + value
        return value

    with path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            writer.writerow({key: spreadsheet_value(row[key]) for key in fields})


def summarize_ips(events):
    counts = {}
    for event in events:
        row = counts.setdefault(event.ip, {
            "ip": event.ip, "successful": 0, "failed": 0,
            "first_seen": iso(event.time), "last_seen": "",
        })
        row["successful" if event.success else "failed"] += 1
        row["last_seen"] = iso(event.time)
    return sorted(counts.values(), key=lambda row: (-row["failed"], row["ip"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", nargs="?", type=Path, default=ROOT / "sample/events.csv")
    parser.add_argument("--out", type=Path, help="Report directory")
    parser.add_argument("--minutes", type=positive, default=10)
    parser.add_argument("--failures", type=positive, default=5)
    parser.add_argument("--accounts", type=positive, default=4)
    parser.add_argument("--watch-user", action="append", default=[],
                        help="Show recent activity for an account. Repeat to watch multiple accounts.")
    parser.add_argument("--fail-on-high", action="store_true", help="Exit 2 on high priority")
    args = parser.parse_args()
    demo = args.input.resolve() == (ROOT / "sample/events.csv").resolve()
    out = args.out or ROOT / ("demo" if demo else "reports")
    try:
        events, activity, skipped = read_activity(args.input)
        if not activity:
            raise ValueError(f"No usable events. Skipped {skipped}")
        watches = tuple(dict.fromkeys(user.strip().casefold() for user in args.watch_user if user.strip()))
        activity_rows = [event.report(watches) for event in activity]
        watched = [row for row in activity_rows if row["watched"]]
        alerts = analyze(events, args.minutes, args.failures, args.accounts)
        result = dict(source=args.input.name, synthetic=demo, events=len(activity),
                      failed=sum(e.code == "4625" for e in activity), skipped=skipped,
                      start=iso(activity[0].time), end=iso(activity[-1].time),
                      minutes=args.minutes, failures=args.failures, accounts=args.accounts,
                      alerts=alerts, ip_events=len(events), event_types=dict(Counter(e.code for e in activity)),
                      watched_count=len(watched), watched_activity=list(reversed(watched[-20:])),
                      watch_enabled=bool(watches))
        out.mkdir(parents=True, exist_ok=True)
        write_csv(out / "activity.csv",
                  ("utc", "event_id", "activity", "account", "ip", "logon_type", "computer", "row", "watched"),
                  activity_rows)
        write_csv(out / "ip-summary.csv",
                  ("ip", "successful", "failed", "first_seen", "last_seen"), summarize_ips(events))
        write_csv(out / "alerts.csv", ("rule", "priority", "ip", "start", "end", "users", "rows"),
                  ({**alert, "users": " | ".join(alert["users"]), "rows": " | ".join(map(str, alert["rows"]))}
                   for alert in alerts))
        for name, content in [("alerts.json", json.dumps(result, indent=2)),
                              ("index.html", render(result))]:
            (out / name).write_text(content, encoding="utf-8")
    except (OSError, ValueError, csv.Error, ET.ParseError) as exc:
        print(f"Analysis failed: {exc}", file=sys.stderr)
        return 1
    print(f"{len(activity)} activity records | {len(events)} with usable sign-in IPs | {len(alerts)} alerts")
    print(out.resolve() / "index.html")
    return 2 if args.fail_on_high and any(a["priority"] == "High" for a in alerts) else 0


if __name__ == "__main__":
    sys.exit(main())
