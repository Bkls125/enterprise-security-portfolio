# Logwatch | Python security automation

Review Windows sign-ins, account events, detection alerts, and IP statistics. Logwatch generates a searchable HTML dashboard, JSON evidence, and CSV reports. It runs locally using Python 3.11+ and the standard library.

## Quick start

Open PowerShell in the extracted Logwatch folder.

```powershell
python logwatch.py
Start-Process .\demo\index.html
```

You can also open demo/index.html directly. The synthetic CSV contains 15 events, including 10 failures. Expect three alerts. Filter to High and expand the result. Records 4, 5, 6, 8 and 9 show failed sign-ins for Alex from one address. Record 10 shows a success 3 minutes and 17 seconds after the first failure. The repeated failures alert shares those five records. Another address generated failures for four accounts.

Verify whether Alex recognises the sign-in and check the device and subsequent activity. A user retrying a changed password could produce the same sequence.

## Use your lab data

In Windows Event Viewer, open **Windows Logs → Security**, filter by event IDs, then save the filtered log in XML format. Use a trusted Windows Security export or an [export from Sentinel](../02-sentinel/README.md#send-the-results-to-python). Windows EVTX files and the Event Viewer summary CSV require conversion first.

```powershell
$account = Read-Host 'Account to watch (for example LAB\alex)'
python logwatch.py "C:\LabPrivate\Security.xml" --watch-user "$account" --out "C:\LabPrivate\reports"
Start-Process "C:\LabPrivate\reports\index.html"
```

You can repeat `--watch-user`. Matching ignores case. A domain-qualified name matches that recorded identity exactly, while a bare username can match users with the same name across domains. For an event with no source IP, the account and its logon type still appear in the dashboard and activity CSV. Use the synthetic example to try the watchlist.

```powershell
python logwatch.py sample/account-activity.csv --watch-user 'LAB\alex' --out demo-activity
Start-Process .\demo-activity\index.html
```

For a CSV from your lab or SIEM, use UTF-8 and the four required headers `TimeGenerated`, `EventID`, `TargetUserName` and `IpAddress`. Add `TargetDomainName`, `LogonType`, and `Computer` where available. Supply consistent domain information across records.

```csv
TimeGenerated,EventID,TargetUserName,IpAddress,TargetDomainName,LogonType,Computer
2026-11-18T09:00:00Z,4625,alex,192.0.2.5,LAB,3,dc01
2026-11-18T09:00:30Z,4624,alex,192.0.2.5,LAB,3,dc01
```

Use ISO 8601 timestamps with Z or an explicit UTC offset. The parser sorts events by UTC time, folds account names to lower case and normalises IP addresses. It counts skipped records by reason. Evidence numbers refer to original input order, starting at 1 after any header.

## Detection logic

| Rule | Default trigger within a rolling 10-minute window | Priority |
| --- | --- | --- |
| Repeated failures | Five failures for one account from one IP since the last success for that pair | Medium |
| Multiple accounts | One IP records failures for four distinct accounts | Medium |
| Success after failures | Same account and IP succeed strictly after at least five failures within the window | High |

Window endpoints are inclusive. The first two rules fire on crossing their thresholds. A success resets the account and IP history for the first and third rules. The distinct-account rule keeps all recent failures. Equal timestamps retain input order.

```powershell
python logwatch.py sample/events.csv --minutes 5 --failures 6 --accounts 4 --out comparison
python -m unittest discover -s tests -v
```

The comparison run should leave only the multiple-account alert.

## Automation and limits

Each successful run replaces `index.html`, `alerts.json`, `alerts.csv`, `activity.csv`, and `ip-summary.csv` in the output directory. JSON includes thresholds, source filename, time range, summary counts and alerts with evidence record numbers. Exit status 0 means the run completed. With `--fail-on-high`, status 2 indicates a high-priority result after writing reports. Invalid arguments also use 2. Processing errors return 1. Check run output before consuming reports because a previous report can remain after a failed run.

The tool analyses each file independently and holds its events in memory. Avoid duplicate input records. The three detection rules and IP statistics use sign-ins with a usable source address. A shared IP can combine unrelated activity. Each report is a snapshot. Rerun the export and analysis to see newer events. Keep your real logs and reports in a private folder.

## Three-week practice plan

1. **Week 1 — Input and validation.** Follow records() and read() in logwatch.py. Add a malformed row to a copy of the CSV and verify the skip count.
2. **Week 2 — Detection and testing.** Follow analyze() and the rolling window tests. Run the comparison command. Explain why the high-priority result disappears and write a test for a success outside the window.
3. **Week 3 — Reporting and integration.** Run a lab export through the tool, check the evidence against Event Viewer and compare the results with your Sentinel project. Document one false positive and the trade-off of changing a threshold. Keep screenshots synthetic.

## Event reference

| Windows Security event ID | What it records |
| --- | --- |
| 4624 / 4625 | Successful / failed sign-in |
| 4634 / 4647 | Session logoff / user-initiated logoff |
| 4648 | Sign-in attempt using explicitly supplied credentials |
| 4672 | Special privileges assigned to a new sign-in |
| 4720 / 4740 | Account created / locked out |

Common logon types are **2 Interactive** (including console sign-in), **3 Network** (such as a file share or WinRM), **5 Service**, **7 Unlock**, **10 Remote Desktop**, and **11 Cached interactive**. The host handling the activity must audit and record it. For example, a local account logging into the Windows 10 desktop appears in that VM's Security log. The collection rule in this repo forwards selected events from the domain controller.

Microsoft documents the Windows Security fields for [4624 successful logons](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624) and [4625 failed logons](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625).
