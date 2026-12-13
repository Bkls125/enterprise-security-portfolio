# Send Windows Security events to Microsoft Sentinel

The Windows Server remains in VirtualBox. Azure Arc represents it in Azure, Azure Monitor Agent reads the Windows Security channel, and a data collection rule (DCR) sends selected events to the Sentinel workspace's `SecurityEvent` table. The Windows Server uses outbound access. The Azure network exercise can be deployed independently.

## Connect the server

1. In Azure, select a subscription and a Log Analytics workspace with Sentinel enabled. Check the workspace's ingestion plan and your subscription's cost settings.
2. In **Azure Arc → Machines**, generate a single-machine onboarding script. Run it in elevated PowerShell inside the Windows Server VM. Confirm the machine shows **Connected** and use `azcmagent show` on the server to check its local status.
3. Install the **Windows Security Events** solution from Sentinel's content hub and open **Windows Security Events via AMA**. Create a custom DCR, select the Arc-enabled server as its resource, and choose the existing Sentinel workspace as the destination. The connector uses the `Microsoft-SecurityEvent` stream for `SecurityEvent`. A general Windows event collection rule can use a different stream and destination table.
4. Set the custom event filter below. It includes successful and failed sign-ins, account creation, and account lockout. Azure should also install the `AzureMonitorWindowsAgent` extension. Wait for its provisioning state to show **Succeeded**.

   ```text
   Security!*[System[(EventID=4624 or EventID=4625 or EventID=4720 or EventID=4740)]]
   ```

5. In an elevated PowerShell prompt on the server, run `auditpol /get /subcategory:"Logon"` and confirm success and failure auditing are enabled. In a dedicated lab, configure any missing audit settings through **Advanced Audit Policy Configuration**. Sign in normally with a lab account and confirm a fresh event shows up locally. Then run the query below in Sentinel **Logs**. Collection and ingestion take time.

   ```kusto
   SecurityEvent
   | where TimeGenerated > ago(1h)
   | where EventID in (4624, 4625, 4720, 4740)
   | summarize Events = count(), LastSeen = max(TimeGenerated) by Computer, EventID, LogonType
   | order by LastSeen desc
   ```

Check `Computer` and `LogonType` in the results against Event Viewer. A local-only Windows 10 sign-in is recorded on Windows 10. Export that workstation's Security events directly to Python if it is outside the DCR.

## Send the results to Python

1. Open [security-event-export.kql](security-event-export.kql) in Sentinel **Logs**. In a shared workspace, uncomment the computer filter and enter the Windows Server name shown in the health query.
2. Run the query and export **CSV (all columns)** to a private folder outside the repository. Results include account names, hostnames and addresses.
3. Open PowerShell in the repository root. Point Logwatch at the CSV and set the account name as it appears in your events.

   ```powershell
   $account = Read-Host 'Account to watch (for example LAB\alex)'
   python .\05-logwatch\logwatch.py C:\LabPrivate\security-events.csv --watch-user "$account" --out C:\LabPrivate\review
   Start-Process C:\LabPrivate\review\index.html
   ```

To track more accounts, repeat `--watch-user`. To broaden collection, add specific event IDs to the custom XPath after confirming the source audit policy and likely event volume. Logwatch's [event and logon type reference](../05-logwatch/README.md) lists the types it can display.

For a repeatable export, sign in with `az login`, obtain the **Workspace ID** from the Log Analytics workspace overview, and run the script below. It requests only events for the specified computer and writes them to a new CSV. Create the destination folder first.

```powershell
$workspace = Read-Host 'Log Analytics Workspace ID'
$computer = Read-Host 'Computer value from the Sentinel health query'
.\02-sentinel\Export-LogwatchEvents.ps1 -WorkspaceId $workspace -Computer $computer -OutputCsv C:\LabPrivate\security-events.csv
```

See Microsoft's [Windows AMA connector documentation](https://learn.microsoft.com/en-us/azure/sentinel/connect-services-windows-based) and [SecurityEvent schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent).
