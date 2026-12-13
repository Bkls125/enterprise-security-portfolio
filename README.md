# Enterprise security lab portfolio

Five projects connect a branch-office network design to an Active Directory lab, a Microsoft Sentinel workspace, and Python sign-in analysis. An Azure network exercise applies the same segmentation principles using cloud controls.

```mermaid
flowchart LR
    PT["1. Packet Tracer branch design"] -. models .-> DC
    PT -. segmentation design .-> AZ["4. Azure VNet, NSGs and Firewall exercise"]
    W10["3. Windows 10 in VirtualBox"] -->|AD DNS and domain services| DC["3. Windows Server domain controller"]
    DC -->|Azure Arc and Azure Monitor Agent| S["2. Microsoft Sentinel SecurityEvent"]
    S -->|KQL and private CSV export| P["5. Logwatch reports and account watchlist"]
    W10 -->|Optional private Security XML export| P
```

## Build and verify the projects

1. **Model the enterprise network.** Open the included Packet Tracer file to inspect the user and infrastructure VLANs, the 802.1Q trunk, and the DHCP relay. Test IP connectivity and then break and restore DNS. [Packet Tracer lab](01-packet-tracer/README.md)
2. **Build Active Directory.** Put the Windows Server and client on the same VirtualBox internal network. Use the domain controller for client DNS, and confirm the client discovers it using AD service records. [Windows lab setup](03-active-directory/README.md)
3. **Connect the SOC.** Onboard Windows Server to Azure Arc, attach the Azure Monitor Agent DCR, and query the events in Sentinel. [Sentinel setup and export](02-sentinel/README.md)
4. **Apply cloud network controls.** Compare campus VLAN segmentation with Azure subnet-level NSGs. Use the separate Firewall exercise to verify a default route to a managed firewall and an HTTPS destination policy. [Azure lab and cleanup](04-azure-network-security/README.md)
5. **Review activity in Python.** Export a Sentinel query, run Logwatch with your own account on the watchlist, and use the dashboard or CSV to review sign-ins, lockouts, and IP-based alerts. The synthetic demo runs without the Windows VMs or Azure. [Logwatch](05-logwatch/README.md)

For a quick demonstration, run this block in PowerShell from the repository root.

```powershell
python .\05-logwatch\logwatch.py .\05-logwatch\sample\account-activity.csv --watch-user 'LAB\alex' --out reports
Start-Process .\reports\index.html
```

[Troubleshooting](docs/troubleshooting.md) records the failures and fixes. [Validation](docs/validation.md) describes the checks performed and the scope of the lab. Use private storage for real authentication data. The examples in this repository use synthetic account names.
