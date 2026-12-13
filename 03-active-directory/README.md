# Active Directory home lab

This setup uses Windows Server 2019 as a domain controller and a Windows 10 VM as the client.

## Set up the VirtualBox network

| Interface | Connection | Lab settings |
| --- | --- | --- |
| Windows Server internet | VirtualBox NAT | Outbound internet and a reachable DNS forwarder |
| Windows Server internal | VirtualBox Internal Network | `172.16.0.1/24`, static |
| Windows 10 internal | Same Internal Network name | DHCP from the Windows Server; initial lab lease `172.16.0.100` |

1. Install the AD DS, DNS and DHCP roles on the server. Promote it to a domain controller for your lab domain. The commands below use `mydomain.com`.
2. In DNS Manager, check the AD-integrated zones `mydomain.com` and `_msdcs.mydomain.com`, with secure dynamic updates. Check that the domain controller registers LDAP and Kerberos service records on the internal network.
3. Authorize the DHCP service in Active Directory and create a scope for the internal subnet. Set option **006 DNS Servers** to `172.16.0.1` and option **015 DNS Domain Name** to your lab domain. Advertise a gateway only if that device is configured to route traffic.
4. Configure the server's DNS client to use its local DNS service. Put the upstream resolver in the DNS service's **Forwarders** settings. Set the appropriate virtual machine time zone and verify the domain controller has a valid upstream time source.
5. On Windows 10, renew its DHCP lease. Check the resolver, the LDAP SRV record, and the domain controller locator before joining the domain.

   ```powershell
   ipconfig /all
   Resolve-DnsName mydomain.com
   Resolve-DnsName _ldap._tcp.dc._msdcs.mydomain.com -Type SRV
   nltest /dsgetdc:mydomain.com
   w32tm /stripchart /computer:172.16.0.1 /samples:3 /dataonly
   ```

6. In Windows system settings, join the Windows 10 VM to your domain with an authorized domain account, restart, and sign in. Within the domain session run `whoami` to see the account Windows authenticated.

## Run a small account provisioning test

In an elevated PowerShell session on the domain controller, confirm **Active Directory Web Services** is running and **Get-ADDomain** completes before running your provisioning script. Start with one disposable test user in a dedicated lab OU. Event 4720 is generated on the domain controller when account management auditing records the successful creation.

```powershell
Get-Service ADWS
Get-ADDomain
```

After confirming the AD service path, follow the [Sentinel setup](../02-sentinel/README.md) to collect selected Windows Server activity. [Microsoft domain join troubleshooting](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/active-directory-domain-join-troubleshooting-guidance)
