# Branch office DNS and DHCP lab

Open [branch-office.pkt](branch-office.pkt) in Cisco Packet Tracer. The topology is wired and configured. It models a small office with a user VLAN, an infrastructure VLAN, and a router that forwards DHCP requests to the server.

## Topology and addressing

| Device | Interface | Connection or role |
| --- | --- | --- |
| BR-R1 · Cisco 2911 | Gi0/0 | 802.1Q trunk to BR-SW1 Gi0/1 |
| BR-R1 | Gi0/0.10 | VLAN 10 gateway `172.16.0.1/24`. DHCP relay to `172.16.20.10` |
| BR-R1 | Gi0/0.20 | VLAN 20 gateway `172.16.20.1/24` |
| BR-SW1 · Catalyst 2960 | Fa0/1 | VLAN 10 access port to PC1 FastEthernet0 |
| BR-SW1 | Fa0/2 | VLAN 20 access port to SRV1 FastEthernet0 |
| PC1 | FastEthernet0 | DHCP lease from `172.16.0.100` through `172.16.0.200` |
| SRV1 | FastEthernet0 | Static IP `172.16.20.10/24`, gateway `172.16.20.1`, DNS and DHCP |

DHCP gives PC1 the VLAN 10 gateway and advertises `172.16.20.10` as its DNS server. SRV1 has A records for `mydomain.com` and `microsoftserverr.mydomain.com`, both pointing to `172.16.20.10`. The router carries both VLANs over one trunk and routes between them. [Cisco’s inter-VLAN routing guide](https://www.cisco.com/c/en/us/support/docs/lan-switching/inter-vlan-routing/14976-50.html)

## Prove the healthy path

1. Let the link indicators turn green in **Realtime** mode. Open **PC1 → Desktop → IP Configuration** and select **DHCP** if it has yet to obtain a lease. The expected first address is `172.16.0.100`.
2. Use **PC1 → Desktop → Command Prompt** for the checks below.

   ```text
   ipconfig /all
   ping 172.16.0.1
   ping 172.16.20.10
   ping mydomain.com
   ```

3. Check that the client has gateway `172.16.0.1` and DNS `172.16.20.10`. Both server pings should reply after address resolution. Repeat a ping if its first packet times out while ARP learns the next hop.

On **BR-R1**, `show ip interface brief` checks both subinterfaces. On **BR-SW1**, `show vlan brief` and `show interfaces trunk` check the access ports and trunk.

## Reproduce the DNS fault

1. On **PC1 → Desktop → IP Configuration**, select **Static** and copy its current IP address, mask, and gateway. Set only the DNS address to `172.16.20.53`, which is unused in this topology.
2. Ping `172.16.20.10` again. It should reply. Use `nslookup mydomain.com` to test the resolver directly. If you want a fresh name-based ping, start with `microsoftserverr.mydomain.com` before the client has cached that name.
3. Open **Simulation** mode and filter for **DNS** and **ICMP**. Run the lookups and step through the events. The IP ping reaches the server. The DNS lookup travels toward the unused resolver and gets no reply.
4. Switch PC1 back to **DHCP**, confirm its DNS is `172.16.20.10`, and repeat both tests. Save an exercise copy with **Save As** if you want a separate broken state.

## How this maps to your Windows lab

Your VirtualBox client received `172.16.0.100`. The Windows Server VM at `172.16.0.1` handled its gateway, DHCP, and Active Directory DNS. The Packet Tracer branch design gives routing to BR-R1 and places DNS and DHCP on the separate server VLAN. The failure has the same symptom in both setups. The server can answer an IP ping while a wrong or unavailable DNS server keeps the client from finding it by name.

Use Packet Tracer to practise VLANs, routing, DHCP relay, DNS A records, and ICMP. Use your Windows VMs to practise Active Directory SRV records, clock synchronization, and joining the domain. [Microsoft’s domain-join DNS guidance](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/active-directory-domain-join-troubleshooting-guidance)
