# Azure network security

The two ARM templates model subnet segmentation and centralized egress. The Azure networks are separate from VirtualBox. Arc uses the domain controller's existing outbound internet path to send logs.

## Deploy the NSG exercise

From the repository root, sign into Azure CLI and select the lab subscription. Create a dedicated resource group and deploy the template.

```powershell
$networkGroup = 'rg-portfolio-network-lab'
$location = 'eastus'
az group create --name $networkGroup --location $location
az deployment group create --resource-group $networkGroup --template-file .\04-azure-network-security\nsg-lab.json
```

| Flow | Expected NSG decision |
| --- | --- |
| Users `10.40.10.0/24` → infrastructure `10.40.20.0/24`, UDP or TCP 53 | Allow DNS |
| Users → infrastructure, TCP 3389 | Deny |
| Users → DMZ `10.40.30.0/24`, TCP 443 | Allow HTTPS |
| Users → DMZ, TCP 22 | Deny |
| DMZ → any VNet subnet, new outbound flow | Deny |

Confirm the infra and DMZ subnet NSG associations under **Virtual networks → Subnets**. In **Network security groups**, confirm the allow rules have lower numerical priorities than the broader deny rules. NSGs are stateful, so allowed connections can receive responses. The template models application and management paths. A full Active Directory deployment needs additional traffic rules and is outside this exercise. [Azure NSG rule processing](https://learn.microsoft.com/en-us/azure/virtual-network/network-security-groups-overview)

## Deploy a temporary Azure Firewall

The Basic firewall and its public IP resources incur charges while allocated. Deploy in a new, disposable resource group. After verifying it, delete that group and confirm removal. Check [Azure Firewall pricing](https://azure.microsoft.com/en-us/pricing/details/azure-firewall/) and [Basic deployment requirements](https://learn.microsoft.com/en-us/azure/firewall/deploy-firewall-basic-portal-policy).

```powershell
$firewallGroup = "rg-portfolio-firewall-$(Get-Date -Format yyyyMMdd-HHmmss)"
az group create --name $firewallGroup --location $location --tags project=security-portfolio purpose=temporary-firewall-exercise
az deployment group create --resource-group $firewallGroup --template-file .\04-azure-network-security\firewall-lab.json
```

1. Inspect **Azure Firewall → afw-portfolio-basic**. Confirm the Basic tier and the attached `afwp-portfolio-basic` policy.
2. In the policy, open **Rule collection groups → approved-egress**. Verify that workloads can use TCP 443 to `learn.microsoft.com` and `www.microsoft.com`. New outbound requests that match no allow rule are denied.
3. Open **Route tables → rt-portfolio-egress**. Verify that the workload subnet has the table attached and that `0.0.0.0/0` points to the firewall's private address. The template creates no workload VMs, so these checks verify configuration.
4. In the same PowerShell session, confirm `$firewallGroup` is the dedicated temporary group created above. Delete it, then confirm `az group exists` returns `false`.

   ```powershell
   az group delete --name $firewallGroup --yes
   az group exists --name $firewallGroup
   ```

The NSG exercise can be revisited using its separate resource group. Once you finish that exercise, delete the dedicated NSG group if you no longer need it.
