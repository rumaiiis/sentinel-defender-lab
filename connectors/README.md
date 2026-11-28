# Data Connectors

This directory contains configuration and setup instructions for each data source feeding Microsoft Sentinel.

## Connector Overview

| Connector | Table | Agent | Licence Required |
|-----------|-------|-------|------------------|
| Windows Security Events via AMA | `SecurityEvent` | Azure Monitor Agent | None (free with workspace) |
| Sysmon via AMA | `Event` (WindowsEvent) | Azure Monitor Agent | None |
| Microsoft Entra ID | `SigninLogs`, `AuditLogs` | Diagnostic settings | Entra ID P1/P2 (included in M365 E5 dev tenant) |
| Microsoft Defender for Endpoint | `DeviceProcessEvents`, `DeviceNetworkEvents`, etc. | Native integration | MDE P2 or M365 E5 |

## 1. Windows Security Events via AMA

The Bicep template in `/infra` already deploys a Data Collection Rule (DCR) that captures key security events (logon, process creation, account management, privilege use).

**Post-deployment steps:**

1. Install the Azure Monitor Agent on each Windows endpoint:
   ```powershell
   az connectedmachine extension create \
     --machine-name <VM-NAME> \
     --resource-group sentinel-lab-rg \
     --name AzureMonitorWindowsAgent \
     --type AzureMonitorWindowsAgent \
     --publisher Microsoft.Azure.Monitor
   ```
   For Azure VMs, use the VM extension instead:
   ```bash
   az vm extension set \
     --resource-group sentinel-lab-rg \
     --vm-name <VM-NAME> \
     --name AzureMonitorWindowsAgent \
     --publisher Microsoft.Azure.Monitor \
     --type AzureMonitorWindowsAgent
   ```

2. Associate the VM with the DCR:
   ```bash
   az monitor data-collection rule association create \
     --name "assoc-windows-security" \
     --rule-id $(az monitor data-collection rule show \
       --resource-group sentinel-lab-rg \
       --name dcr-windows-security-events \
       --query id -o tsv) \
     --resource <VM-RESOURCE-ID>
   ```

3. Enable the **Windows Security Events via AMA** connector in Sentinel:
   - Navigate to **Microsoft Sentinel > Data connectors**.
   - Find **Windows Security Events via AMA** and click **Open connector page**.
   - Confirm the DCR is listed and the agent is reporting.

**Collected Event IDs:**

| Event ID | Description |
|----------|-------------|
| 4624 | Successful logon |
| 4625 | Failed logon |
| 4648 | Logon with explicit credentials |
| 4672 | Special privileges assigned |
| 4688 | Process creation |
| 4697 | Service installed |
| 4698 | Scheduled task created |
| 4720 | User account created |
| 4722-4726 | Account enabled/disabled/deleted/password changes |
| 4728/4732/4756 | Member added to security group |
| 4740 | Account locked out |
| 4767 | Account unlocked |
| 4771 | Kerberos pre-auth failed |
| 4776 | NTLM credential validation |
| 5140/5145 | Network share access |

## 2. Sysmon via AMA

Sysmon provides deep endpoint telemetry (process creation with command lines, network connections, file creation hashes, registry modifications).

**Setup steps:**

1. Download Sysmon from [Sysinternals](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon).

2. Install Sysmon with the lab configuration:
   ```powershell
   sysmon64.exe -accepteula -i connectors\sysmonconfig-lab.xml
   ```

3. The Bicep template deploys a Sysmon DCR that collects from `Microsoft-Windows-Sysmon/Operational`.

4. Associate the DCR with the endpoint (same process as Windows Security Events above, using `dcr-sysmon-events`).

**Sysmon Event Types Collected:**

| Event ID | Description |
|----------|-------------|
| 1 | Process creation |
| 3 | Network connection |
| 7 | Image loaded |
| 8 | CreateRemoteThread |
| 10 | Process access |
| 11 | File created |
| 12-14 | Registry events |
| 15 | FileCreateStreamHash (ADS) |
| 17-18 | Pipe created/connected |
| 22 | DNS query |
| 23 | File delete archived |
| 25 | Process tampering |

## 3. Microsoft Entra ID (Sign-in and Audit Logs)

Requires an Entra ID P1 or P2 licence. The M365 E5 developer tenant includes P2.

**Setup steps:**

1. In the Azure Portal, navigate to **Microsoft Entra ID > Diagnostic settings**.

2. Click **Add diagnostic setting** and configure:
   - **Name:** `sentinel-entra-logs`
   - **Logs:** Select `SignInLogs`, `AuditLogs`, `NonInteractiveUserSignInLogs`, `ServicePrincipalSignInLogs`, `ManagedIdentitySignInLogs`, `RiskyUsers`, `UserRiskEvents`.
   - **Destination:** Send to Log Analytics workspace (select the lab workspace).

3. Alternatively, use the Azure CLI:
   ```bash
   az monitor diagnostic-settings create \
     --name sentinel-entra-logs \
     --resource "/providers/Microsoft.aadiam/diagnosticSettings" \
     --workspace sentinel-lab-law \
     --logs '[
       {"category":"SignInLogs","enabled":true},
       {"category":"AuditLogs","enabled":true},
       {"category":"NonInteractiveUserSignInLogs","enabled":true},
       {"category":"ServicePrincipalSignInLogs","enabled":true},
       {"category":"ManagedIdentitySignInLogs","enabled":true},
       {"category":"RiskyUsers","enabled":true},
       {"category":"UserRiskEvents","enabled":true}
     ]'
   ```

4. In Sentinel, the **Microsoft Entra ID** connector should show as connected automatically once diagnostic settings are streaming.

**Tables populated:**

| Table | Content |
|-------|---------|
| `SigninLogs` | Interactive user sign-ins |
| `AADNonInteractiveUserSignInLogs` | Non-interactive sign-ins (service tokens, SSO) |
| `AADServicePrincipalSignInLogs` | Service principal authentications |
| `AADManagedIdentitySignInLogs` | Managed identity sign-ins |
| `AuditLogs` | Directory changes (user/group/app modifications) |

## 4. Microsoft Defender for Endpoint

Requires Microsoft Defender for Endpoint Plan 2 or Microsoft 365 E5. The M365 developer tenant may include this.

**Setup steps:**

1. In the Microsoft Defender portal (`security.microsoft.com`), navigate to **Settings > Endpoints > Advanced features**.

2. Enable **Microsoft Sentinel** integration.

3. In Microsoft Sentinel, navigate to **Data connectors > Microsoft Defender XDR**.

4. Click **Connect** and select the tables to ingest:
   - `DeviceProcessEvents`
   - `DeviceNetworkEvents`
   - `DeviceFileEvents`
   - `DeviceRegistryEvents`
   - `DeviceLogonEvents`
   - `DeviceImageLoadEvents`
   - `DeviceEvents`
   - `AlertEvidence`

5. These tables replicate from the Defender advanced hunting schema into the Sentinel workspace.

**Note:** If your developer tenant does not include Defender for Endpoint licensing, skip this connector. The analytics rules that query Defender tables are marked as requiring MDE and will not fire without the data source.
