# Test Card: Remote Service Creation via Network Logon (PsExec Pattern)

**Rule:** lateral-movement-remote-service-creation.yaml
**MITRE ATT&CK:** T1021.002 - Remote Services: SMB/Windows Admin Shares
**Severity:** High

## Objective

Validate that the rule detects a new service installed during an active network logon session, characteristic of PsExec-style lateral movement.

## Prerequisites

- Two Windows machines in the same network, both reporting to Sentinel
- Administrative credentials valid on the target machine
- PsExec (from Sysinternals) installed on the source machine
- Event IDs 4624 and 4697 auditing enabled on the target

## Test Steps

**Option A: PsExec (Recommended)**

1. On the source machine, run PsExec to execute a command on the target:
   ```cmd
   psexec.exe \\TARGET-HOSTNAME -u DOMAIN\admin -p Password cmd.exe /c ipconfig
   ```

   PsExec copies a service binary (PSEXESVC.exe) to the target, creates a service, and runs the command.

**Option B: Manual Service Creation over SMB**

1. From the source machine, establish an SMB session to the target:
   ```cmd
   net use \\TARGET-HOSTNAME\ADMIN$ /user:DOMAIN\admin Password
   ```

2. Use sc.exe to create and start a remote service:
   ```cmd
   sc \\TARGET-HOSTNAME create TestRemoteSvc binPath= "cmd.exe /c whoami > C:\Temp\lateral.txt"
   sc \\TARGET-HOSTNAME start TestRemoteSvc
   ```

**Option C: Atomic Red Team**

```powershell
Invoke-AtomicTest T1021.002 -TestNumbers 1
```

## Expected Result

- An alert fires within 1 hour with:
  - The target hostname
  - The remote account used for authentication
  - The source IP address of the network logon
  - The service name (PSEXESVC or TestRemoteSvc)
  - The service binary path

## Verification in Sentinel

1. Navigate to **Microsoft Sentinel > Incidents**.
2. Look for an incident titled "Remote service 'PSEXESVC' created on [target] from [source IP]".
3. Open the incident and verify:
   - The Host entity maps to the target machine.
   - The Account entity shows the remote administrator account.
   - The IP entity shows the source machine's address.
   - The join between Event IDs 4624 and 4697 is correctly correlated.

## Cleanup

```cmd
# Remove the remote service
sc \\TARGET-HOSTNAME delete TestRemoteSvc
net use \\TARGET-HOSTNAME\ADMIN$ /delete

# PsExec cleans up its own service automatically
```
