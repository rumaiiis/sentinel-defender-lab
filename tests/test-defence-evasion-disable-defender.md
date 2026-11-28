# Test Card: Windows Defender Disabled via Command Line

**Rule:** defence-evasion-disable-defender.yaml
**MITRE ATT&CK:** T1562.001 - Impair Defences: Disable or Modify Tools
**Severity:** High

## Objective

Validate that the rule detects command-line attempts to disable Windows Defender real-time protection.

## Prerequisites

- Windows endpoint with SecurityEvent logs flowing to Sentinel
- Local administrator privileges
- Event ID 4688 with command-line logging enabled
- Tamper Protection should be disabled in the lab VM for the command to take effect (the rule still triggers on the attempt even if tamper protection blocks it)

## Test Steps

**Option A: Atomic Red Team**

```powershell
Invoke-AtomicTest T1562.001 -TestNumbers 1
```

**Option B: Manual Steps (PowerShell)**

1. Open an elevated PowerShell prompt.

2. Attempt to disable real-time monitoring:
   ```powershell
   Set-MpPreference -DisableRealtimeMonitoring $true
   ```

3. Alternatively, try via the service:
   ```cmd
   sc stop WinDefend
   ```

**Note:** If Tamper Protection is enabled, these commands will fail, but the process creation event (4688) with the command line is still logged and will trigger the rule.

## Expected Result

- An alert fires within 1 hour with:
  - The hostname of the target machine
  - The account that ran the command
  - The full command line containing the Defender disable command
  - The process name (powershell.exe, sc.exe, or net.exe)

## Verification in Sentinel

1. Navigate to **Microsoft Sentinel > Incidents**.
2. Look for an incident titled "Windows Defender disabled on [hostname] by [account]".
3. Open the incident and verify:
   - Host, Account, and Process entities are present.
   - The command line in custom details matches the disable command.
4. Check whether the command actually succeeded by querying Defender status on the endpoint.

## Cleanup

```powershell
# Re-enable Defender if it was actually disabled
Set-MpPreference -DisableRealtimeMonitoring $false
```

```powershell
# If using Atomic Red Team
Invoke-AtomicTest T1562.001 -TestNumbers 1 -Cleanup
```
