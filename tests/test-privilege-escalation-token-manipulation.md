# Test Card: Suspicious Process Lineage Indicating Token Manipulation

**Rule:** privilege-escalation-token-manipulation.yaml
**MITRE ATT&CK:** T1134.001 - Access Token Manipulation: Token Impersonation/Theft
**Severity:** High

## Objective

Validate that the rule detects cmd.exe or powershell.exe spawned by an unexpected parent process.

## Prerequisites

- Windows endpoint with SecurityEvent logs flowing to Sentinel
- Event ID 4688 with command-line logging enabled
- Administrative privileges for the simulation

## Test Steps

**Option A: Atomic Red Team**

```powershell
Invoke-AtomicTest T1134.001 -TestNumbers 1
```

**Option B: Manual Steps**

The goal is to create a process tree where a shell (cmd.exe/powershell.exe) is spawned by an unusual parent. One safe way to simulate this:

1. Use a benign LOLBin to spawn cmd.exe from an unusual parent:
   ```cmd
   mshta.exe "javascript:new ActiveXObject('WScript.Shell').Run('cmd.exe /c whoami > C:\\Temp\\tokentest.txt');close()"
   ```

   This creates the parent-child relationship: `mshta.exe -> cmd.exe`, which should trigger the rule because mshta.exe is not in the expected parents list.

2. Alternatively, use WMI to spawn a process under wmiprvse.exe:
   ```powershell
   Invoke-WmiMethod -Class Win32_Process -Name Create -ArgumentList "cmd.exe /c whoami"
   ```

   This creates: `wmiprvse.exe -> cmd.exe`.

## Expected Result

- An alert fires within 1 hour with:
  - The hostname of the target machine
  - The account under which the process ran
  - The unexpected parent process name (mshta.exe or wmiprvse.exe)
  - The child process (cmd.exe) and its command line

## Verification in Sentinel

1. Navigate to **Microsoft Sentinel > Incidents**.
2. Look for an incident titled "Suspicious shell spawned by mshta.exe on [hostname]".
3. Open the incident and verify:
   - Host, Account, and Process entities are present.
   - Custom details show the parent and child process names.
   - The command line is captured in the alert.

## Cleanup

```powershell
Remove-Item C:\Temp\tokentest.txt -ErrorAction SilentlyContinue

# If using Atomic Red Team
Invoke-AtomicTest T1134.001 -TestNumbers 1 -Cleanup
```
