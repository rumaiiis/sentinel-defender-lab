# Test Card: Process Masquerading as System Binary from Non-Standard Path

**Rule:** defence-evasion-masquerading-system32.yaml
**MITRE ATT&CK:** T1036.005 - Masquerading: Match Legitimate Name or Location
**Severity:** Medium

## Objective

Validate that the rule detects executables named after system binaries running from paths outside System32/SysWOW64.

## Prerequisites

- Windows endpoint with SecurityEvent logs flowing to Sentinel
- Event ID 4688 with command-line logging enabled
- Write access to a user-writable directory

## Test Steps

**Option A: Atomic Red Team**

```powershell
Invoke-AtomicTest T1036.005 -TestNumbers 1
```

**Option B: Manual Steps**

1. Copy a benign executable and rename it to a system binary name:
   ```cmd
   copy C:\Windows\System32\notepad.exe C:\Temp\svchost.exe
   ```

2. Run the masqueraded binary:
   ```cmd
   C:\Temp\svchost.exe
   ```

3. This creates a process named "svchost.exe" running from C:\Temp\, which is outside the legitimate system directories.

## Expected Result

- An alert fires within 1 hour with:
  - The hostname of the target machine
  - The account that ran the process
  - The masqueraded process name ("svchost.exe")
  - The actual path ("C:\Temp\svchost.exe")
  - The parent process

## Verification in Sentinel

1. Navigate to **Microsoft Sentinel > Incidents**.
2. Look for an incident titled "Process masquerading as svchost.exe detected on [hostname]".
3. Open the incident and verify:
   - Host, Account, and Process entities are present.
   - Custom details show the masqueraded name and actual path.
   - The path clearly shows a non-system directory.

## Cleanup

```cmd
del C:\Temp\svchost.exe
taskkill /f /im notepad.exe 2>nul
```

```powershell
# If using Atomic Red Team
Invoke-AtomicTest T1036.005 -TestNumbers 1 -Cleanup
```
