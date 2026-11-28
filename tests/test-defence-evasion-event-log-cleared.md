# Test Card: Windows Event Log Cleared

**Rule:** defence-evasion-event-log-cleared.yaml
**MITRE ATT&CK:** T1070.001 - Indicator Removal: Clear Windows Event Logs
**Severity:** High

## Objective

Validate that the rule detects clearing of Windows event logs via Event ID 1102 or command-line tools.

## Prerequisites

- Windows endpoint with SecurityEvent logs flowing to Sentinel
- Local administrator privileges
- Event ID 1102 auditing is enabled by default and cannot be disabled

## Test Steps

**Option A: Atomic Red Team**

```powershell
Invoke-AtomicTest T1070.001 -TestNumbers 1
```

**Option B: Manual Steps (wevtutil)**

1. Open an elevated command prompt.

2. Clear a non-critical log first to test detection without losing Security events:
   ```cmd
   wevtutil cl "Windows PowerShell"
   ```

3. For a full test (clears the Security log, generates Event ID 1102 before the log is wiped):
   ```cmd
   wevtutil cl Security
   ```

**Option C: Manual Steps (PowerShell)**

```powershell
Clear-EventLog -LogName "Windows PowerShell"
```

## Expected Result

- An alert fires within 1 hour with:
  - The hostname where the log was cleared
  - The account that cleared the log
  - The method used (Event ID 1102 or the command line)
  - The log type that was cleared

## Verification in Sentinel

1. Navigate to **Microsoft Sentinel > Incidents**.
2. Look for an incident titled "Event log cleared on [hostname] by [account]".
3. Open the incident and verify:
   - The Host and Account entities are mapped.
   - Custom details show the clear method.
4. Note: Event ID 1102 is generated just before the Security log is cleared, so it should be captured by the agent before the log is wiped.

## Cleanup

No cleanup possible (logs are already cleared). Consider taking a snapshot of the VM before this test.
