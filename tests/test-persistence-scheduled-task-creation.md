# Test Card: Scheduled Task Created for Persistence

**Rule:** persistence-scheduled-task-creation.yaml
**MITRE ATT&CK:** T1053.005 - Scheduled Task/Job: Scheduled Task
**Severity:** Medium

## Objective

Validate that the rule detects creation of a new scheduled task that could be used for persistence.

## Prerequisites

- Windows endpoint with SecurityEvent logs flowing to Sentinel
- Local administrator privileges
- Event ID 4698 auditing enabled (Object Access > Other Object Access Events)

## Test Steps

**Option A: Atomic Red Team**

```powershell
Invoke-AtomicTest T1053.005 -TestNumbers 1
```

**Option B: Manual Steps**

1. Open an elevated command prompt.

2. Create a scheduled task:
   ```cmd
   schtasks /create /tn "TestPersistence" /tr "C:\Windows\System32\calc.exe" /sc daily /st 09:00 /ru SYSTEM
   ```

3. Verify the task was created:
   ```cmd
   schtasks /query /tn "TestPersistence"
   ```

## Expected Result

- An alert fires within 1 hour with:
  - The hostname where the task was created
  - The account that created the task
  - The task name ("TestPersistence")
  - The command configured to run

## Verification in Sentinel

1. Navigate to **Microsoft Sentinel > Incidents**.
2. Look for an incident referencing the scheduled task creation.
3. Open the incident and verify:
   - The Host entity maps to the test endpoint.
   - The Account entity maps to the administrator account.
   - Custom details show the task name and command.
4. Run the query manually in Logs and confirm Event ID 4698 appears.

## Cleanup

```cmd
schtasks /delete /tn "TestPersistence" /f
```

```powershell
# If using Atomic Red Team
Invoke-AtomicTest T1053.005 -TestNumbers 1 -Cleanup
```
