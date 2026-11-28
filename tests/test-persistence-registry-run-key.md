# Test Card: Registry Run Key Modification for Persistence

**Rule:** persistence-registry-run-key.yaml
**MITRE ATT&CK:** T1547.001 - Boot or Logon Autostart Execution: Registry Run Keys
**Severity:** Medium

## Objective

Validate that the rule detects modification of registry Run/RunOnce keys used for persistence.

## Prerequisites

- Windows endpoint with Sysmon installed and logs flowing to Sentinel
- Sysmon config from `/connectors/sysmonconfig-lab.xml` deployed
- User or admin access to the test endpoint

## Test Steps

**Option A: Atomic Red Team**

```powershell
Invoke-AtomicTest T1547.001 -TestNumbers 1
```

**Option B: Manual Steps**

1. Open a command prompt (admin not required for HKCU).

2. Add a registry Run key:
   ```cmd
   reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v TestPersistence /t REG_SZ /d "C:\Temp\payload.exe" /f
   ```

3. Verify the key was created:
   ```cmd
   reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v TestPersistence
   ```

## Expected Result

- An alert fires within 1 hour with:
  - The hostname where the registry modification occurred
  - The process that wrote the key (cmd.exe or reg.exe)
  - The registry key path containing "CurrentVersion\Run"
  - The registry value set to the payload path

## Verification in Sentinel

1. Navigate to **Microsoft Sentinel > Incidents**.
2. Look for an incident referencing registry Run key modification.
3. Open the incident and verify:
   - The Host entity maps to the test endpoint.
   - The Process entity shows reg.exe or cmd.exe.
   - Custom details show the registry key path and value data.
4. In Logs, query for Sysmon Event ID 13 targeting the Run key.

## Cleanup

```cmd
reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v TestPersistence /f
```

```powershell
# If using Atomic Red Team
Invoke-AtomicTest T1547.001 -TestNumbers 1 -Cleanup
```
