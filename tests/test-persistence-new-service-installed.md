# Test Card: New Service Installed from Suspicious Path

**Rule:** persistence-new-service-installed.yaml
**MITRE ATT&CK:** T1543.003 - Create or Modify System Process: Windows Service
**Severity:** Medium

## Objective

Validate that the rule detects installation of a new Windows service, especially when the binary runs from a suspicious path.

## Prerequisites

- Windows endpoint with SecurityEvent logs flowing to Sentinel
- Local administrator privileges
- Event ID 4697 auditing enabled (System > Security System Extension)

## Test Steps

**Option A: Atomic Red Team**

```powershell
Invoke-AtomicTest T1543.003 -TestNumbers 1
```

**Option B: Manual Steps**

1. Open an elevated command prompt.

2. Create a test service pointing to a suspicious path:
   ```cmd
   sc create TestSvc binPath= "C:\Users\Public\Downloads\test.exe" start= auto
   ```

3. Verify the service was created:
   ```cmd
   sc query TestSvc
   ```

## Expected Result

- An alert fires within 1 hour with:
  - The hostname where the service was installed
  - The service name ("TestSvc")
  - The service binary path (flagged as suspicious due to Downloads location)
  - The account that installed the service

## Verification in Sentinel

1. Navigate to **Microsoft Sentinel > Incidents**.
2. Look for an incident referencing the new service installation.
3. Open the incident and verify:
   - The Host entity maps to the test endpoint.
   - Custom details include the service name and binary path.
   - The binary path contains a suspicious directory indicator.

## Cleanup

```cmd
sc delete TestSvc
```

```powershell
# If using Atomic Red Team
Invoke-AtomicTest T1543.003 -TestNumbers 1 -Cleanup
```
