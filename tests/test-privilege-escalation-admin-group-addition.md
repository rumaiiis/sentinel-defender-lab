# Test Card: User Added to Privileged Security Group

**Rule:** privilege-escalation-admin-group-addition.yaml
**MITRE ATT&CK:** T1078.002 - Valid Accounts: Domain Accounts
**Severity:** High

## Objective

Validate that the rule detects when a user is added to a privileged security group.

## Prerequisites

- Windows domain controller or domain-joined endpoint with SecurityEvent logs flowing to Sentinel
- Domain Admin or Account Operator privileges for the test
- Event IDs 4728, 4732, 4756 auditing enabled

## Test Steps

**Option A: Atomic Red Team**

```powershell
# Note: Requires domain environment
Invoke-AtomicTest T1078 -TestNumbers 1
```

**Option B: Manual Steps (Domain Environment)**

1. Open an elevated PowerShell prompt on a domain controller or domain-joined machine with RSAT.

2. Create a test user and add them to the Administrators group:
   ```powershell
   New-ADUser -Name "TestPrivEsc" -SamAccountName "testprivesc" -Enabled $true -AccountPassword (ConvertTo-SecureString "P@ssw0rd123!" -AsPlainText -Force)
   Add-ADGroupMember -Identity "Administrators" -Members "testprivesc"
   ```

**Option C: Manual Steps (Local Groups, Non-Domain)**

1. Open an elevated command prompt.

2. Create a local user and add to Administrators:
   ```cmd
   net user TestPrivEsc P@ssw0rd123! /add
   net localgroup Administrators TestPrivEsc /add
   ```

## Expected Result

- An alert fires within 1 hour with:
  - The name of the member added ("TestPrivEsc")
  - The account that performed the addition
  - The group name ("Administrators")
  - The hostname of the machine where the event occurred

## Verification in Sentinel

1. Navigate to **Microsoft Sentinel > Incidents**.
2. Look for an incident titled "User TestPrivEsc added to privileged group Administrators".
3. Open the incident and verify:
   - Both Account entities are mapped (member added and who added them).
   - The Host entity maps to the domain controller or test machine.
   - Custom details show the group name and event ID.

## Cleanup

```powershell
# Domain environment
Remove-ADGroupMember -Identity "Administrators" -Members "testprivesc" -Confirm:$false
Remove-ADUser -Identity "testprivesc" -Confirm:$false
```

```cmd
# Local environment
net localgroup Administrators TestPrivEsc /delete
net user TestPrivEsc /delete
```
