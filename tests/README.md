# Test Cards

Each analytics rule has a corresponding test card documenting how to trigger the detection, what to expect, and how to verify the alert in Microsoft Sentinel.

## Prerequisites

- Lab endpoint(s) joined to the Sentinel workspace with Azure Monitor Agent installed
- Sysmon installed with the lab configuration (see [connectors/](../connectors/))
- Atomic Red Team installed (optional, for automated testing):

```powershell
IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
Install-AtomicRedTeam -getAtomics
```

## Test Index

| # | Test Card | Rule | MITRE Technique | Tactic |
|---|-----------|------|-----------------|--------|
| 1 | [test-credential-access-brute-force-entra.md](test-credential-access-brute-force-entra.md) | Brute Force Against Entra ID | T1110.001 | Credential Access |
| 2 | [test-credential-access-lsass-dump.md](test-credential-access-lsass-dump.md) | LSASS Memory Dump Attempt | T1003.001 | Credential Access |
| 3 | [test-credential-access-password-spray-entra.md](test-credential-access-password-spray-entra.md) | Password Spray Against Entra ID | T1110.003 | Credential Access |
| 4 | [test-persistence-scheduled-task-creation.md](test-persistence-scheduled-task-creation.md) | Scheduled Task Creation | T1053.005 | Persistence |
| 5 | [test-persistence-new-service-installed.md](test-persistence-new-service-installed.md) | Suspicious Service Installed | T1543.003 | Persistence |
| 6 | [test-persistence-registry-run-key.md](test-persistence-registry-run-key.md) | Registry Run Key Modification | T1547.001 | Persistence |
| 7 | [test-privilege-escalation-admin-group-addition.md](test-privilege-escalation-admin-group-addition.md) | User Added to Privileged Group | T1078.002 | Privilege Escalation |
| 8 | [test-privilege-escalation-token-manipulation.md](test-privilege-escalation-token-manipulation.md) | Suspicious Token Manipulation | T1134.001 | Privilege Escalation |
| 9 | [test-lateral-movement-remote-service-creation.md](test-lateral-movement-remote-service-creation.md) | Remote Service Creation (PsExec) | T1021.002 | Lateral Movement |
| 10 | [test-lateral-movement-rdp-from-unusual-source.md](test-lateral-movement-rdp-from-unusual-source.md) | RDP from Unusual Source IP | T1021.001 | Lateral Movement |
| 11 | [test-defence-evasion-event-log-cleared.md](test-defence-evasion-event-log-cleared.md) | Windows Event Log Cleared | T1070.001 | Defence Evasion |
| 12 | [test-defence-evasion-disable-defender.md](test-defence-evasion-disable-defender.md) | Windows Defender Disabled | T1562.001 | Defence Evasion |
| 13 | [test-defence-evasion-masquerading-system32.md](test-defence-evasion-masquerading-system32.md) | Binary Masquerading as System Process | T1036.005 | Defence Evasion |
| 14 | [test-m365-phishing-mail-forwarding-rule.md](test-m365-phishing-mail-forwarding-rule.md) | Suspicious Mail Forwarding Rule | T1114.003 | Collection |
| 15 | [test-m365-phishing-consent-grant-to-app.md](test-m365-phishing-consent-grant-to-app.md) | Illicit OAuth Consent Grant | T1528 | Initial Access |

## Testing Workflow

1. **Prepare:** Ensure the data connector for the rule's source table is active and ingesting.
2. **Execute:** Run the test procedure from the test card (Atomic Red Team or manual).
3. **Wait:** Allow time for log ingestion and rule evaluation (typically the query frequency plus 5 minutes).
4. **Verify:** Check for the expected alert in Sentinel Incidents or the SecurityAlert table.
5. **Investigate:** Confirm entity mappings appear correctly in the incident graph.
6. **Clean up:** Follow the cleanup steps in the test card to restore the endpoint.

## Notes

- Some tests require administrative privileges on the lab endpoint.
- Entra ID and M365 tests require the Microsoft 365 developer tenant.
- Defender for Endpoint tests require MDE P2 licensing.
- Always run tests only in isolated lab environments you own and control.
