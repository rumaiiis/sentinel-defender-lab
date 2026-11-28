# Analytics Rules

15 scheduled analytics rules for Microsoft Sentinel, each mapped to MITRE ATT&CK.

## Rule Index

| # | File | Tactic | Technique | Severity |
|---|------|--------|-----------|----------|
| 1 | credential-access-brute-force-entra.yaml | Credential Access | T1110.001 | Medium |
| 2 | credential-access-lsass-dump.yaml | Credential Access | T1003.001 | High |
| 3 | credential-access-password-spray-entra.yaml | Credential Access | T1110.003 | High |
| 4 | persistence-scheduled-task-creation.yaml | Persistence | T1053.005 | Medium |
| 5 | persistence-new-service-installed.yaml | Persistence | T1543.003 | Medium |
| 6 | persistence-registry-run-key.yaml | Persistence | T1547.001 | Medium |
| 7 | privilege-escalation-admin-group-addition.yaml | Privilege Escalation | T1078.002 | High |
| 8 | privilege-escalation-token-manipulation.yaml | Privilege Escalation | T1134.001 | High |
| 9 | lateral-movement-remote-service-creation.yaml | Lateral Movement | T1021.002 | High |
| 10 | lateral-movement-rdp-from-unusual-source.yaml | Lateral Movement | T1021.001 | Medium |
| 11 | defence-evasion-event-log-cleared.yaml | Defence Evasion | T1070.001 | High |
| 12 | defence-evasion-disable-defender.yaml | Defence Evasion | T1562.001 | High |
| 13 | defence-evasion-masquerading-system32.yaml | Defence Evasion | T1036.005 | Medium |
| 14 | m365-phishing-consent-grant-to-app.yaml | Credential Access, Initial Access | T1528, T1566.002 | High |
| 15 | m365-phishing-mail-forwarding-rule.yaml | Collection, Defence Evasion | T1114.003, T1564.008 | High |

## Deployment

Each YAML file can be imported into Sentinel via:

1. **Azure Portal:** Sentinel > Analytics > Create > Scheduled query rule, then fill in fields from the YAML.
2. **Azure CLI / PowerShell:** Use the `az sentinel alert-rule create` command or the `New-AzSentinelAlertRule` cmdlet.
3. **ARM/Bicep:** Convert the YAML to an ARM template resource of type `Microsoft.SecurityInsights/alertRules`.

## Design Principles

- **Filter early:** Every query begins with `where TimeGenerated > ago(...)` and filters on EventID or table-specific fields before any joins or summarise operations.
- **Project only needed columns:** Final output includes only the columns required for entity mapping and investigation context.
- **Entity mappings:** Every rule maps at least one entity (Account, Host, IP, or Process) to enable Sentinel investigation graph features.
- **Tuning notes:** Each rule documents how to adjust thresholds, add exclusions, and handle environment-specific noise.
- **Known false positives:** Each rule lists common benign scenarios that may trigger the alert.
