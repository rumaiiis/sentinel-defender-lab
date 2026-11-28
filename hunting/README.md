# Hunting Queries

Proactive threat hunting queries for use in Microsoft Sentinel. Each query is designed around a specific hypothesis and can be run ad-hoc from the **Logs** blade or saved as a hunting query in Sentinel.

## Query Index

| File | Hypothesis | MITRE Tactic |
|------|-----------|--------------|
| `hunt-encoded-powershell.yaml` | Attackers use Base64-encoded PowerShell to evade detection | Execution, Defence Evasion |
| `hunt-rare-parent-child.yaml` | Unusual parent-child process relationships indicate compromise | Execution |
| `hunt-anomalous-entra-logins.yaml` | Compromised accounts show geographically impossible travel | Initial Access |
| `hunt-living-off-the-land.yaml` | Attackers abuse LOLBins for execution and lateral movement | Execution, Defence Evasion |
| `hunt-dns-beaconing.yaml` | C2 implants produce periodic DNS query patterns | Command and Control |
