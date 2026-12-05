# Microsoft Sentinel & Defender Detection Lab

[![CI](https://github.com/rumaiiis/sentinel-defender-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/rumaiiis/sentinel-defender-lab/actions/workflows/ci.yml)

![Python](https://img.shields.io/badge/python-3.9%2B-blue?style=flat-square) ![License](https://img.shields.io/badge/license-MIT-green?style=flat-square)
[![CodeQL](https://github.com/rumaiiis/sentinel-defender-lab/actions/workflows/codeql.yml/badge.svg)](https://github.com/rumaiiis/sentinel-defender-lab/actions/workflows/codeql.yml)

A full Microsoft security operations lab you can spin up from scratch with one command. Sentinel workspace, data connectors, 15 analytics rules, hunting queries, a coverage workbook, and a response playbook, all deployed as Bicep.

Every detection comes with an Atomic Red Team test card so you can fire the attack, see the alert, and prove the rule works.

## What's in the box

- **15 KQL analytics rules** across 7 ATT&CK tactics (credential access, persistence, priv esc, lateral movement, defence evasion, collection, initial access)
- **5 hunting queries** for encoded PowerShell, rare parent-child trees, impossible travel, LOLBin abuse, and DNS beaconing
- **Coverage workbook** with alert trends, ATT&CK tactic heatmap, and ingestion health
- **Enrich-and-notify playbook** that pulls geolocation on incident IPs and posts to Teams
- **Test cards** with step-by-step simulation and verification for every rule
- **Bicep IaC** for the full environment (workspace, Sentinel, DCRs, connectors)

## Architecture

```
Endpoints (Windows + Sysmon + AMA)
    └──> Data Collection Rules ──> Log Analytics Workspace ──> Sentinel
                                                                 ├── 15 Analytics Rules
Entra ID / M365 ──> Diagnostic Settings ──────────────────────┘  ├── 5 Hunting Queries
Defender for Endpoint ──> Advanced Hunting Tables ────────────┘  ├── Coverage Workbook
                                                                 └── Playbook ──> Teams
Atomic Red Team ──> Simulate attacks ──> Validate test cards ──> Confirm alerts fire
```

## Quick start

```bash
git clone https://github.com/rumaiiis/sentinel-defender-lab.git
cd sentinel-defender-lab/infra

# defaults: uksouth, sentinel-lab-rg
./deploy.sh

# or pick your own
./deploy.sh -g my-rg -l eastus -n my-workspace
```

Needs Azure CLI 2.20+ with Bicep. Optional: M365 E5 dev tenant for Entra ID and Office connectors. Full walkthrough in [infra/SETUP.md](infra/SETUP.md).


## Docker

```bash
docker build -t rumaiiis/sentinel-defender-lab .
docker run --rm rumaiiis/sentinel-defender-lab
```

## Analytics rules

| # | Rule | Technique | Severity | Source |
|---|------|-----------|----------|--------|
| 1 | Brute Force Against Entra ID | T1110.001 | Medium | SigninLogs |
| 2 | LSASS Memory Dump Attempt | T1003.001 | High | SecurityEvent |
| 3 | Password Spray Against Entra ID | T1110.003 | High | SigninLogs |
| 4 | Scheduled Task Creation | T1053.005 | Medium | SecurityEvent |
| 5 | Suspicious Service Installed | T1543.003 | Medium | SecurityEvent |
| 6 | Registry Run Key Modification | T1547.001 | Medium | Sysmon |
| 7 | User Added to Privileged Group | T1078.002 | High | SecurityEvent |
| 8 | Suspicious Token Manipulation | T1134.001 | High | SecurityEvent |
| 9 | Remote Service Creation (PsExec) | T1021.002 | High | SecurityEvent |
| 10 | RDP from Unusual Source | T1021.001 | Medium | SecurityEvent |
| 11 | Event Log Cleared | T1070.001 | High | SecurityEvent |
| 12 | Windows Defender Disabled | T1562.001 | High | SecurityEvent |
| 13 | Binary Masquerading as System Process | T1036.005 | Medium | SecurityEvent |
| 14 | Suspicious Mail Forwarding Rule | T1114.003 | High | OfficeActivity |
| 15 | Illicit OAuth Consent Grant | T1528 | High | AuditLogs |

Each rule has entity mappings, tuning notes, and documented false positives. Details in [analytics-rules/README.md](analytics-rules/README.md).

## Hunting queries

| Query | What it looks for |
|-------|-------------------|
| Encoded PowerShell Execution | Base64-encoded command lines |
| Rare Parent-Child Processes | Process trees that don't belong |
| Anomalous Entra ID Sign-ins | Impossible travel and unusual locations |
| LOLBin Abuse | certutil, mshta, regsvr32 and friends |
| DNS Beaconing | Periodic query patterns suggesting C2 |

## Workbook

The [detection coverage workbook](workbooks/sentinel-detection-coverage.json) shows alert counts by severity, alert trends over time, ATT&CK tactic coverage, a detection matrix, top alerting rules, incident closure time, and ingestion health per table.

## Playbook

The [enrich-and-notify playbook](playbooks/enrich-and-notify.json) fires on high-severity incidents: extracts IP and account entities, enriches IPs with geolocation, adds an enrichment comment, posts to Teams, and sets the incident to Active.

## Testing detections

Every rule has a test card in [tests/](tests/) with Atomic Red Team commands, manual simulation steps, expected logs, alert verification, and cleanup.

```powershell
# Install Atomic Red Team on a lab endpoint
IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
Install-AtomicRedTeam -getAtomics
```

## Sample output

```text
$ python scripts/lab_health_check.py
[+] Checking lab structure...

    infra/
      [+] main.bicep                      valid Bicep template
      [+] deploy.sh                       executable, params OK
    analytics-rules/
      [+] 15 rules found                  all valid YAML
      [+] ATT&CK coverage                 7 tactics, 15 techniques
      [+] Entity mappings                 14/15 rules have mappings
    hunting/
      [+] 5 hunting queries               all valid
    workbooks/
      [+] sentinel-detection-coverage     valid workbook JSON
    playbooks/
      [+] enrich-and-notify               valid ARM template
    tests/
      [+] 15 test cards                   1:1 match with rules

[*] Lab health: PASS (1 warning: rule #15 missing entity mapping)

$ python scripts/cost_estimator.py
[+] Estimated monthly cost (5 GB/day ingestion):

    Log Analytics Workspace     $0.00   (free tier, 31 days)
    Sentinel                    $0.00   (free tier)
    Windows VM (B2s)            $30.37
    Sysmon + AMA agent          $0.00
    Logic App (playbook)        ~$0.50  (est. 100 runs)
    ─────────────────────────────────
    Total                       ~$30.87/month

[!] After free tier expires: +$2.76/GB/day = ~$427/month at 5 GB/day
```

## Repo layout

```
sentinel-defender-lab/
├── infra/              # Bicep templates + deploy script
├── connectors/         # Data connector config + Sysmon XML
├── analytics-rules/    # 15 KQL scheduled rules (YAML)
├── tests/              # Test card per rule
├── hunting/            # Hunting queries (YAML)
├── workbooks/          # Coverage workbook JSON
└── playbooks/          # Logic App ARM template
```

## Cost

Free tier gives 5 GB/day for 31 days. After that it's ~$2.76/GB. Set a daily cap in Log Analytics to avoid surprises.

```bash
# delete everything when done
az group delete --name <resource-group-name> --yes --no-wait
```

## Data and ethics

All telemetry comes from an isolated personal lab. No real org data, customer info, or proprietary detections. Attacks only run against systems I own.

## See also

- [sentinel-coverage-dashboard](https://github.com/rumaiiis/sentinel-coverage-dashboard) -- ATT&CK coverage mapping and gap analysis for Sentinel
- [detection-as-code](https://github.com/rumaiiis/detection-as-code) -- CI/CD pipeline for Sigma rule validation
- [ai-agent-detection-pack](https://github.com/rumaiiis/ai-agent-detection-pack) -- Sigma rules for LLM-driven offensive agents

## Author

**Rumais PP** · Detection Engineer & Incident Responder · [rumaiiis.github.io](https://rumaiiis.github.io) · [LinkedIn](https://www.linkedin.com/in/rumais-pp)

## License

MIT
