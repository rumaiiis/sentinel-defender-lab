# Microsoft Sentinel and Defender Detection Lab

[![CI](https://github.com/rumaiiis/sentinel-defender-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/rumaiiis/sentinel-defender-lab/actions/workflows/ci.yml)

> **Status:** Built, deployment testing in progress

A reproducible Microsoft security operations lab, deployed as code, for building, testing and documenting detections in Microsoft Sentinel and Microsoft Defender XDR.

## Overview

Most UK security operations teams run on the Microsoft security stack. This project builds a self-contained lab that mirrors a real SOC environment: telemetry from endpoints and identity flows into Microsoft Sentinel, custom analytics rules detect attacker behaviour, and each detection includes a test card with simulated attack steps mapped to MITRE ATT&CK. Deployment testing is in progress.

## Architecture

```mermaid
graph TB
    subgraph Endpoints
        W[Windows Server / Workstation]
        S[Sysmon Agent]
        AMA[Azure Monitor Agent]
    end

    subgraph Identity
        EA[Microsoft Entra ID]
        M365[Microsoft 365 Tenant]
    end

    subgraph Defender
        MDE[Defender for Endpoint]
    end

    subgraph Azure["Azure (deployed via Bicep)"]
        RG[Resource Group]
        LAW[Log Analytics Workspace]
        SEN[Microsoft Sentinel]
        DCR1[DCR: Windows Security Events]
        DCR2[DCR: Sysmon Events]
    end

    subgraph Sentinel["Sentinel Detection Layer"]
        AR[15 Analytics Rules]
        HQ[5 Hunting Queries]
        WB[Coverage Workbook]
        PB[Enrich and Notify Playbook]
    end

    subgraph Validation
        ART[Atomic Red Team]
        TC[15 Test Cards]
    end

    W --> AMA
    S --> AMA
    AMA --> DCR1
    AMA --> DCR2
    DCR1 --> LAW
    DCR2 --> LAW
    EA -->|Diagnostic Settings| LAW
    M365 -->|OfficeActivity| LAW
    MDE -->|Advanced Hunting Tables| LAW
    LAW --> SEN
    SEN --> AR
    SEN --> HQ
    SEN --> WB
    AR -->|High-severity incidents| PB
    PB -->|Notification| Teams[Microsoft Teams]
    ART -->|Simulated attacks| W
    ART -.->|Validates| TC
    TC -.->|Tests| AR
```

## Objectives

- Deploy a Sentinel environment entirely as infrastructure-as-code, so it can be rebuilt from scratch in minutes
- Write high-quality KQL detections with clear logic, tuning notes and test procedures
- Provide test cards with attack simulation steps for each detection
- Automate a response action with a Sentinel playbook
- Document the lab so others can reproduce it

## Repository Structure

```
sentinel-defender-lab/
├── infra/                      # Bicep templates and deploy script
│   ├── main.bicep              # Log Analytics + Sentinel + DCRs
│   ├── main.parameters.json    # Parameter file (placeholders only)
│   ├── deploy.sh               # One-command deployment script
│   └── SETUP.md                # Step-by-step setup guide
├── connectors/                 # Data connector configuration
│   ├── README.md               # Connector setup instructions
│   └── sysmonconfig-lab.xml    # Tuned Sysmon configuration
├── analytics-rules/            # 15 KQL scheduled analytics rules
│   ├── README.md               # Rule index and design principles
│   └── *.yaml                  # Individual rule definitions
├── tests/                      # Test cards for every rule
│   ├── README.md               # Test index
│   └── test-*.md               # Individual test procedures
├── hunting/                    # Proactive hunting queries
│   ├── README.md               # Query index with hypotheses
│   └── hunt-*.yaml             # Individual hunting queries
├── workbooks/                  # Sentinel workbooks
│   ├── README.md               # Import instructions
│   └── sentinel-detection-coverage.json
├── playbooks/                  # Logic App automation
│   ├── README.md               # Deployment and configuration guide
│   └── enrich-and-notify.json  # ARM template for the playbook
└── README.md                   # This file
```

## Quick Start

### Prerequisites

- Azure subscription (free tier works)
- Azure CLI 2.20+ with Bicep
- Optional: Microsoft 365 E5 developer tenant for Entra ID and M365 connectors

### Deploy

```bash
# Clone the repository
git clone https://github.com/rumaiiis/sentinel-defender-lab.git
cd sentinel-defender-lab

# Deploy infrastructure (defaults: uksouth, sentinel-lab-rg)
cd infra
./deploy.sh

# Or with custom values
./deploy.sh -g my-rg -l eastus -n my-workspace
```

See [infra/SETUP.md](infra/SETUP.md) for detailed setup instructions including free Azure account and M365 developer tenant configuration.

## Analytics Rules

15 scheduled analytics rules covering seven MITRE ATT&CK tactics:

| # | Rule | Tactic | Technique | Severity | Data Source |
|---|------|--------|-----------|----------|-------------|
| 1 | Brute Force Against Entra ID | Credential Access | T1110.001 | Medium | SigninLogs |
| 2 | LSASS Memory Dump Attempt | Credential Access | T1003.001 | High | SecurityEvent |
| 3 | Password Spray Against Entra ID | Credential Access | T1110.003 | High | SigninLogs |
| 4 | Scheduled Task Creation | Persistence | T1053.005 | Medium | SecurityEvent |
| 5 | Suspicious Service Installed | Persistence | T1543.003 | Medium | SecurityEvent |
| 6 | Registry Run Key Modification | Persistence | T1547.001 | Medium | Sysmon (Event) |
| 7 | User Added to Privileged Group | Privilege Escalation | T1078.002 | High | SecurityEvent |
| 8 | Suspicious Token Manipulation | Privilege Escalation | T1134.001 | High | SecurityEvent |
| 9 | Remote Service Creation (PsExec) | Lateral Movement | T1021.002 | High | SecurityEvent |
| 10 | RDP from Unusual Source IP | Lateral Movement | T1021.001 | Medium | SecurityEvent |
| 11 | Windows Event Log Cleared | Defence Evasion | T1070.001 | High | SecurityEvent |
| 12 | Windows Defender Disabled | Defence Evasion | T1562.001 | High | SecurityEvent |
| 13 | Binary Masquerading as System Process | Defence Evasion | T1036.005 | Medium | SecurityEvent |
| 14 | Suspicious Mail Forwarding Rule | Collection | T1114.003, T1564.008 | High | OfficeActivity |
| 15 | Illicit OAuth Consent Grant | Initial Access | T1528, T1566.002 | High | AuditLogs |

Each rule includes a full description, entity mappings, tuning notes, and known false positives. See [analytics-rules/README.md](analytics-rules/README.md) for details.

## Hunting Queries

| Query | Hypothesis | Tactic |
|-------|-----------|--------|
| Encoded PowerShell Execution | Attackers use Base64-encoded PowerShell to evade detection | Execution |
| Rare Parent-Child Processes | Unusual process trees indicate compromise | Execution |
| Anomalous Entra ID Sign-ins | Compromised accounts show impossible travel patterns | Initial Access |
| Living-off-the-Land Binaries | Attackers abuse LOLBins for execution | Execution, Defence Evasion |
| DNS Beaconing Detection | C2 implants produce periodic DNS query patterns | Command and Control |

## Workbook

The [Detection Coverage Workbook](workbooks/sentinel-detection-coverage.json) provides:

- Alert counts by severity (tile view)
- Alert trend over time (area chart)
- MITRE ATT&CK tactic coverage (bar chart)
- Detection matrix mapping tactics, techniques, and rules
- Top alerting rules by volume
- Incident summary with mean closure time
- Data ingestion health per log table

## Playbook

The [Enrich and Notify Playbook](playbooks/enrich-and-notify.json) triggers on high-severity incidents and:

1. Extracts IP and account entities from the incident
2. Enriches IPs with geolocation data
3. Adds an enrichment comment to the incident
4. Posts a notification to Microsoft Teams
5. Updates the incident status to Active with enrichment labels

## Testing

Every analytics rule has a corresponding test card in [tests/](tests/) with:

- Atomic Red Team test commands (where available)
- Manual simulation steps
- Expected log entries and alert behaviour
- Verification steps for Sentinel
- Cleanup procedures

Install Atomic Red Team on a lab endpoint:

```powershell
IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
Install-AtomicRedTeam -getAtomics
```

## Roadmap

- [x] Infrastructure-as-code deployment
- [x] Data connectors and log ingestion
- [x] Analytics rules with test procedures
- [x] Hunting queries
- [x] Coverage workbook
- [x] Automation playbook
- [x] Full setup and reproduction guide
- [ ] Deploy lab environment and run detection tests

## Cost and Cleanup

**Log Analytics ingestion costs:** The free tier includes 5 GB/day for the first 31 days. After that, ingestion is billed at approximately $2.76/GB. Set a daily cap in your Log Analytics workspace (Settings > Usage and estimated costs > Daily cap) to avoid surprise bills.

**Delete everything when done:**

```bash
az group delete --name <resource-group-name> --yes --no-wait
```

This removes the resource group and all resources inside it (workspace, Sentinel, data collection rules). The `--no-wait` flag returns immediately while deletion continues in the background.

## Data and Ethics

All telemetry is generated in an isolated personal lab. The repository contains no real organisational data, customer information or proprietary detection content. Attack simulations are run only against systems I own and control.

## Tech Stack

Microsoft Sentinel, Microsoft Defender XDR, Microsoft Entra ID, Log Analytics, KQL, Bicep, Logic Apps, Sysmon, Atomic Red Team

## See Also

- [sentinel-coverage-dashboard](https://github.com/rumaiiis/sentinel-coverage-dashboard) -- MITRE ATT&CK coverage mapping and gap analysis for Sentinel
- [detection-as-code](https://github.com/rumaiiis/detection-as-code) -- CI/CD pipeline for Sigma rule validation and SIEM conversion
- [ai-agent-detection-pack](https://github.com/rumaiiis/ai-agent-detection-pack) -- Sigma rules for detecting LLM-driven offensive agents

## Author

**Rumais PP** · Cyber Threat Detection Engineer · [rumaiiis.github.io](https://rumaiiis.github.io) · [LinkedIn](https://www.linkedin.com/in/rumais-pp)
