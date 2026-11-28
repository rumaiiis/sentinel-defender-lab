# Microsoft Sentinel and Defender Detection Lab

> **Status:** In development

A reproducible Microsoft security operations lab, deployed as code, for building, testing and documenting detections in Microsoft Sentinel and Microsoft Defender XDR.

## Overview

Most UK security operations teams run on the Microsoft security stack. This project builds a complete, self-contained lab that mirrors a real SOC environment: telemetry from endpoints and identity flows into Microsoft Sentinel, custom analytics rules detect attacker behaviour, and every detection is tested against simulated attacks and mapped to MITRE ATT&CK.

## Objectives

- Deploy a Sentinel environment entirely as infrastructure-as-code, so it can be rebuilt from scratch in minutes
- Write high-quality KQL detections with clear logic, tuning notes and test procedures
- Validate every detection against controlled attack simulations
- Automate a response action with a Sentinel playbook
- Document the lab so others can reproduce it

## Planned architecture

| Layer | Components |
| --- | --- |
| Infrastructure | Azure resource group, Log Analytics workspace, Microsoft Sentinel, deployed with Bicep or Terraform |
| Data sources | Windows Security events, Sysmon, Microsoft Entra ID sign-in and audit logs, Microsoft Defender for Endpoint (where licensing allows) |
| Detection | Custom KQL analytics rules and hunting queries |
| Visualisation | Sentinel workbook for detection coverage and alert trends |
| Response | Logic App playbook triggered by a high-severity incident |
| Validation | Atomic Red Team tests run on lab endpoints |

## Planned content

- **15 analytics rules** covering credential access, persistence, privilege escalation, lateral movement, defence evasion and Microsoft 365 phishing
- **5 hunting queries** for proactive threat hunting
- **1 workbook** showing detection coverage across MITRE ATT&CK
- **1 automation playbook** for incident enrichment and notification
- **Test notes** for every rule: the technique, how to trigger it, expected result and known false positives

## Tech stack

Microsoft Sentinel, Microsoft Defender XDR, Microsoft Entra ID, Log Analytics, KQL, Bicep or Terraform, Logic Apps, Sysmon, Atomic Red Team

## Roadmap

- [ ] Infrastructure-as-code deployment
- [ ] Data connectors and log ingestion
- [ ] Analytics rules with test procedures
- [ ] Hunting queries
- [ ] Coverage workbook
- [ ] Automation playbook
- [ ] Full setup and reproduction guide

## Data and ethics

All telemetry is generated in an isolated personal lab. The repository contains no real organisational data, customer information or proprietary detection content. Attack simulations are run only against systems I own and control.

## Author

**Rumais PP** · Cyber Threat Detection Engineer · [rumaiiis.github.io](https://rumaiiis.github.io) · [LinkedIn](https://www.linkedin.com/in/rumais-pp)
