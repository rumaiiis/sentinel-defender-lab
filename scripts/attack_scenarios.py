#!/usr/bin/env python3
"""
Attack scenario templates for lab testing.

Provides structured attack scenario definitions with expected telemetry,
detection rules that should fire, and validation criteria. Each scenario
maps to MITRE ATT&CK techniques for coverage verification.

Usage:
    python scripts/attack_scenarios.py --list
    python scripts/attack_scenarios.py --scenario initial-access-phish
    python scripts/attack_scenarios.py --output-format json
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from typing import Any


@dataclass
class AttackStep:
    order: int
    name: str
    technique_id: str
    tactic: str
    command_hint: str
    expected_tables: list[str] = field(default_factory=list)
    expected_event_ids: list[int] = field(default_factory=list)
    detection_rules: list[str] = field(default_factory=list)


@dataclass
class AttackScenario:
    scenario_id: str
    name: str
    description: str
    difficulty: str
    estimated_time_minutes: int
    steps: list[AttackStep] = field(default_factory=list)
    prerequisites: list[str] = field(default_factory=list)
    cleanup_steps: list[str] = field(default_factory=list)


SCENARIOS: list[AttackScenario] = [
    AttackScenario(
        scenario_id="initial-access-phish",
        name="Phishing with Macro Document",
        description="Simulates a spear-phishing delivery with a macro-enabled document that spawns a child process",
        difficulty="beginner",
        estimated_time_minutes=15,
        prerequisites=["Windows VM with Office installed", "Sysmon configured", "Sentinel agent connected"],
        steps=[
            AttackStep(1, "Deliver macro document", "T1566.001", "Initial Access",
                       "Place test .docm file on desktop and open it",
                       ["SecurityEvent", "DeviceFileEvents"], [4688], ["Suspicious Office Child Process"]),
            AttackStep(2, "Macro executes PowerShell", "T1059.001", "Execution",
                       "Macro calls powershell.exe with encoded command",
                       ["DeviceProcessEvents", "SecurityEvent"], [4688, 4104], ["Encoded PowerShell Execution"]),
            AttackStep(3, "Discovery commands", "T1082", "Discovery",
                       "PowerShell runs systeminfo, ipconfig, whoami",
                       ["DeviceProcessEvents"], [4688], ["System Information Discovery"]),
        ],
        cleanup_steps=["Delete test .docm file", "Clear PowerShell history"],
    ),
    AttackScenario(
        scenario_id="lateral-movement-rdp",
        name="Lateral Movement via RDP",
        description="Simulates credential reuse for RDP lateral movement between lab VMs",
        difficulty="intermediate",
        estimated_time_minutes=20,
        prerequisites=["Two Windows VMs", "RDP enabled on target", "Valid test credentials"],
        steps=[
            AttackStep(1, "Credential harvesting", "T1003.001", "Credential Access",
                       "Run mimikatz or comsvcs.dll MiniDump on lsass",
                       ["DeviceProcessEvents", "SecurityEvent"], [4688, 10], ["LSASS Memory Access"]),
            AttackStep(2, "RDP connection to target", "T1021.001", "Lateral Movement",
                       "mstsc.exe /v:target-vm.lab.test",
                       ["SecurityEvent", "DeviceNetworkEvents"], [4624, 4625], ["RDP Lateral Movement"]),
            AttackStep(3, "Persistence via scheduled task", "T1053.005", "Persistence",
                       "schtasks /create /tn TestTask /tr calc.exe /sc daily",
                       ["SecurityEvent"], [4698], ["Scheduled Task Creation"]),
        ],
        cleanup_steps=["Delete scheduled task", "Change test credentials", "Clear RDP connection history"],
    ),
    AttackScenario(
        scenario_id="ransomware-simulation",
        name="Ransomware Behavior Simulation",
        description="Simulates ransomware-like behavior with safe file operations (no actual encryption)",
        difficulty="advanced",
        estimated_time_minutes=30,
        prerequisites=["Isolated Windows VM", "Test files in C:\\TestData\\", "Shadow copies enabled"],
        steps=[
            AttackStep(1, "Disable recovery", "T1490", "Impact",
                       "vssadmin delete shadows /all /quiet (test environment only)",
                       ["SecurityEvent", "DeviceProcessEvents"], [4688], ["Shadow Copy Deletion"]),
            AttackStep(2, "Stop security services", "T1562.001", "Defense Evasion",
                       "net stop TestService (use a test service, not real AV)",
                       ["SecurityEvent", "DeviceProcessEvents"], [7040, 4688], ["Security Service Stopped"]),
            AttackStep(3, "Mass file rename", "T1486", "Impact",
                       "Rename .txt files to .txt.encrypted in test directory",
                       ["DeviceFileEvents"], [], ["Mass File Extension Change"]),
            AttackStep(4, "Ransom note creation", "T1486", "Impact",
                       "Create README_RESTORE.txt in test directories",
                       ["DeviceFileEvents"], [], ["Ransom Note File Creation"]),
        ],
        cleanup_steps=["Restore test files from backup", "Re-enable services", "Re-enable shadow copies"],
    ),
    AttackScenario(
        scenario_id="data-exfil-dns",
        name="Data Exfiltration via DNS",
        description="Simulates data exfiltration using DNS tunneling with encoded subdomains",
        difficulty="intermediate",
        estimated_time_minutes=20,
        prerequisites=["Linux or Windows VM", "DNS logging enabled", "Sentinel DNS connector"],
        steps=[
            AttackStep(1, "Stage data for exfiltration", "T1560.001", "Collection",
                       "Create test archive: tar czf /tmp/test-data.tar.gz /tmp/test-files/",
                       ["DeviceFileEvents", "Syslog"], [], ["Archive File Creation"]),
            AttackStep(2, "DNS tunnel queries", "T1048.003", "Exfiltration",
                       "nslookup <base64-chunk>.exfil.test-domain.test",
                       ["DnsEvents"], [], ["DNS Tunneling Detection"]),
            AttackStep(3, "Verify DNS anomaly detection", "T1071.004", "Command and Control",
                       "Send 50+ queries with long subdomain labels",
                       ["DnsEvents"], [], ["Anomalous DNS Query Volume"]),
        ],
        cleanup_steps=["Delete test archive", "Clear DNS cache"],
    ),
    AttackScenario(
        scenario_id="persistence-registry",
        name="Registry Persistence Mechanisms",
        description="Tests detection of common registry-based persistence techniques",
        difficulty="beginner",
        estimated_time_minutes=10,
        prerequisites=["Windows VM", "Sysmon or MDE agent"],
        steps=[
            AttackStep(1, "Add Run key", "T1547.001", "Persistence",
                       "reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v TestPersist /d calc.exe",
                       ["DeviceRegistryEvents", "SecurityEvent"], [13], ["Registry Run Key Modification"]),
            AttackStep(2, "Add service", "T1543.003", "Persistence",
                       "sc create TestSvc binPath= C:\\Windows\\System32\\calc.exe",
                       ["SecurityEvent"], [7045, 4697], ["New Service Installation"]),
            AttackStep(3, "Verify detections fired", "T1547.001", "Persistence",
                       "Check Sentinel incidents for registry and service alerts",
                       [], [], []),
        ],
        cleanup_steps=[
            "reg delete HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v TestPersist /f",
            "sc delete TestSvc",
        ],
    ),
]


def get_scenario(scenario_id: str) -> AttackScenario | None:
    for s in SCENARIOS:
        if s.scenario_id == scenario_id:
            return s
    return None


def list_scenarios() -> list[dict[str, str]]:
    return [
        {
            "id": s.scenario_id,
            "name": s.name,
            "difficulty": s.difficulty,
            "steps": str(len(s.steps)),
            "time": f"{s.estimated_time_minutes}m",
        }
        for s in SCENARIOS
    ]


def print_scenario(scenario: AttackScenario) -> None:
    print("=" * 70)
    print(f"  {scenario.name}")
    print(f"  ID: {scenario.scenario_id} | Difficulty: {scenario.difficulty} | "
          f"Time: ~{scenario.estimated_time_minutes} minutes")
    print("=" * 70)
    print(f"\n  {scenario.description}\n")

    if scenario.prerequisites:
        print("  Prerequisites:")
        for p in scenario.prerequisites:
            print(f"    - {p}")
        print()

    print("  Steps:")
    for step in scenario.steps:
        print(f"\n  {step.order}. {step.name}")
        print(f"     Technique: {step.technique_id} ({step.tactic})")
        print(f"     Command:   {step.command_hint}")
        if step.expected_tables:
            print(f"     Tables:    {', '.join(step.expected_tables)}")
        if step.expected_event_ids:
            print(f"     Event IDs: {', '.join(str(e) for e in step.expected_event_ids)}")
        if step.detection_rules:
            print(f"     Expected:  {', '.join(step.detection_rules)}")

    if scenario.cleanup_steps:
        print(f"\n  Cleanup:")
        for c in scenario.cleanup_steps:
            print(f"    - {c}")

    print("=" * 70)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Attack scenario templates for lab testing",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  python scripts/attack_scenarios.py --list\n"
            "  python scripts/attack_scenarios.py --scenario initial-access-phish\n"
            "  python scripts/attack_scenarios.py --scenario ransomware-simulation --output-format json\n"
        ),
    )
    parser.add_argument("--list", action="store_true", help="List all available scenarios")
    parser.add_argument("--scenario", help="Show details for a specific scenario")
    parser.add_argument(
        "--output-format",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text)",
    )
    args = parser.parse_args()

    if args.list:
        scenarios = list_scenarios()
        if args.output_format == "json":
            print(json.dumps(scenarios, indent=2))
        else:
            print(f"{'ID':<30} {'Name':<35} {'Diff':<12} {'Steps':>5} {'Time':>6}")
            print("-" * 90)
            for s in scenarios:
                print(f"{s['id']:<30} {s['name']:<35} {s['difficulty']:<12} {s['steps']:>5} {s['time']:>6}")
        return 0

    if args.scenario:
        scenario = get_scenario(args.scenario)
        if not scenario:
            print(f"Unknown scenario: {args.scenario}", file=sys.stderr)
            print(f"Available: {', '.join(s.scenario_id for s in SCENARIOS)}", file=sys.stderr)
            return 1

        if args.output_format == "json":
            output = {
                "id": scenario.scenario_id,
                "name": scenario.name,
                "description": scenario.description,
                "difficulty": scenario.difficulty,
                "estimated_time_minutes": scenario.estimated_time_minutes,
                "prerequisites": scenario.prerequisites,
                "steps": [
                    {
                        "order": step.order,
                        "name": step.name,
                        "technique_id": step.technique_id,
                        "tactic": step.tactic,
                        "command_hint": step.command_hint,
                        "expected_tables": step.expected_tables,
                        "expected_event_ids": step.expected_event_ids,
                        "detection_rules": step.detection_rules,
                    }
                    for step in scenario.steps
                ],
                "cleanup_steps": scenario.cleanup_steps,
            }
            print(json.dumps(output, indent=2))
        else:
            print_scenario(scenario)
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
