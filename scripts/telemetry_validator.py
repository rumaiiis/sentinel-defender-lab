#!/usr/bin/env python3
"""
Telemetry validation for lab scenarios.

Generates KQL queries to verify that expected log data is being generated
after running attack scenarios. Validates that the right tables, event IDs,
and fields are populated.

Usage:
    python scripts/telemetry_validator.py --scenario initial-access-phish
    python scripts/telemetry_validator.py --table SecurityEvent --hours 1
    python scripts/telemetry_validator.py --all-tables
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from typing import Any


@dataclass
class ValidationQuery:
    table_name: str
    kql_query: str
    description: str
    expected_result: str


@dataclass
class TableValidation:
    table_name: str
    description: str
    volume_query: str
    freshness_query: str
    schema_query: str
    sample_query: str


TABLE_VALIDATIONS: dict[str, TableValidation] = {
    "SecurityEvent": TableValidation(
        table_name="SecurityEvent",
        description="Windows Security Events (logon, process creation, etc.)",
        volume_query=(
            "SecurityEvent\n"
            "| where TimeGenerated > ago({hours}h)\n"
            "| summarize Count=count() by bin(TimeGenerated, 1h)\n"
            "| order by TimeGenerated desc"
        ),
        freshness_query=(
            "SecurityEvent\n"
            "| summarize LastEvent=max(TimeGenerated), TotalEvents=count()\n"
            "| extend MinutesSinceLast=datetime_diff('minute', now(), LastEvent)"
        ),
        schema_query=(
            "SecurityEvent\n"
            "| where TimeGenerated > ago({hours}h)\n"
            "| summarize EventCount=count() by EventID\n"
            "| order by EventCount desc\n"
            "| take 20"
        ),
        sample_query=(
            "SecurityEvent\n"
            "| where TimeGenerated > ago(1h)\n"
            "| take 5"
        ),
    ),
    "DeviceProcessEvents": TableValidation(
        table_name="DeviceProcessEvents",
        description="MDE process creation events",
        volume_query=(
            "DeviceProcessEvents\n"
            "| where Timestamp > ago({hours}h)\n"
            "| summarize Count=count() by bin(Timestamp, 1h)\n"
            "| order by Timestamp desc"
        ),
        freshness_query=(
            "DeviceProcessEvents\n"
            "| summarize LastEvent=max(Timestamp), TotalEvents=count()\n"
            "| extend MinutesSinceLast=datetime_diff('minute', now(), LastEvent)"
        ),
        schema_query=(
            "DeviceProcessEvents\n"
            "| where Timestamp > ago({hours}h)\n"
            "| summarize Count=count() by FileName\n"
            "| order by Count desc\n"
            "| take 20"
        ),
        sample_query=(
            "DeviceProcessEvents\n"
            "| where Timestamp > ago(1h)\n"
            "| project Timestamp, DeviceName, FileName, ProcessCommandLine\n"
            "| take 5"
        ),
    ),
    "DnsEvents": TableValidation(
        table_name="DnsEvents",
        description="DNS query logs",
        volume_query=(
            "DnsEvents\n"
            "| where TimeGenerated > ago({hours}h)\n"
            "| summarize Count=count() by bin(TimeGenerated, 1h)\n"
            "| order by TimeGenerated desc"
        ),
        freshness_query=(
            "DnsEvents\n"
            "| summarize LastEvent=max(TimeGenerated), TotalEvents=count()\n"
            "| extend MinutesSinceLast=datetime_diff('minute', now(), LastEvent)"
        ),
        schema_query=(
            "DnsEvents\n"
            "| where TimeGenerated > ago({hours}h)\n"
            "| summarize Count=count() by QueryType\n"
            "| order by Count desc"
        ),
        sample_query=(
            "DnsEvents\n"
            "| where TimeGenerated > ago(1h)\n"
            "| project TimeGenerated, Name, QueryType, Computer\n"
            "| take 5"
        ),
    ),
    "Syslog": TableValidation(
        table_name="Syslog",
        description="Linux syslog events",
        volume_query=(
            "Syslog\n"
            "| where TimeGenerated > ago({hours}h)\n"
            "| summarize Count=count() by bin(TimeGenerated, 1h), Facility\n"
            "| order by TimeGenerated desc"
        ),
        freshness_query=(
            "Syslog\n"
            "| summarize LastEvent=max(TimeGenerated), TotalEvents=count()\n"
            "| extend MinutesSinceLast=datetime_diff('minute', now(), LastEvent)"
        ),
        schema_query=(
            "Syslog\n"
            "| where TimeGenerated > ago({hours}h)\n"
            "| summarize Count=count() by Facility, SeverityLevel\n"
            "| order by Count desc"
        ),
        sample_query=(
            "Syslog\n"
            "| where TimeGenerated > ago(1h)\n"
            "| take 5"
        ),
    ),
    "DeviceFileEvents": TableValidation(
        table_name="DeviceFileEvents",
        description="MDE file creation/modification events",
        volume_query=(
            "DeviceFileEvents\n"
            "| where Timestamp > ago({hours}h)\n"
            "| summarize Count=count() by bin(Timestamp, 1h)\n"
            "| order by Timestamp desc"
        ),
        freshness_query=(
            "DeviceFileEvents\n"
            "| summarize LastEvent=max(Timestamp), TotalEvents=count()\n"
            "| extend MinutesSinceLast=datetime_diff('minute', now(), LastEvent)"
        ),
        schema_query=(
            "DeviceFileEvents\n"
            "| where Timestamp > ago({hours}h)\n"
            "| summarize Count=count() by ActionType\n"
            "| order by Count desc"
        ),
        sample_query=(
            "DeviceFileEvents\n"
            "| where Timestamp > ago(1h)\n"
            "| project Timestamp, DeviceName, FileName, FolderPath, ActionType\n"
            "| take 5"
        ),
    ),
    "DeviceNetworkEvents": TableValidation(
        table_name="DeviceNetworkEvents",
        description="MDE network connection events",
        volume_query=(
            "DeviceNetworkEvents\n"
            "| where Timestamp > ago({hours}h)\n"
            "| summarize Count=count() by bin(Timestamp, 1h)\n"
            "| order by Timestamp desc"
        ),
        freshness_query=(
            "DeviceNetworkEvents\n"
            "| summarize LastEvent=max(Timestamp), TotalEvents=count()\n"
            "| extend MinutesSinceLast=datetime_diff('minute', now(), LastEvent)"
        ),
        schema_query=(
            "DeviceNetworkEvents\n"
            "| where Timestamp > ago({hours}h)\n"
            "| summarize Count=count() by RemotePort\n"
            "| order by Count desc\n"
            "| take 20"
        ),
        sample_query=(
            "DeviceNetworkEvents\n"
            "| where Timestamp > ago(1h)\n"
            "| project Timestamp, DeviceName, RemoteIP, RemotePort, InitiatingProcessFileName\n"
            "| take 5"
        ),
    ),
    "DeviceRegistryEvents": TableValidation(
        table_name="DeviceRegistryEvents",
        description="MDE registry modification events",
        volume_query=(
            "DeviceRegistryEvents\n"
            "| where Timestamp > ago({hours}h)\n"
            "| summarize Count=count() by bin(Timestamp, 1h)\n"
            "| order by Timestamp desc"
        ),
        freshness_query=(
            "DeviceRegistryEvents\n"
            "| summarize LastEvent=max(Timestamp), TotalEvents=count()\n"
            "| extend MinutesSinceLast=datetime_diff('minute', now(), LastEvent)"
        ),
        schema_query=(
            "DeviceRegistryEvents\n"
            "| where Timestamp > ago({hours}h)\n"
            "| summarize Count=count() by ActionType\n"
            "| order by Count desc"
        ),
        sample_query=(
            "DeviceRegistryEvents\n"
            "| where Timestamp > ago(1h)\n"
            "| project Timestamp, DeviceName, RegistryKey, RegistryValueName, ActionType\n"
            "| take 5"
        ),
    ),
}


SCENARIO_QUERIES: dict[str, list[ValidationQuery]] = {
    "initial-access-phish": [
        ValidationQuery(
            "DeviceProcessEvents",
            (
                "DeviceProcessEvents\n"
                "| where Timestamp > ago({hours}h)\n"
                "| where InitiatingProcessFileName in~ ('winword.exe', 'excel.exe', 'powerpnt.exe')\n"
                "| where FileName in~ ('powershell.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe')\n"
                "| project Timestamp, DeviceName, InitiatingProcessFileName, FileName, ProcessCommandLine"
            ),
            "Office application spawning script interpreter",
            "Should show macro-spawned child processes",
        ),
        ValidationQuery(
            "SecurityEvent",
            (
                "SecurityEvent\n"
                "| where TimeGenerated > ago({hours}h)\n"
                "| where EventID == 4104\n"
                "| project TimeGenerated, Computer, EventData\n"
                "| take 10"
            ),
            "PowerShell script block logging",
            "Should show encoded PowerShell execution logs",
        ),
    ],
    "lateral-movement-rdp": [
        ValidationQuery(
            "SecurityEvent",
            (
                "SecurityEvent\n"
                "| where TimeGenerated > ago({hours}h)\n"
                "| where EventID == 4624 and LogonType == 10\n"
                "| project TimeGenerated, Computer, Account, IpAddress"
            ),
            "RDP logon events",
            "Should show Type 10 (RemoteInteractive) logons",
        ),
        ValidationQuery(
            "SecurityEvent",
            (
                "SecurityEvent\n"
                "| where TimeGenerated > ago({hours}h)\n"
                "| where EventID == 4698\n"
                "| project TimeGenerated, Computer, Account, EventData"
            ),
            "Scheduled task creation",
            "Should show newly created scheduled tasks",
        ),
    ],
    "ransomware-simulation": [
        ValidationQuery(
            "DeviceProcessEvents",
            (
                "DeviceProcessEvents\n"
                "| where Timestamp > ago({hours}h)\n"
                "| where FileName =~ 'vssadmin.exe' and ProcessCommandLine contains 'delete'\n"
                "| project Timestamp, DeviceName, ProcessCommandLine"
            ),
            "Shadow copy deletion",
            "Should show vssadmin delete shadows command",
        ),
        ValidationQuery(
            "DeviceFileEvents",
            (
                "DeviceFileEvents\n"
                "| where Timestamp > ago({hours}h)\n"
                "| where ActionType == 'FileRenamed'\n"
                "| where FileName endswith '.encrypted'\n"
                "| summarize Count=count() by DeviceName, FolderPath\n"
                "| order by Count desc"
            ),
            "Mass file rename to .encrypted",
            "Should show bulk rename operations in test directory",
        ),
    ],
    "data-exfil-dns": [
        ValidationQuery(
            "DnsEvents",
            (
                "DnsEvents\n"
                "| where TimeGenerated > ago({hours}h)\n"
                "| extend SubdomainLength = strlen(tostring(split(Name, '.')[0]))\n"
                "| where SubdomainLength > 30\n"
                "| project TimeGenerated, Computer, Name, SubdomainLength"
            ),
            "Long DNS subdomain queries (tunneling indicator)",
            "Should show queries with base64-encoded subdomains",
        ),
    ],
    "persistence-registry": [
        ValidationQuery(
            "DeviceRegistryEvents",
            (
                "DeviceRegistryEvents\n"
                "| where Timestamp > ago({hours}h)\n"
                "| where RegistryKey contains 'CurrentVersion\\\\Run'\n"
                "| project Timestamp, DeviceName, RegistryKey, RegistryValueName, RegistryValueData"
            ),
            "Registry Run key modifications",
            "Should show TestPersist value addition",
        ),
        ValidationQuery(
            "SecurityEvent",
            (
                "SecurityEvent\n"
                "| where TimeGenerated > ago({hours}h)\n"
                "| where EventID == 7045\n"
                "| project TimeGenerated, Computer, EventData"
            ),
            "New service installation",
            "Should show TestSvc service creation",
        ),
    ],
}


def generate_scenario_queries(scenario_id: str, hours: int = 1) -> list[ValidationQuery]:
    queries = SCENARIO_QUERIES.get(scenario_id, [])
    formatted = []
    for q in queries:
        formatted.append(ValidationQuery(
            table_name=q.table_name,
            kql_query=q.kql_query.replace("{hours}", str(hours)),
            description=q.description,
            expected_result=q.expected_result,
        ))
    return formatted


def generate_table_validation(table_name: str, hours: int = 1) -> TableValidation | None:
    tv = TABLE_VALIDATIONS.get(table_name)
    if not tv:
        return None
    return TableValidation(
        table_name=tv.table_name,
        description=tv.description,
        volume_query=tv.volume_query.replace("{hours}", str(hours)),
        freshness_query=tv.freshness_query,
        schema_query=tv.schema_query.replace("{hours}", str(hours)),
        sample_query=tv.sample_query,
    )


def print_scenario_validation(scenario_id: str, queries: list[ValidationQuery]) -> None:
    print("=" * 70)
    print(f"  TELEMETRY VALIDATION: {scenario_id}")
    print("=" * 70)

    for i, q in enumerate(queries, 1):
        print(f"\n  Query {i}: {q.description}")
        print(f"  Table: {q.table_name}")
        print(f"  Expected: {q.expected_result}")
        print(f"\n  {q.kql_query}")
        print("  " + "-" * 60)


def print_table_validation(tv: TableValidation) -> None:
    print("=" * 70)
    print(f"  TABLE VALIDATION: {tv.table_name}")
    print(f"  {tv.description}")
    print("=" * 70)

    print("\n  1. Volume Check:")
    print(f"  {tv.volume_query}")
    print("\n  2. Freshness Check:")
    print(f"  {tv.freshness_query}")
    print("\n  3. Schema Check:")
    print(f"  {tv.schema_query}")
    print("\n  4. Sample Data:")
    print(f"  {tv.sample_query}")
    print("=" * 70)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate telemetry validation queries for lab scenarios",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  python scripts/telemetry_validator.py --scenario initial-access-phish\n"
            "  python scripts/telemetry_validator.py --table SecurityEvent --hours 4\n"
            "  python scripts/telemetry_validator.py --all-tables\n"
        ),
    )
    parser.add_argument("--scenario", help="Generate validation queries for a scenario")
    parser.add_argument("--table", help="Generate validation queries for a specific table")
    parser.add_argument("--all-tables", action="store_true", help="Show validation for all known tables")
    parser.add_argument("--hours", type=int, default=1, help="Lookback window in hours (default: 1)")
    parser.add_argument(
        "--output-format",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text)",
    )
    args = parser.parse_args()

    if args.scenario:
        queries = generate_scenario_queries(args.scenario, args.hours)
        if not queries:
            print(f"No validation queries for scenario: {args.scenario}", file=sys.stderr)
            available = ", ".join(SCENARIO_QUERIES.keys())
            print(f"Available: {available}", file=sys.stderr)
            return 1
        if args.output_format == "json":
            print(json.dumps([
                {"table": q.table_name, "query": q.kql_query,
                 "description": q.description, "expected": q.expected_result}
                for q in queries
            ], indent=2))
        else:
            print_scenario_validation(args.scenario, queries)
        return 0

    if args.table:
        tv = generate_table_validation(args.table, args.hours)
        if not tv:
            print(f"Unknown table: {args.table}", file=sys.stderr)
            print(f"Known tables: {', '.join(TABLE_VALIDATIONS.keys())}", file=sys.stderr)
            return 1
        if args.output_format == "json":
            print(json.dumps({
                "table": tv.table_name, "description": tv.description,
                "volume_query": tv.volume_query, "freshness_query": tv.freshness_query,
                "schema_query": tv.schema_query, "sample_query": tv.sample_query,
            }, indent=2))
        else:
            print_table_validation(tv)
        return 0

    if args.all_tables:
        for name in sorted(TABLE_VALIDATIONS.keys()):
            tv = generate_table_validation(name, args.hours)
            if tv:
                if args.output_format == "text":
                    print_table_validation(tv)
                    print()
        if args.output_format == "json":
            all_tables = {}
            for name in sorted(TABLE_VALIDATIONS.keys()):
                tv = generate_table_validation(name, args.hours)
                if tv:
                    all_tables[name] = {
                        "description": tv.description,
                        "volume_query": tv.volume_query,
                        "freshness_query": tv.freshness_query,
                    }
            print(json.dumps(all_tables, indent=2))
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
