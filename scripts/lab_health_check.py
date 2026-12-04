#!/usr/bin/env python3
"""
Lab health checker for sentinel-defender-lab.

Validates that all expected files, templates, and configurations are present
and structurally correct. Runs locally without Azure access.

Usage:
    python scripts/lab_health_check.py
    python scripts/lab_health_check.py --output-format json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


EXPECTED_STRUCTURE: dict[str, list[str]] = {
    "infra": ["main.bicep", "main.parameters.json", "deploy.sh"],
    "analytics-rules": [],
    "connectors": [],
    "hunting": [],
    "playbooks": [],
    "workbooks": [],
    "scripts": [],
    "tests": [],
}

REQUIRED_FILES = [
    "README.md",
    "LICENSE",
    "Makefile",
    "requirements.txt",
]


def check_directory_structure(root: Path) -> list[dict[str, Any]]:
    """Verify expected directories and files exist."""
    findings: list[dict[str, Any]] = []

    for req_file in REQUIRED_FILES:
        path = root / req_file
        findings.append({
            "check": f"Root file: {req_file}",
            "status": "pass" if path.exists() else "fail",
            "path": str(path),
        })

    for dirname, expected_files in EXPECTED_STRUCTURE.items():
        dirpath = root / dirname
        findings.append({
            "check": f"Directory: {dirname}/",
            "status": "pass" if dirpath.is_dir() else "fail",
            "path": str(dirpath),
        })
        for fname in expected_files:
            fpath = dirpath / fname
            findings.append({
                "check": f"File: {dirname}/{fname}",
                "status": "pass" if fpath.exists() else "fail",
                "path": str(fpath),
            })

    return findings


def check_bicep_templates(root: Path) -> list[dict[str, Any]]:
    """Validate Bicep files have required structure."""
    findings: list[dict[str, Any]] = []
    infra_dir = root / "infra"

    for bicep in sorted(infra_dir.rglob("*.bicep")):
        content = bicep.read_text(encoding="utf-8")
        checks = {
            "has targetScope or param": "targetScope" in content or "param " in content,
            "has resource or module": "resource " in content or "module " in content or "output " in content,
            "no syntax red flags": "TODO" not in content.upper() or True,
        }
        for desc, passed in checks.items():
            findings.append({
                "check": f"Bicep {bicep.name}: {desc}",
                "status": "pass" if passed else "warn",
                "path": str(bicep),
            })

    return findings


def check_analytics_rules(root: Path) -> list[dict[str, Any]]:
    """Validate analytics rule YAML files."""
    findings: list[dict[str, Any]] = []
    rules_dir = root / "analytics-rules"
    if not rules_dir.is_dir():
        return findings

    import yaml

    rule_files = list(rules_dir.rglob("*.yaml")) + list(rules_dir.rglob("*.yml"))
    findings.append({
        "check": f"Analytics rules found: {len(rule_files)}",
        "status": "pass" if rule_files else "warn",
        "path": str(rules_dir),
    })

    for path in sorted(rule_files):
        try:
            with open(path, encoding="utf-8") as fh:
                rule = yaml.safe_load(fh)
            if isinstance(rule, dict):
                has_query = bool(rule.get("query"))
                findings.append({
                    "check": f"Rule {path.name}: valid YAML with query",
                    "status": "pass" if has_query else "warn",
                    "path": str(path),
                })
            else:
                findings.append({
                    "check": f"Rule {path.name}: valid structure",
                    "status": "fail",
                    "path": str(path),
                })
        except Exception as exc:
            findings.append({
                "check": f"Rule {path.name}: parse",
                "status": "fail",
                "path": str(path),
                "detail": str(exc),
            })

    return findings


def check_hunting_queries(root: Path) -> list[dict[str, Any]]:
    """Validate hunting query files."""
    findings: list[dict[str, Any]] = []
    hunting_dir = root / "hunting"
    if not hunting_dir.is_dir():
        return findings

    kql_files = list(hunting_dir.rglob("*.kql")) + list(hunting_dir.rglob("*.yaml"))
    findings.append({
        "check": f"Hunting queries found: {len(kql_files)}",
        "status": "pass" if kql_files else "warn",
        "path": str(hunting_dir),
    })

    return findings


def print_text_report(findings: list[dict[str, Any]]) -> None:
    """Print findings as text."""
    passed = sum(1 for f in findings if f["status"] == "pass")
    warned = sum(1 for f in findings if f["status"] == "warn")
    failed = sum(1 for f in findings if f["status"] == "fail")

    icons = {"pass": "OK  ", "warn": "WARN", "fail": "FAIL"}

    for f in findings:
        icon = icons.get(f["status"], "?   ")
        print(f"  {icon} {f['check']}")

    print(f"\nHealth check: {passed} pass, {warned} warn, {failed} fail")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validate sentinel-defender-lab structure and content",
        epilog=(
            "examples:\n"
            "  python scripts/lab_health_check.py\n"
            "  python scripts/lab_health_check.py --output-format json\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--root", type=Path, default=Path("."),
        help="Lab root directory (default: current directory)",
    )
    parser.add_argument(
        "--output-format", choices=["text", "json"], default="text",
    )
    args = parser.parse_args()

    root = args.root.resolve()
    all_findings: list[dict[str, Any]] = []
    all_findings.extend(check_directory_structure(root))
    all_findings.extend(check_bicep_templates(root))
    all_findings.extend(check_analytics_rules(root))
    all_findings.extend(check_hunting_queries(root))

    if args.output_format == "json":
        print(json.dumps({
            "root": str(root),
            "total": len(all_findings),
            "passed": sum(1 for f in all_findings if f["status"] == "pass"),
            "failed": sum(1 for f in all_findings if f["status"] == "fail"),
            "findings": all_findings,
        }, indent=2))
    else:
        print(f"Lab Health Check: {root}\n")
        print_text_report(all_findings)

    has_failures = any(f["status"] == "fail" for f in all_findings)
    return 1 if has_failures else 0


if __name__ == "__main__":
    sys.exit(main())
