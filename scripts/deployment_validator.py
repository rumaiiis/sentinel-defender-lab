#!/usr/bin/env python3
"""
Deployment validator for sentinel-defender-lab.

Validates Bicep/ARM templates, parameter files, analytics rules, and playbook
definitions for correctness before deployment. Runs locally without Azure access.

Usage:
    python scripts/deployment_validator.py
    python scripts/deployment_validator.py --strict
    python scripts/deployment_validator.py --output-format json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any


REQUIRED_RULE_FIELDS = ["displayName", "severity", "query", "queryFrequency", "queryPeriod", "triggerOperator"]
VALID_SEVERITIES = ["High", "Medium", "Low", "Informational"]
VALID_TRIGGER_OPS = ["GreaterThan", "LessThan", "Equal", "NotEqual"]
REQUIRED_PLAYBOOK_KEYS = ["definition", "$schema"]


def _check(name: str, passed: bool, detail: str = "") -> dict[str, Any]:
    return {"check": name, "passed": passed, "detail": detail}


def validate_analytics_rules(rules_dir: Path) -> list[dict[str, Any]]:
    """Validate all analytics rule YAML files."""
    results: list[dict[str, Any]] = []

    yaml_files = sorted(rules_dir.glob("*.yaml")) + sorted(rules_dir.glob("*.yml"))
    if not yaml_files:
        results.append(_check("analytics_rules_exist", False, "No YAML files found in analytics-rules/"))
        return results

    results.append(_check("analytics_rules_exist", True, f"{len(yaml_files)} rule files found"))

    for rule_file in yaml_files:
        content = rule_file.read_text(encoding="utf-8")
        name = rule_file.stem

        if len(content.strip()) == 0:
            results.append(_check(f"rule_{name}_not_empty", False, f"{rule_file.name} is empty"))
            continue

        has_display_name = "displayName:" in content or "name:" in content
        results.append(_check(f"rule_{name}_has_name", has_display_name, rule_file.name))

        has_severity = any(sev.lower() in content.lower() for sev in VALID_SEVERITIES)
        results.append(_check(f"rule_{name}_valid_severity", has_severity, rule_file.name))

        has_query = "query:" in content or "query |" in content
        results.append(_check(f"rule_{name}_has_query", has_query, rule_file.name))

    return results


def validate_bicep_templates(infra_dir: Path) -> list[dict[str, Any]]:
    """Validate Bicep/ARM template files."""
    results: list[dict[str, Any]] = []

    bicep_files = sorted(infra_dir.glob("*.bicep"))
    arm_files = sorted(infra_dir.glob("*.json"))
    param_files = sorted(infra_dir.glob("*.parameters.json"))

    if bicep_files:
        results.append(_check("bicep_templates_exist", True, f"{len(bicep_files)} Bicep files"))
        for bf in bicep_files:
            content = bf.read_text(encoding="utf-8")
            has_params = "param " in content or "@description" in content
            results.append(_check(f"bicep_{bf.stem}_has_params", has_params, bf.name))
    elif arm_files:
        results.append(_check("arm_templates_exist", True, f"{len(arm_files)} ARM template files"))
    else:
        results.append(_check("infra_templates_exist", False, "No Bicep or ARM templates found"))

    for pf in param_files:
        try:
            data = json.loads(pf.read_text(encoding="utf-8"))
            has_params = "parameters" in data
            results.append(_check(f"params_{pf.stem}_valid_json", True, pf.name))
            results.append(_check(f"params_{pf.stem}_has_params", has_params, pf.name))
        except json.JSONDecodeError:
            results.append(_check(f"params_{pf.stem}_valid_json", False, f"{pf.name} invalid JSON"))

    return results


def validate_playbooks(playbooks_dir: Path) -> list[dict[str, Any]]:
    """Validate Logic App / playbook definitions."""
    results: list[dict[str, Any]] = []

    json_files = sorted(playbooks_dir.glob("*.json"))
    if not json_files:
        results.append(_check("playbooks_exist", False, "No playbook files found"))
        return results

    results.append(_check("playbooks_exist", True, f"{len(json_files)} playbook files"))

    for pf in json_files:
        try:
            data = json.loads(pf.read_text(encoding="utf-8"))
            results.append(_check(f"playbook_{pf.stem}_valid_json", True, pf.name))

            has_definition = "definition" in data or "resources" in data
            results.append(_check(f"playbook_{pf.stem}_has_definition", has_definition, pf.name))
        except json.JSONDecodeError:
            results.append(_check(f"playbook_{pf.stem}_valid_json", False, f"{pf.name} invalid JSON"))

    return results


def validate_connectors(connectors_dir: Path) -> list[dict[str, Any]]:
    """Validate data connector configurations."""
    results: list[dict[str, Any]] = []

    files = sorted(connectors_dir.glob("*.json")) + sorted(connectors_dir.glob("*.yaml")) + sorted(connectors_dir.glob("*.yml"))
    if not files:
        results.append(_check("connectors_exist", False, "No connector files found"))
        return results

    results.append(_check("connectors_exist", True, f"{len(files)} connector files"))
    return results


def run_validation(repo_root: Path, strict: bool = False) -> dict[str, Any]:
    """Run all validation checks."""
    all_results: list[dict[str, Any]] = []

    analytics_dir = repo_root / "analytics-rules"
    if analytics_dir.exists():
        all_results.extend(validate_analytics_rules(analytics_dir))

    infra_dir = repo_root / "infra"
    if infra_dir.exists():
        all_results.extend(validate_bicep_templates(infra_dir))

    playbooks_dir = repo_root / "playbooks"
    if playbooks_dir.exists():
        all_results.extend(validate_playbooks(playbooks_dir))

    connectors_dir = repo_root / "connectors"
    if connectors_dir.exists():
        all_results.extend(validate_connectors(connectors_dir))

    passed = sum(1 for r in all_results if r["passed"])
    failed = sum(1 for r in all_results if not r["passed"])

    return {
        "total_checks": len(all_results),
        "passed": passed,
        "failed": failed,
        "pass_rate": round(passed / len(all_results) * 100, 1) if all_results else 0,
        "results": all_results,
        "valid": failed == 0 if strict else (failed < len(all_results) / 2),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate lab deployment artifacts")
    parser.add_argument("--repo-root", type=Path, default=Path("."),
                        help="Repository root (default: current dir)")
    parser.add_argument("--strict", action="store_true",
                        help="Fail on any validation error")
    parser.add_argument("--output-format", choices=["text", "json"], default="text",
                        help="Output format (default: text)")
    args = parser.parse_args()

    report = run_validation(args.repo_root, args.strict)

    if args.output_format == "json":
        print(json.dumps(report, indent=2))
    else:
        print("Deployment Validation Report")
        print("=" * 50)
        print(f"Checks: {report['total_checks']} total, "
              f"{report['passed']} passed, {report['failed']} failed")
        print(f"Pass rate: {report['pass_rate']}%")
        print(f"Valid: {'YES' if report['valid'] else 'NO'}")
        print()

        for r in report["results"]:
            status = "PASS" if r["passed"] else "FAIL"
            print(f"  [{status}] {r['check']}")
            if r["detail"]:
                print(f"         {r['detail']}")

        if report["failed"] > 0:
            print(f"\n{report['failed']} check(s) failed.")

    return 0 if report["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
