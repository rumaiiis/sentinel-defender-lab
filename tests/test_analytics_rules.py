"""Tests for Sentinel analytics rules YAML structure."""

from __future__ import annotations

import glob
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = REPO_ROOT / "analytics-rules"

REQUIRED_FIELDS = {"id", "name", "description", "severity", "tactics", "query"}
VALID_SEVERITIES = {"Informational", "Low", "Medium", "High"}
VALID_TACTICS = {
    "InitialAccess", "Execution", "Persistence", "PrivilegeEscalation",
    "DefenseEvasion", "CredentialAccess", "Discovery", "LateralMovement",
    "Collection", "Exfiltration", "CommandAndControl", "Impact",
}


def _load_rules():
    rules = []
    for path in sorted(glob.glob(str(RULES_DIR / "*.yaml"))):
        name = Path(path).name
        with open(path) as f:
            rules.append((name, yaml.safe_load(f)))
    return rules


class TestAnalyticsRulesExist:
    def test_rules_directory_not_empty(self):
        rules = list(RULES_DIR.glob("*.yaml"))
        assert len(rules) >= 10

    def test_all_rules_parse(self):
        for name, rule in _load_rules():
            assert rule is not None, f"{name} failed to parse"


class TestAnalyticsRulesSchema:
    def test_required_fields_present(self):
        for name, rule in _load_rules():
            for field in REQUIRED_FIELDS:
                assert field in rule, f"{name} missing required field: {field}"

    def test_id_is_uuid_format(self):
        for name, rule in _load_rules():
            rid = rule["id"]
            parts = rid.split("-")
            assert len(parts) == 5, f"{name} id not UUID format: {rid}"

    def test_severity_values_valid(self):
        for name, rule in _load_rules():
            assert rule["severity"] in VALID_SEVERITIES, (
                f"{name} invalid severity: {rule['severity']}"
            )

    def test_tactics_are_valid(self):
        for name, rule in _load_rules():
            for tactic in rule["tactics"]:
                assert tactic in VALID_TACTICS, (
                    f"{name} invalid tactic: {tactic}"
                )

    def test_query_is_nonempty_string(self):
        for name, rule in _load_rules():
            assert isinstance(rule["query"], str)
            assert len(rule["query"].strip()) > 10, f"{name} query too short"

    def test_relevant_techniques_format(self):
        for name, rule in _load_rules():
            techniques = rule.get("relevantTechniques", [])
            for t in techniques:
                assert t.startswith("T"), (
                    f"{name} technique not ATT&CK format: {t}"
                )


class TestAnalyticsRulesContent:
    def test_entity_mappings_when_present(self):
        for name, rule in _load_rules():
            mappings = rule.get("entityMappings", [])
            for m in mappings:
                assert "entityType" in m, f"{name} entity mapping missing entityType"
                assert "fieldMappings" in m, f"{name} entity mapping missing fieldMappings"

    def test_no_duplicate_rule_ids(self):
        ids = [rule["id"] for _, rule in _load_rules()]
        assert len(ids) == len(set(ids)), "Duplicate rule IDs found"

    def test_no_duplicate_rule_names(self):
        names = [rule["name"] for _, rule in _load_rules()]
        assert len(names) == len(set(names)), "Duplicate rule names found"
