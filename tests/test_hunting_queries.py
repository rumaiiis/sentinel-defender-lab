"""Tests for Sentinel hunting queries YAML structure."""

from __future__ import annotations

import glob
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
HUNTING_DIR = REPO_ROOT / "hunting"

REQUIRED_FIELDS = {"id", "name", "description", "tactics", "query"}


def _load_queries():
    queries = []
    for path in sorted(glob.glob(str(HUNTING_DIR / "*.yaml"))):
        name = Path(path).name
        with open(path) as f:
            queries.append((name, yaml.safe_load(f)))
    return queries


class TestHuntingQueriesExist:
    def test_hunting_directory_not_empty(self):
        queries = list(HUNTING_DIR.glob("*.yaml"))
        assert len(queries) >= 3

    def test_all_queries_parse(self):
        for name, query in _load_queries():
            assert query is not None, f"{name} failed to parse"


class TestHuntingQueriesSchema:
    def test_required_fields_present(self):
        for name, query in _load_queries():
            for field in REQUIRED_FIELDS:
                assert field in query, f"{name} missing required field: {field}"

    def test_query_is_nonempty(self):
        for name, query in _load_queries():
            assert isinstance(query["query"], str)
            assert len(query["query"].strip()) > 10, f"{name} query too short"

    def test_techniques_format(self):
        for name, query in _load_queries():
            techniques = query.get("relevantTechniques", [])
            for t in techniques:
                assert t.startswith("T"), (
                    f"{name} technique not ATT&CK format: {t}"
                )

    def test_no_duplicate_ids(self):
        ids = [q["id"] for _, q in _load_queries()]
        assert len(ids) == len(set(ids)), "Duplicate hunting query IDs"
