"""Tests for Logic App playbook JSON structure."""

from __future__ import annotations

import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PLAYBOOKS_DIR = REPO_ROOT / "playbooks"


def _load_playbooks():
    playbooks = []
    for path in sorted(PLAYBOOKS_DIR.glob("*.json")):
        with open(path) as f:
            playbooks.append((path.name, json.load(f)))
    return playbooks


class TestPlaybooksExist:
    def test_playbooks_directory_has_json(self):
        files = list(PLAYBOOKS_DIR.glob("*.json"))
        assert len(files) >= 1


class TestPlaybookSchema:
    def test_arm_schema_present(self):
        for name, pb in _load_playbooks():
            assert "$schema" in pb, f"{name} missing $schema"
            assert "management.azure.com" in pb["$schema"]

    def test_has_parameters(self):
        for name, pb in _load_playbooks():
            assert "parameters" in pb, f"{name} missing parameters"

    def test_has_metadata(self):
        for name, pb in _load_playbooks():
            meta = pb.get("metadata", {})
            assert "title" in meta, f"{name} missing metadata.title"
            assert "description" in meta, f"{name} missing metadata.description"
