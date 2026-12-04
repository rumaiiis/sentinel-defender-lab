"""Tests for infrastructure templates."""

from __future__ import annotations

import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
INFRA_DIR = REPO_ROOT / "infra"


class TestBicepTemplate:
    def test_main_bicep_exists(self):
        assert (INFRA_DIR / "main.bicep").is_file()

    def test_bicep_has_parameters(self):
        text = (INFRA_DIR / "main.bicep").read_text()
        assert "param workspaceName" in text
        assert "param location" in text

    def test_bicep_has_resource_definitions(self):
        text = (INFRA_DIR / "main.bicep").read_text()
        assert "resource " in text
        assert "Microsoft.OperationalInsights" in text


class TestParametersFile:
    def test_parameters_json_exists(self):
        assert (INFRA_DIR / "main.parameters.json").is_file()

    def test_parameters_valid_json(self):
        with open(INFRA_DIR / "main.parameters.json") as f:
            data = json.load(f)
        assert "$schema" in data
        assert "parameters" in data

    def test_workspace_name_parameter(self):
        with open(INFRA_DIR / "main.parameters.json") as f:
            data = json.load(f)
        assert "workspaceName" in data["parameters"]


class TestDeployScript:
    def test_deploy_script_exists(self):
        assert (INFRA_DIR / "deploy.sh").is_file()

    def test_deploy_script_references_bicep(self):
        text = (INFRA_DIR / "deploy.sh").read_text()
        assert "main.bicep" in text
