"""Shared fixtures for sentinel-defender-lab tests."""

from __future__ import annotations

import glob
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture()
def analytics_rules():
    rules = []
    for path in sorted(glob.glob(str(REPO_ROOT / "analytics-rules" / "*.yaml"))):
        with open(path) as f:
            rules.append((Path(path).name, yaml.safe_load(f)))
    return rules


@pytest.fixture()
def hunting_queries():
    queries = []
    for path in sorted(glob.glob(str(REPO_ROOT / "hunting" / "*.yaml"))):
        with open(path) as f:
            queries.append((Path(path).name, yaml.safe_load(f)))
    return queries
