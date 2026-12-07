from datetime import date
from pathlib import Path

import pytest

from vulnops_agent.llm import MockProvider
from vulnops_agent.triage import run_triage

ROOT = Path(__file__).resolve().parents[1]
SCANS = ROOT / "samples" / "scans"


@pytest.fixture(scope="session")
def root() -> Path:
    return ROOT


@pytest.fixture(scope="session")
def result():
    files = sorted(SCANS.iterdir())
    return run_triage(files, ROOT / "samples/assets.toml", ROOT / "data", MockProvider(), date(2026, 12, 7))
