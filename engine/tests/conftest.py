from __future__ import annotations

from pathlib import Path

import pytest

from phantom_state import ScanOptions, load_model, run_scan

EXAMPLES = Path(__file__).resolve().parents[2] / "examples"


@pytest.fixture(scope="session")
def examples() -> Path:
    return EXAMPLES


def scan_file(name: str, **kw):  # type: ignore[no-untyped-def]
    opts = {"engines": ("explicit", "symbolic"), "time_budget": 120.0, **kw}
    return run_scan(load_model(EXAMPLES / name), ScanOptions(**opts))


def scan_text(text: str, **kw):  # type: ignore[no-untyped-def]
    opts = {"engines": ("explicit", "symbolic"), "time_budget": 60.0, **kw}
    return run_scan(load_model(text), ScanOptions(**opts))


def verdicts(report) -> dict[str, str]:  # type: ignore[no-untyped-def]
    return {v["invariant"]: v["status"] for v in report["verdicts"]}
