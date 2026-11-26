"""Runtime configuration, read from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


@dataclass(frozen=True)
class Settings:
    database_url: str = field(default_factory=lambda: os.environ.get("PHANTOM_DATABASE_URL", "sqlite:///./phantom.db"))
    api_key: str = field(default_factory=lambda: os.environ.get("PHANTOM_API_KEY", ""))
    cors_origins: tuple[str, ...] = field(
        default_factory=lambda: tuple(
            o.strip()
            for o in os.environ.get("PHANTOM_CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",")
            if o.strip()
        )
    )
    max_concurrent_scans: int = field(default_factory=lambda: _int("PHANTOM_MAX_CONCURRENT_SCANS", 2))
    max_states_cap: int = field(default_factory=lambda: _int("PHANTOM_MAX_STATES_CAP", 1_000_000))
    time_budget_cap: int = field(default_factory=lambda: _int("PHANTOM_TIME_BUDGET_CAP", 300))
    static_dir: str = field(default_factory=lambda: os.environ.get("PHANTOM_STATIC_DIR", ""))


def get_settings() -> Settings:
    return Settings()
