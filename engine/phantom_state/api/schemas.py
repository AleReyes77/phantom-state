"""Request bodies of the REST API (responses are plain JSON documents)."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

MAX_SOURCE = 1_000_000

Engine = Literal["explicit", "symbolic", "fuzz"]
DEFAULT_ENGINES: list[Engine] = ["explicit", "symbolic", "fuzz"]


class SourceIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source: str = Field(min_length=1, max_length=MAX_SOURCE)


class ModelIn(SourceIn):
    name: str | None = Field(default=None, max_length=200)


class ScanOptionsIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    engines: list[Engine] = Field(default_factory=lambda: list(DEFAULT_ENGINES), min_length=1)
    max_states: int = Field(default=200_000, ge=1)
    max_depth: int | None = Field(default=None, ge=1, le=10_000)
    bmc_depth: int = Field(default=12, ge=0, le=60)
    induction_depth: int = Field(default=4, ge=0, le=12)
    fuzz_examples: int = Field(default=300, ge=1, le=20_000)
    fuzz_steps: int = Field(default=30, ge=1, le=500)
    slicing: bool = True
    seed: int = 0
    time_budget: float = Field(default=120.0, gt=0)


class ScanIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    model_id: str | None = Field(default=None, max_length=36)
    source: str | None = Field(default=None, max_length=MAX_SOURCE)
    name: str | None = Field(default=None, max_length=200)
    options: ScanOptionsIn = Field(default_factory=ScanOptionsIn)

    @model_validator(mode="after")
    def _one_source(self) -> ScanIn:
        if (self.model_id is None) == (self.source is None):
            raise ValueError("give exactly one of 'model_id' or 'source'")
        return self


class MonitorIn(SourceIn):
    events: list[dict[str, Any]] | None = Field(default=None, max_length=100_000)
    log: str | None = Field(default=None, max_length=10_000_000)
    strict: bool = False

    @model_validator(mode="after")
    def _one_input(self) -> MonitorIn:
        if (self.events is None) == (self.log is None):
            raise ValueError("give exactly one of 'events' or 'log'")
        return self


class DiffIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    old_source: str = Field(min_length=1, max_length=MAX_SOURCE)
    new_source: str = Field(min_length=1, max_length=MAX_SOURCE)
    options: ScanOptionsIn = Field(default_factory=lambda: ScanOptionsIn(engines=["explicit"]))
