"""Property-based exploration with Hypothesis.

Exhaustive search can run out of budget on very large models. This engine
samples long random *sequences of actions* over the full (unsliced) model and
checks every invariant after every step, the way property-based testing checks
a property on random inputs. When a sequence breaks an invariant, Hypothesis
*shrinks* it: it keeps deleting and simplifying steps while the failure still
reproduces, so what is reported is a minimal, readable attack sequence.

Each choice in the generated list is an integer; at every step it selects the
first enabled action at or after ``choice % n`` (cyclically). Shrinking towards
zero therefore also simplifies *which* actions are chosen.
"""

from __future__ import annotations

import random
import time
from dataclasses import dataclass

from hypothesis import HealthCheck, Phase, find, settings
from hypothesis import strategies as st
from hypothesis.errors import NoSuchExample, Unsatisfiable

from ..model.grounding import GroundModel
from .compiled import compile_action, compile_expr


@dataclass
class FuzzOptions:
    max_examples: int = 300
    max_steps: int = 30
    seed: int = 0
    time_budget: float | None = 30.0


@dataclass
class FuzzFinding:
    invariant: str
    obligation: int
    trace: list[int]
    examples_tried: int


class _Runner:
    def __init__(self, gm: GroundModel) -> None:
        self.gm = gm
        self.actions = [compile_action(a) for a in gm.actions]
        self.n = len(self.actions)
        self.checks = {o.id: compile_expr(o.holds) for o in gm.obligations}

    def run(self, choices: list[int], obligations: list[int]) -> tuple[list[int], int | None]:
        """Replay ``choices``; return (actions taken, first violated obligation or None)."""
        s = self.gm.layout.init
        taken: list[int] = []
        for oid in obligations:
            if not self.checks[oid](s):
                return taken, oid
        if self.n == 0:
            return taken, None
        for c in choices:
            start = c % self.n
            for k in range(self.n):
                a = self.actions[(start + k) % self.n]
                if a.guard(s):
                    break
            else:
                return taken, None  # deadlock: nothing is enabled
            s = a.apply(s)
            taken.append(a.action.id)
            for oid in obligations:
                if not self.checks[oid](s):
                    return taken, oid
        return taken, None


def fuzz(gm: GroundModel, opts: FuzzOptions, invariants: list[str] | None = None) -> tuple[list[FuzzFinding], dict[str, int]]:
    runner = _Runner(gm)
    names = invariants if invariants is not None else list(gm.by_invariant)
    findings: list[FuzzFinding] = []
    tried: dict[str, int] = {}
    deadline = None if opts.time_budget is None else time.perf_counter() + opts.time_budget
    for name in names:
        obligations = gm.by_invariant.get(name, [])
        if not obligations:
            continue
        if deadline is not None and time.perf_counter() > deadline:
            break
        calls = 0

        def violated(choices: list[int], _obs: list[int] = obligations) -> bool:
            nonlocal calls
            calls += 1
            if deadline is not None and time.perf_counter() > deadline + 5:
                return False
            return runner.run(choices, _obs)[1] is not None

        strategy = st.lists(st.integers(min_value=0, max_value=max(runner.n * 4, 1)), max_size=opts.max_steps)
        conf = settings(
            max_examples=opts.max_examples,
            database=None,
            deadline=None,
            phases=[Phase.generate, Phase.shrink],
            suppress_health_check=list(HealthCheck),
        )
        try:
            minimal = find(strategy, violated, settings=conf, random=random.Random(f"{opts.seed}:{name}"))  # noqa: S311 - reproducible fuzzing, not crypto
        except (NoSuchExample, Unsatisfiable):
            tried[name] = calls
            continue
        taken, oid = runner.run(minimal, obligations)
        tried[name] = calls
        if oid is not None:
            findings.append(FuzzFinding(name, oid, taken, calls))
    return findings, tried
