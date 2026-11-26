"""Property-based tests of the engines themselves.

Hypothesis generates random small models. For each one we check that:

* BFS with and without cone-of-influence slicing finds exactly the same
  violated obligations, at the same (shortest) depth;
* Z3 bounded model checking agrees with BFS on every obligation and depth;
* every counterexample replays on the full model and ends in a bad state;
* the fuzzer never reports a violation BFS did not find.
"""

from __future__ import annotations

from typing import Any

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from phantom_state.engines import (
    ExploreOptions,
    FuzzOptions,
    Replayer,
    SymbolicOptions,
    build_slices,
    check_slice,
    explore_slice,
    fuzz,
)
from phantom_state.model import build_model, ground

ATOMS = [
    "b[x]",
    "not b[x]",
    "c[x]",
    "not c[x]",
    "m == s0",
    "m == s1",
    "m != s2",
    "n < 2",
    "n == 0",
    "n >= 1",
    "flag",
    "not flag",
    "b[x] == c[x]",
    "exists y in D: b[y]",
]
EFFECTS = [
    "b[x] := true",
    "b[x] := false",
    "b[x] := not b[x]",
    "c[x] := b[x]",
    "m := s0",
    "m := s1",
    "m := s2",
    "n := n + 1",
    "n := n - 1",
    "n := 0",
    "flag := true",
    "flag := not flag",
    "if b[x] { c[x] := true }",
    "forall y in D { c[y] := false }",
]


@st.composite
def models(draw: st.DrawFn) -> dict[str, Any]:
    size = draw(st.integers(1, 3))
    values = ["a", "b2", "c3"][:size]

    def cond() -> str:
        parts = draw(st.lists(st.sampled_from(ATOMS), min_size=1, max_size=3))
        joins = [draw(st.sampled_from(["and", "or"])) for _ in parts[1:]]
        text = parts[0]
        for j, p in zip(joins, parts[1:], strict=True):
            text = f"({text}) {j} ({p})"
        return text

    actions = {}
    for i in range(draw(st.integers(1, 4))):
        actions[f"act{i}"] = {
            "params": {"x": "D"},
            "guard": cond() if draw(st.booleans()) else None,
            "effect": "\n".join(draw(st.lists(st.sampled_from(EFFECTS), min_size=1, max_size=3))),
        }
    invariants = {}
    for i in range(draw(st.integers(1, 2))):
        invariants[f"inv{i}"] = {"always": f"forall x in D: {cond()}"}
    return {
        "name": "random",
        "domains": {"D": values, "S": ["s0", "s1", "s2"]},
        "variables": {
            "b": {"type": "bool", "index": ["D"]},
            "c": {"type": "bool", "index": ["D"]},
            "m": {"type": "S"},
            "n": {"type": "int[0..2]"},
            "flag": "bool",
        },
        "actions": actions,
        "invariants": invariants,
    }


@settings(max_examples=70, deadline=None, suppress_health_check=list(HealthCheck))
@given(models())
def test_engines_agree_on_random_models(data: dict[str, Any]) -> None:
    gm = ground(build_model(data))
    opts = ExploreOptions(max_states=50_000, time_budget=None)
    (whole,) = build_slices(gm, enabled=False)
    full = explore_slice(gm, whole, opts)
    assert full.complete
    truth = {oid: full.depth[sid] for oid, sid in full.first_violation.items()}

    sliced: dict[int, int] = {}
    for sl in build_slices(gm):
        r = explore_slice(gm, sl, opts)
        assert r.complete
        sliced.update({oid: r.depth[sid] for oid, sid in r.first_violation.items()})
    assert sliced == truth

    rep = Replayer(gm)
    for oid, sid in full.first_violation.items():
        states = rep.replay(full.path_to(sid))
        assert not rep.holds(oid, states[-1])

    depth = full.max_depth + 1
    for sl in build_slices(gm):
        for res in check_slice(gm, sl, SymbolicOptions(bmc_depth=depth, induction_depth=2, timeout_ms=30_000, time_budget=None)):
            if res.obligation in truth:
                assert res.status == "violated", (res, truth)
                assert res.depth == truth[res.obligation]
                states = rep.replay(res.trace or [])
                assert not rep.holds(res.obligation, states[-1])
            else:
                # never a false alarm; a proof may need a longer bound than BFS depth
                assert res.status in ("proved", "bounded"), res

    found, _ = fuzz(gm, FuzzOptions(max_examples=30, max_steps=12, seed=0, time_budget=None))
    for f in found:
        assert f.obligation in truth
        assert len(f.trace) >= truth[f.obligation]
