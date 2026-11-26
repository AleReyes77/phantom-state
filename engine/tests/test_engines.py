"""Explicit BFS, Z3 (BMC, completeness, k-induction), fuzzing and slicing."""

from __future__ import annotations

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
from phantom_state.model import ground, load_model

COUNTER = """
name: counter
variables:
  n: { type: "int[0..5]" }
  armed: bool
actions:
  inc: { guard: "n < 5", effect: "n := n + 1" }
  arm: { guard: "n == 3", effect: "armed := true" }
  reset: { effect: "n := 0" }
invariants:
  never_armed_at_five: { never: "armed and n == 5" }
  small: "n <= 5"
"""

LOCK = """
name: lock
variables:
  locked: { type: bool, default: true }
  attempts: { type: "int[0..3]" }
actions:
  fail: { guard: "locked and attempts < 3", effect: "attempts := attempts + 1" }
  unlock_ok: { guard: "locked and attempts < 3", effect: "locked := false\\nattempts := 0" }
  relock: { guard: "not locked", effect: "locked := true" }
invariants:
  attempts_bounded: "attempts <= 3"
  unlocked_means_reset: "not locked => attempts == 0"
"""


def one_slice(text: str):  # type: ignore[no-untyped-def]
    gm = ground(load_model(text))
    (sl,) = build_slices(gm, enabled=False)
    return gm, sl


def test_bfs_finds_shortest_violation_and_replays() -> None:
    gm, sl = one_slice(COUNTER)
    res = explore_slice(gm, sl, ExploreOptions())
    assert res.complete
    oid = gm.by_invariant["never_armed_at_five"][0]
    path = res.path_to(res.first_violation[oid])
    assert [gm.actions[a].rule for a in path] == ["inc", "inc", "inc", "arm", "inc", "inc"]
    states = Replayer(gm).replay(path)
    assert not Replayer(gm).holds(oid, states[-1])
    assert gm.by_invariant["small"][0] not in res.first_violation  # holds in every reachable state


def test_bfs_budget_and_depth_limits() -> None:
    gm, sl = one_slice(COUNTER)
    res = explore_slice(gm, sl, ExploreOptions(max_states=3))
    assert not res.complete and res.reason == "max_states"
    res = explore_slice(gm, sl, ExploreOptions(max_depth=2))
    assert not res.complete and res.reason == "max_depth"


def test_symbolic_bmc_matches_bfs_depth() -> None:
    gm, sl = one_slice(COUNTER)
    results = {gm.obligations[x.obligation].invariant: x for x in check_slice(gm, sl, SymbolicOptions(bmc_depth=10))}
    r = results["never_armed_at_five"]
    assert r.status == "violated" and r.depth == 6
    assert results["small"].status == "proved"
    states = Replayer(gm).replay(r.trace or [])
    assert not Replayer(gm).holds(r.obligation, states[-1])


def test_symbolic_proves_with_completeness_or_induction() -> None:
    gm, sl = one_slice(LOCK)
    results = {gm.obligations[r.obligation].invariant: r for r in check_slice(gm, sl, SymbolicOptions(bmc_depth=8))}
    assert results["unlocked_means_reset"].status == "proved"
    assert results["unlocked_means_reset"].method in ("completeness", "k-induction")


def test_k_induction_proves_beyond_the_bound() -> None:
    gm, sl = one_slice(LOCK)
    res = check_slice(gm, sl, SymbolicOptions(bmc_depth=1, induction_depth=3))
    statuses = {gm.obligations[r.obligation].invariant: (r.status, r.method) for r in res}
    assert statuses["unlocked_means_reset"] == ("proved", "k-induction")


def test_fuzz_finds_and_shrinks() -> None:
    gm = ground(load_model(COUNTER))
    findings, tried = fuzz(gm, FuzzOptions(max_examples=400, max_steps=40, seed=1))
    (f,) = findings
    assert f.invariant == "never_armed_at_five"
    assert len(f.trace) <= 8  # shrunk to (nearly) the minimal 6 steps
    assert tried["never_armed_at_five"] > 0


def test_slicing_separates_independent_obligations() -> None:
    text = """
name: independent
domains: { U: [a, b, c] }
variables:
  x: { type: bool, index: [U] }
  y: { type: bool, index: [U] }
actions:
  setx: { params: {u: U}, effect: "x[u] := true" }
  sety: { params: {u: U}, guard: "x[u]", effect: "y[u] := true" }
invariants:
  no_y: "forall u in U: not y[u]"
"""
    gm = ground(load_model(text))
    slices = build_slices(gm)
    assert len(slices) == 3 and all(len(s.slots) == 2 for s in slices)
    whole = build_slices(gm, enabled=False)[0]
    big = explore_slice(gm, whole, ExploreOptions())
    small = [explore_slice(gm, s, ExploreOptions()) for s in slices]
    assert sum(len(r.states) for r in small) < len(big.states)
    assert {o for r in small for o in r.first_violation} == set(big.first_violation)
