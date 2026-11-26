"""Explicit-state exploration: breadth-first search over the state graph.

BFS visits states in order of distance from the initial state, so the first
time an obligation is seen violated we already hold a *shortest* path to it.
When a slice is explored to exhaustion without violations, the obligations of
that slice are *proved* for every reachable state — not just sampled.
"""

from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass, field

from ..model.grounding import GroundModel
from .compiled import CompiledAction, compile_action, compile_expr
from .slicing import Slice


@dataclass
class ExploreOptions:
    max_states: int = 200_000
    max_depth: int | None = None
    expand_violations: bool = True  # required for sound verdicts when several obligations share a slice
    time_budget: float | None = 60.0
    keep_edges: bool = True


@dataclass
class SliceResult:
    slice: Slice
    states: list[tuple[int, ...]]
    parent: list[tuple[int, int]]  # (parent state, ground action id); (-1, -1) for the root
    depth: list[int]
    edges: list[tuple[int, int, int]]  # (src, dst, ground action id)
    first_violation: dict[int, int]  # obligation -> first (shallowest) violating state
    violation_count: dict[int, int]
    violating: dict[int, list[int]]  # state -> obligations it violates
    complete: bool
    reason: str
    max_depth: int
    elapsed: float = 0.0
    action_ids: list[int] = field(default_factory=list)

    def path_to(self, sid: int) -> list[int]:
        """Ground action ids leading from the initial state to ``sid``."""
        path: list[int] = []
        while sid > 0:
            pid, aid = self.parent[sid]
            path.append(aid)
            sid = pid
        path.reverse()
        return path


def explore_slice(gm: GroundModel, sl: Slice, opts: ExploreOptions) -> SliceResult:
    started = time.perf_counter()
    actions: list[CompiledAction] = [compile_action(gm.actions[a], sl.slot_map, sl.keep) for a in sl.actions]
    checks = [(oid, compile_expr(gm.obligations[oid].holds, sl.slot_map)) for oid in sl.obligations]

    init = sl.project(gm.layout.init)
    states = [init]
    index = {init: 0}
    parent = [(-1, -1)]
    depth = [0]
    edges: list[tuple[int, int, int]] = []
    first: dict[int, int] = {}
    count: dict[int, int] = {}
    violating: dict[int, list[int]] = {}

    def check(sid: int, s: tuple[int, ...]) -> bool:
        bad = [oid for oid, f in checks if not f(s)]
        if not bad:
            return False
        violating[sid] = bad
        for oid in bad:
            count[oid] = count.get(oid, 0) + 1
            first.setdefault(oid, sid)
        return True

    queue: deque[int] = deque()
    if not check(0, init) or opts.expand_violations:
        queue.append(0)
    complete, reason = True, "exhausted"
    deepest = 0
    budget_end = None if opts.time_budget is None else started + opts.time_budget
    tick = 0
    while queue:
        sid = queue.popleft()
        s = states[sid]
        d = depth[sid]
        if opts.max_depth is not None and d >= opts.max_depth:
            if any(a.guard(s) and a.apply(s) != s for a in actions):
                complete, reason = False, "max_depth"
            continue
        tick += 1
        if budget_end is not None and tick % 512 == 0 and time.perf_counter() > budget_end:
            complete, reason = False, "time_budget"
            break
        stop = False
        for a in actions:
            if not a.guard(s):
                continue
            ns = a.apply(s)
            if ns == s:
                continue
            nid = index.get(ns)
            if nid is None:
                if len(states) >= opts.max_states:
                    complete, reason, stop = False, "max_states", True
                    break
                nid = len(states)
                states.append(ns)
                index[ns] = nid
                parent.append((sid, a.action.id))
                depth.append(d + 1)
                deepest = max(deepest, d + 1)
                if not check(nid, ns) or opts.expand_violations:
                    queue.append(nid)
            if opts.keep_edges:
                edges.append((sid, nid, a.action.id))
        if stop:
            break
    return SliceResult(
        slice=sl,
        states=states,
        parent=parent,
        depth=depth,
        edges=edges,
        first_violation=first,
        violation_count=count,
        violating=violating,
        complete=complete,
        reason=reason,
        max_depth=deepest,
        elapsed=time.perf_counter() - started,
        action_ids=list(sl.actions),
    )


class Replayer:
    """Replays action sequences on the full (unsliced) model."""

    def __init__(self, gm: GroundModel) -> None:
        self.gm = gm
        self._cache: dict[int, CompiledAction] = {}
        self._obs: dict[int, object] = {}

    def action(self, aid: int) -> CompiledAction:
        ca = self._cache.get(aid)
        if ca is None:
            ca = compile_action(self.gm.actions[aid])
            self._cache[aid] = ca
        return ca

    def holds(self, oid: int, state: tuple[int, ...]) -> bool:
        f = self._obs.get(oid)
        if f is None:
            f = compile_expr(self.gm.obligations[oid].holds)
            self._obs[oid] = f
        return bool(f(state))  # type: ignore[operator]

    def replay(self, action_ids: list[int]) -> list[tuple[int, ...]]:
        """Return the visited states; raises ValueError if a step is not enabled."""
        s = self.gm.layout.init
        out = [s]
        for i, aid in enumerate(action_ids):
            ca = self.action(aid)
            if not ca.guard(s):
                raise ValueError(f"step {i + 1} ({ca.action.label}) is not enabled")
            s = ca.apply(s)
            out.append(s)
        return out
