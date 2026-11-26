"""Compile ground expressions into Python closures for fast evaluation.

States are tuples of ints (booleans stored as 0/1, enum values as indices). A
``slot_map`` lets the same expression run against a *projected* state that only
contains the slots of one slice.
"""

from __future__ import annotations

import operator
from collections.abc import Callable
from dataclasses import dataclass

from ..model.grounding import (
    G,
    GAnd,
    GArith,
    GCmp,
    GConst,
    GIte,
    GNot,
    GOr,
    GroundAction,
    GVar,
)

Fn = Callable[[tuple[int, ...]], int]

_OPS = {
    "==": operator.eq,
    "!=": operator.ne,
    "<": operator.lt,
    "<=": operator.le,
    ">": operator.gt,
    ">=": operator.ge,
    "+": operator.add,
    "-": operator.sub,
    "*": operator.mul,
}


def compile_expr(g: G, slot_map: dict[int, int] | None = None) -> Fn:  # noqa: C901
    def pos(slot: int) -> int:
        return slot if slot_map is None else slot_map[slot]

    if isinstance(g, GConst):
        v = g.value
        return lambda s: v
    if isinstance(g, GVar):
        p = pos(g.slot)
        return lambda s: s[p]
    if isinstance(g, GNot):
        a = compile_expr(g.arg, slot_map)
        return lambda s: not a(s)
    if isinstance(g, GAnd):
        fs = tuple(compile_expr(i, slot_map) for i in g.items)
        if len(fs) == 2:
            f0, f1 = fs
            return lambda s: f0(s) and f1(s)

        def _and(s: tuple[int, ...]) -> int:
            for f in fs:
                if not f(s):
                    return 0
            return 1

        return _and
    if isinstance(g, GOr):
        fs = tuple(compile_expr(i, slot_map) for i in g.items)
        if len(fs) == 2:
            f0, f1 = fs
            return lambda s: f0(s) or f1(s)

        def _or(s: tuple[int, ...]) -> int:
            for f in fs:
                if f(s):
                    return 1
            return 0

        return _or
    if isinstance(g, (GCmp, GArith)):
        op = _OPS[g.op]
        # specialise the very common "slot == constant" shape
        if isinstance(g.a, GVar) and isinstance(g.b, GConst):
            p, c = pos(g.a.slot), g.b.value
            if g.op == "==":
                return lambda s: s[p] == c
            if g.op == "!=":
                return lambda s: s[p] != c
            return lambda s: op(s[p], c)
        a, b = compile_expr(g.a, slot_map), compile_expr(g.b, slot_map)
        return lambda s: op(a(s), b(s))
    if isinstance(g, GIte):
        fc, ft, fo = (compile_expr(x, slot_map) for x in (g.cond, g.then, g.other))
        return lambda s: ft(s) if fc(s) else fo(s)
    raise TypeError(f"cannot compile {type(g).__name__}")


@dataclass
class CompiledAction:
    action: GroundAction
    guard: Fn
    updates: tuple[tuple[int, Fn | None, Fn], ...]

    def apply(self, s: tuple[int, ...]) -> tuple[int, ...]:
        # evaluate everything in the pre-state, then write in order (last one wins)
        writes = [(p, int(v(s))) for p, c, v in self.updates if c is None or c(s)]
        if not writes:
            return s
        new = list(s)
        for p, v in writes:
            new[p] = v
        return tuple(new)


def compile_action(a: GroundAction, slot_map: dict[int, int] | None = None, keep: frozenset[int] | None = None) -> CompiledAction:
    """Compile ``a``; with ``keep`` only updates to those slots are retained."""
    ups = []
    for u in a.updates:
        if keep is not None and u.slot not in keep:
            continue
        target = u.slot if slot_map is None else slot_map[u.slot]
        cond = None if u.cond is None else compile_expr(u.cond, slot_map)
        ups.append((target, cond, compile_expr(u.value, slot_map)))
    return CompiledAction(a, compile_expr(a.guard, slot_map), tuple(ups))
