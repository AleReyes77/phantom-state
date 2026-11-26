"""Symbolic model checking with the Z3 SMT solver.

Three techniques, applied per slice:

1. **Bounded model checking (BMC).** The transition relation is unrolled ``k``
   times and Z3 is asked whether some path of length ``k`` from the initial
   state violates an obligation. ``k`` grows from 0, so the first answer is a
   shortest counterexample.
2. **Completeness threshold.** After each depth we ask whether a *simple* path
   (all states distinct) of length ``k`` exists. If not, every reachable state
   is reachable in fewer than ``k`` steps and the bounded result is a proof.
3. **k-induction.** For obligations still open, we try to show that ``k``
   consecutive good states can never be followed by a bad one. Together with
   the BMC base case this proves the obligation for paths of any length.
"""

from __future__ import annotations

import time
from dataclasses import dataclass

import z3

from ..model.grounding import (
    G,
    GAnd,
    GArith,
    GCmp,
    GConst,
    GIte,
    GNot,
    GOr,
    GroundModel,
    GVar,
)
from .slicing import Slice


@dataclass
class SymbolicOptions:
    bmc_depth: int = 12
    induction_depth: int = 4
    timeout_ms: int = 10_000
    time_budget: float | None = 60.0


@dataclass
class SymbolicResult:
    obligation: int
    status: str  # violated | proved | bounded | unknown
    method: str  # bmc | completeness | k-induction | -
    depth: int
    trace: list[int] | None = None


class Encoder:
    def __init__(self, gm: GroundModel, sl: Slice) -> None:
        self.gm = gm
        self.sl = sl
        self.actions = [gm.actions[a] for a in sl.actions]
        self.steps: list[dict[int, z3.ExprRef]] = []
        self.choices: list[z3.ArithRef] = []
        self.prefix = f"s{sl.id}"
        self.writers: dict[int, list[tuple[int, list]]] = {}
        for i, a in enumerate(self.actions):
            per_slot: dict[int, list] = {}
            for u in a.updates:
                if u.slot in sl.keep:
                    per_slot.setdefault(u.slot, []).append(u)
            for slot, ups in per_slot.items():
                self.writers.setdefault(slot, []).append((i, ups))

    def state(self, t: int) -> dict[int, z3.ExprRef]:
        while len(self.steps) <= t:
            k = len(self.steps)
            vs: dict[int, z3.ExprRef] = {}
            for slot in self.sl.slots:
                info = self.gm.layout.slots[slot]
                name = f"{self.prefix}_{k}_{slot}"
                vs[slot] = z3.Bool(name) if info.type.kind == "bool" else z3.Int(name)
            self.steps.append(vs)
        return self.steps[t]

    def ranges(self, t: int) -> list[z3.BoolRef]:
        out = []
        for slot, v in self.state(t).items():
            info = self.gm.layout.slots[slot]
            if info.type.kind == "enum":
                out += [v >= 0, v < len(info.domain_values)]  # type: ignore[operator]
            elif info.type.kind == "int":
                out += [v >= info.type.lo, v <= info.type.hi]  # type: ignore[operator]
        return out

    def init(self) -> list[z3.BoolRef]:
        out = []
        for slot, v in self.state(0).items():
            value = self.gm.layout.init[slot]
            out.append(v == (z3.BoolVal(bool(value)) if self.gm.layout.slots[slot].type.kind == "bool" else z3.IntVal(value)))
        return out

    def expr(self, g: G, t: int) -> z3.ExprRef:  # noqa: C901
        if isinstance(g, GConst):
            return z3.BoolVal(bool(g.value)) if g.kind == "b" else z3.IntVal(g.value)
        if isinstance(g, GVar):
            return self.state(t)[g.slot]
        if isinstance(g, GNot):
            return z3.Not(self.expr(g.arg, t))
        if isinstance(g, GAnd):
            return z3.And(*[self.expr(i, t) for i in g.items])
        if isinstance(g, GOr):
            return z3.Or(*[self.expr(i, t) for i in g.items])
        if isinstance(g, GCmp):
            a, b = self.expr(g.a, t), self.expr(g.b, t)
            return {
                "==": lambda: a == b,
                "!=": lambda: a != b,
                "<": lambda: a < b,  # type: ignore[operator]
                "<=": lambda: a <= b,  # type: ignore[operator]
                ">": lambda: a > b,  # type: ignore[operator]
                ">=": lambda: a >= b,  # type: ignore[operator]
            }[g.op]()
        if isinstance(g, GArith):
            a, b = self.expr(g.a, t), self.expr(g.b, t)
            return a + b if g.op == "+" else a - b if g.op == "-" else a * b  # type: ignore[operator]
        if isinstance(g, GIte):
            return z3.If(self.expr(g.cond, t), self.expr(g.then, t), self.expr(g.other, t))
        raise TypeError(type(g))

    def choice(self, t: int) -> z3.ArithRef:
        while len(self.choices) <= t:
            self.choices.append(z3.Int(f"{self.prefix}_act_{len(self.choices)}"))
        return self.choices[t]

    def trans(self, t: int) -> list[z3.BoolRef]:
        a = self.choice(t)
        cur, nxt = self.state(t), self.state(t + 1)
        out: list[z3.BoolRef] = [a >= 0, a < len(self.actions)]
        for i, act in enumerate(self.actions):
            out.append(z3.Implies(a == i, self.expr(act.guard, t)))
        for slot in self.sl.slots:
            chain: z3.ExprRef = cur[slot]
            for i, ups in self.writers.get(slot, ()):
                v: z3.ExprRef = cur[slot]
                for u in ups:
                    val = self.expr(u.value, t)
                    v = val if u.cond is None else z3.If(self.expr(u.cond, t), val, v)
                chain = z3.If(a == i, v, chain)
            out.append(nxt[slot] == chain)
        return out

    def distinct(self, i: int, j: int) -> z3.BoolRef:
        si, sj = self.state(i), self.state(j)
        return z3.Or(*[si[s] != sj[s] for s in self.sl.slots]) if self.sl.slots else z3.BoolVal(False)

    def trace(self, model: z3.ModelRef, k: int) -> list[int]:
        return [self.sl.actions[model.eval(self.choice(t), model_completion=True).as_long()] for t in range(k)]  # type: ignore[attr-defined]


def check_slice(gm: GroundModel, sl: Slice, opts: SymbolicOptions) -> list[SymbolicResult]:
    started = time.perf_counter()
    deadline = None if opts.time_budget is None else started + opts.time_budget
    enc = Encoder(gm, sl)
    solver = z3.Solver()
    solver.set("timeout", opts.timeout_ms)
    solver.add(*enc.init(), *enc.ranges(0))
    open_obs = list(sl.obligations)
    results: dict[int, SymbolicResult] = {}
    unknown: set[int] = set()
    reached = -1
    complete = False
    for k in range(opts.bmc_depth + 1):
        if deadline is not None and time.perf_counter() > deadline:
            break
        if k > 0:
            solver.add(*enc.trans(k - 1), *enc.ranges(k))
        reached = k
        for oid in list(open_obs):
            solver.push()
            solver.add(z3.Not(enc.expr(gm.obligations[oid].holds, k)))
            r = solver.check()
            if r == z3.sat:
                results[oid] = SymbolicResult(oid, "violated", "bmc", k, enc.trace(solver.model(), k))
                open_obs.remove(oid)
            elif r == z3.unknown:
                unknown.add(oid)
            solver.pop()
        if not open_obs:
            break
        # completeness threshold: is there a loop-free path of length k + 1?
        solver.push()
        solver.add(*enc.trans(k), *enc.ranges(k + 1))
        for i in range(k + 2):
            for j in range(i + 1, k + 2):
                solver.add(enc.distinct(i, j))
        r = solver.check()
        solver.pop()
        if r == z3.unsat:
            complete = True
            break
    for oid in open_obs:
        if complete and oid not in unknown:
            results[oid] = SymbolicResult(oid, "proved", "completeness", reached)
        else:
            results[oid] = SymbolicResult(oid, "unknown" if oid in unknown else "bounded", "bmc", reached)

    pending = [oid for oid in open_obs if results[oid].status == "bounded"]
    if pending and reached >= 0:
        _k_induction(gm, sl, opts, pending, results, min(opts.induction_depth, reached + 1), deadline)
    return [results[o] for o in sl.obligations]


def _k_induction(
    gm: GroundModel,
    sl: Slice,
    opts: SymbolicOptions,
    pending: list[int],
    results: dict[int, SymbolicResult],
    max_k: int,
    deadline: float | None,
) -> None:
    def inductive(obs: list[int], k: int) -> bool:
        enc = Encoder(gm, sl)
        enc.prefix = f"ind{sl.id}_{k}"
        s = z3.Solver()
        s.set("timeout", opts.timeout_ms)
        for t in range(k + 1):
            s.add(*enc.ranges(t))
        for t in range(k):
            s.add(*enc.trans(t))
            s.add(*[enc.expr(gm.obligations[o].holds, t) for o in obs])
        for i in range(k + 1):
            for j in range(i + 1, k + 1):
                s.add(enc.distinct(i, j))
        s.add(z3.Not(z3.And(*[enc.expr(gm.obligations[o].holds, k) for o in obs])))
        return s.check() == z3.unsat

    for k in range(1, max_k + 1):
        if deadline is not None and time.perf_counter() > deadline:
            return
        if not pending:
            return
        if inductive(pending, k):  # the conjunction is k-inductive: all of them hold
            for o in pending:
                results[o] = SymbolicResult(o, "proved", "k-induction", k)
            return
        for o in list(pending):
            if inductive([o], k):
                results[o] = SymbolicResult(o, "proved", "k-induction", k)
                pending.remove(o)
