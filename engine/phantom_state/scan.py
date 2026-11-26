"""Scan orchestration: ground, slice, run the engines, merge and explain.

Every counterexample, whichever engine found it, is replayed step by step on the
full (unsliced) model before it is reported. A trace that does not replay, or
that does not end in a state violating its obligation, is never shown as a
finding: it is reported as an engine inconsistency instead.
"""

from __future__ import annotations

import hashlib
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from typing import Any

from . import __version__
from .analysis.graph import (
    alternative_routes,
    attack_graph,
    chokepoints,
    common_conditions,
    remediation_plan,
    slice_graph,
)
from .analysis.risk import score_finding
from .engines import (
    ExploreOptions,
    FuzzOptions,
    Replayer,
    SliceResult,
    SymbolicOptions,
    build_slices,
    check_slice,
    explore_slice,
    fuzz,
)
from .model.grounding import GroundModel, Limits, ground
from .model.loader import model_hash
from .model.schema import Model

ENGINES = ("explicit", "symbolic", "fuzz")
Progress = Callable[[str, float], None]


@dataclass
class ScanOptions:
    engines: tuple[str, ...] = ENGINES
    max_states: int = 200_000
    max_depth: int | None = None
    bmc_depth: int = 12
    induction_depth: int = 4
    fuzz_examples: int = 300
    fuzz_steps: int = 30
    slicing: bool = True
    seed: int = 0
    time_budget: float = 120.0
    solver_timeout_ms: int = 10_000
    graph_limit: int = 400
    limits: Limits = field(default_factory=Limits)

    def __post_init__(self) -> None:
        self.engines = tuple(dict.fromkeys(self.engines))
        bad = [e for e in self.engines if e not in ENGINES]
        if bad:
            raise ValueError(f"unknown engine '{bad[0]}' (choose from {', '.join(ENGINES)})")
        if not self.engines:
            raise ValueError("select at least one engine")

    def public(self) -> dict[str, Any]:
        d = asdict(self)
        d.pop("limits", None)
        d["engines"] = list(self.engines)
        return d


def _state_key(state: tuple[int, ...]) -> str:
    return hashlib.blake2b(repr(state).encode(), digest_size=6).hexdigest()


class _Scan:
    def __init__(self, model: Model, opts: ScanOptions, progress: Progress | None) -> None:
        self.model = model
        self.opts = opts
        self.progress = progress or (lambda stage, frac: None)
        self.started = time.perf_counter()
        self.deadline = self.started + opts.time_budget
        self.gm: GroundModel = ground(model, opts.limits)
        self.replayer = Replayer(self.gm)
        self.slices = build_slices(self.gm, enabled=opts.slicing)
        self.slice_of = {oid: sl.id for sl in self.slices for oid in sl.obligations}
        self.found: dict[int, dict[str, Any]] = {}  # obligation -> {path, engines}
        self.status: dict[int, dict[str, Any]] = {o.id: {} for o in self.gm.obligations}
        self.consistency: list[str] = []
        self.explicit: dict[int, SliceResult] = {}
        self.engine_stats: dict[str, Any] = {}
        labels: dict[str, str] = {}
        for d in model.domains.values():
            for v in d.values:
                labels.setdefault(v, d.label(v))
        self.labels = labels

    def remaining(self, share: float) -> float:
        return max(1.0, (self.deadline - time.perf_counter()) * share)

    # ----------------------------------------------------------------- recording
    def record(self, oid: int, path: list[int], engine: str) -> None:
        try:
            states = self.replayer.replay(path)
        except ValueError as exc:
            self.consistency.append(f"{engine}: trace for {self.gm.obligations[oid].key} does not replay ({exc})")
            return
        if self.replayer.holds(oid, states[-1]):
            self.consistency.append(f"{engine}: trace for {self.gm.obligations[oid].key} does not violate it")
            return
        entry = self.found.get(oid)
        if entry is None:
            self.found[oid] = {"path": path, "engines": [engine]}
            return
        if engine not in entry["engines"]:
            entry["engines"].append(engine)
        if len(path) < len(entry["path"]):
            if engine in ("explicit", "symbolic") and "explicit" in entry["engines"][:1]:
                self.consistency.append(f"{engine}: found a shorter trace than BFS for {self.gm.obligations[oid].key}")
            entry["path"] = path

    # ----------------------------------------------------------------- engines
    def run_explicit(self) -> None:
        t0 = time.perf_counter()
        total_states = total_edges = complete = 0
        deepest = 0
        for i, sl in enumerate(self.slices):
            budget = self.remaining(0.55 / max(1, len(self.slices) - i))
            res = explore_slice(
                self.gm,
                sl,
                ExploreOptions(max_states=self.opts.max_states, max_depth=self.opts.max_depth, time_budget=budget),
            )
            self.explicit[sl.id] = res
            total_states += len(res.states)
            total_edges += len(res.edges)
            complete += int(res.complete)
            deepest = max(deepest, res.max_depth)
            for oid in sl.obligations:
                if oid in res.first_violation:
                    self.status[oid]["explicit"] = ("violated", "BFS", res.depth[res.first_violation[oid]])
                    self.record(oid, res.path_to(res.first_violation[oid]), "explicit")
                elif res.complete:
                    self.status[oid]["explicit"] = ("proved", "exhaustive search", res.max_depth)
                else:
                    self.status[oid]["explicit"] = ("bounded", f"BFS stopped ({res.reason})", res.max_depth)
            self.progress("explicit", (i + 1) / len(self.slices))
        self.engine_stats["explicit"] = {
            "slices": len(self.slices),
            "states": total_states,
            "transitions": total_edges,
            "complete_slices": complete,
            "max_depth": deepest,
            "time_ms": round((time.perf_counter() - t0) * 1000),
        }

    def run_symbolic(self) -> None:
        t0 = time.perf_counter()
        counts = {"violated": 0, "proved": 0, "bounded": 0, "unknown": 0}
        for i, sl in enumerate(self.slices):
            budget = self.remaining(0.6 / max(1, len(self.slices) - i))
            opts = SymbolicOptions(
                bmc_depth=self.opts.bmc_depth,
                induction_depth=self.opts.induction_depth,
                timeout_ms=self.opts.solver_timeout_ms,
                time_budget=budget,
            )
            for r in check_slice(self.gm, sl, opts):
                counts[r.status] += 1
                method = {
                    "bmc": "bounded model checking",
                    "completeness": "BMC completeness threshold",
                    "k-induction": f"k-induction (k={r.depth})",
                }.get(r.method, r.method)
                self.status[r.obligation]["symbolic"] = (r.status, method, r.depth)
                if r.status == "violated" and r.trace is not None:
                    self.record(r.obligation, r.trace, "symbolic")
            self.progress("symbolic", (i + 1) / len(self.slices))
        self.engine_stats["symbolic"] = {
            **counts,
            "bmc_depth": self.opts.bmc_depth,
            "time_ms": round((time.perf_counter() - t0) * 1000),
        }

    def run_fuzz(self) -> None:
        t0 = time.perf_counter()
        opts = FuzzOptions(
            max_examples=self.opts.fuzz_examples,
            max_steps=self.opts.fuzz_steps,
            seed=self.opts.seed,
            time_budget=self.remaining(0.9),
        )
        findings, tried = fuzz(self.gm, opts)
        for f in findings:
            self.status[f.obligation]["fuzz"] = ("violated", "property-based testing", len(f.trace))
            self.record(f.obligation, f.trace, "fuzz")
        self.progress("fuzz", 1.0)
        self.engine_stats["fuzz"] = {
            "sequences": sum(tried.values()),
            "violations": len(findings),
            "max_steps": self.opts.fuzz_steps,
            "time_ms": round((time.perf_counter() - t0) * 1000),
        }

    # ----------------------------------------------------------------- merging
    def cross_check(self) -> None:
        for oid, st in self.status.items():
            key = self.gm.obligations[oid].key
            proved_by = [e for e, s in st.items() if s[0] == "proved"]
            if proved_by and oid in self.found:
                self.consistency.append(
                    f"{', '.join(proved_by)} proved {key} but {', '.join(self.found[oid]['engines'])} found a violation"
                )

    def obligation_verdict(self, oid: int) -> tuple[str, str]:
        st = self.status[oid]
        if oid in self.found:
            return "violated", ", ".join(self.found[oid]["engines"])
        proofs = [s for s in st.values() if s[0] == "proved"]
        if proofs:
            return "proved", proofs[0][1]
        bounded = [s for s in st.values() if s[0] == "bounded"]
        if bounded:
            depth = max(s[2] for s in bounded)
            return "bounded", f"no violation up to depth {depth}"
        if any(s[0] == "unknown" for s in st.values()):
            return "unknown", "solver timeout"
        return "bounded", "only sampled (fuzzing)"

    def build_findings(self) -> list[dict[str, Any]]:
        layout = self.gm.layout
        sensitivity = self.model.meta.get("resource_sensitivity", {})
        out = []
        for oid, entry in self.found.items():
            ob = self.gm.obligations[oid]
            inv = self.model.invariants[ob.invariant]
            path = entry["path"]
            states = self.replayer.replay(path)
            res = self.explicit.get(self.slice_of[oid])
            choke_states: set[tuple[int, ...]] = set()
            conditions: list[dict[str, Any]] = []
            alternatives: list[dict[str, Any]] = []
            if res is not None and oid in res.first_violation:
                graph = slice_graph(res)
                choke_states = {res.states[s] for s in chokepoints(res, oid, graph)}
                conditions = common_conditions(self.gm, res, oid)
                alternatives = [
                    {"assumes_fixed": r["assumes_fixed"], "steps": r["steps"]}
                    for r in alternative_routes(self.gm, res, oid, res.path_to(res.first_violation[oid]))
                ]
            steps = []
            for i, aid in enumerate(path):
                a = self.gm.actions[aid]
                after = states[i + 1]
                proj = res.slice.project(after) if res is not None else None
                steps.append(
                    {
                        "step": i + 1,
                        "action": a.label,
                        "rule": a.rule,
                        "params": {k: self.labels.get(v, v) for k, v in a.binding},
                        "actor": self.labels.get(a.actor, a.actor) if a.actor else None,
                        "description": a.description,
                        "changes": layout.diff(states[i], after),
                        "state_key": _state_key(after),
                        "chokepoint": proj in choke_states if proj is not None else False,
                    }
                )
            binding = {k: v for k, v in ob.binding}
            binding_labels = {k: self.labels.get(v, v) for k, v in binding.items()}
            title = inv.title or f"{inv.name} is violated"
            for k, v in binding_labels.items():
                title = title.replace("{" + k + "}", v)
            relevant = sorted(
                set(ob.reads)
                | {c for i in range(len(path)) for c, (x, y) in enumerate(zip(states[i], states[i + 1], strict=True)) if x != y}
            )
            final = {layout.slots[s].name: layout.slots[s].decode(states[-1][s]) for s in relevant}
            hints = list(dict.fromkeys(self.gm.actions[a].hint for a in path if self.gm.actions[a].hint))
            out.append(
                {
                    "invariant": inv.name,
                    "obligation": ob.key,
                    "title": title,
                    "description": inv.description,
                    "severity": inv.severity,
                    "category": inv.category,
                    "binding": binding_labels,
                    "binding_ids": binding,
                    "engines": entry["engines"],
                    "depth": len(path),
                    "trace": steps,
                    "final_state": final,
                    "conditions": conditions,
                    "chokepoints": [s["step"] for s in steps if s["chokepoint"]],
                    "alternatives": alternatives,
                    "risk": score_finding(inv.severity, steps, binding, sensitivity),
                    "recommendation": inv.recommendation,
                    "hints": hints,
                }
            )
        out.sort(key=lambda f: (-f["risk"]["score"], f["depth"], f["obligation"]))
        same_trace: dict[tuple[str, ...], list[str]] = {}
        for i, f in enumerate(out, 1):
            f["id"] = f"PS-{i:03d}"
            same_trace.setdefault(tuple(s["action"] for s in f["trace"]), []).append(f["id"])
        for f in out:
            f["related"] = [x for x in same_trace[tuple(s["action"] for s in f["trace"])] if x != f["id"]]
        return out

    def verdicts(self) -> list[dict[str, Any]]:
        out = []
        for name, inv in self.model.invariants.items():
            obs = self.gm.by_invariant[name]
            counts = {"violated": 0, "proved": 0, "bounded": 0, "unknown": 0}
            methods: dict[str, int] = {}
            for oid in obs:
                status, method = self.obligation_verdict(oid)
                counts[status] += 1
                methods[method] = methods.get(method, 0) + 1
            counts["proved"] += self.gm.trivial.get(name, 0)
            if self.gm.trivial.get(name):
                methods["holds by construction"] = self.gm.trivial[name]
            total = len(obs) + self.gm.trivial.get(name, 0)
            if counts["violated"]:
                status = "violated"
            elif counts["proved"] == total:
                status = "proved"
            elif counts["unknown"] and not counts["bounded"]:
                status = "unknown"
            else:
                status = "bounded"
            out.append(
                {
                    "invariant": name,
                    "status": status,
                    "severity": inv.severity,
                    "category": inv.category,
                    "description": inv.description,
                    "expression": inv.source,
                    "kind": inv.kind,
                    "obligations": {"total": total, **counts},
                    "methods": methods,
                }
            )
        return out

    # ----------------------------------------------------------------- run
    def run(self) -> dict[str, Any]:
        self.progress("grounding", 1.0)
        if "explicit" in self.opts.engines:
            self.run_explicit()
        if "symbolic" in self.opts.engines:
            self.run_symbolic()
        if "fuzz" in self.opts.engines:
            self.run_fuzz()
        self.cross_check()
        findings = self.build_findings()
        verdicts = self.verdicts()
        if self.explicit:
            plan = remediation_plan(self.gm, list(self.explicit.values()))
        else:
            plan = {"status": "needs-explicit-engine", "rules": [], "iterations": 0, "unfixable": []}
        gm = self.gm
        biggest = max((len(s.slots) for s in self.slices), default=0)
        explored = self.engine_stats.get("explicit", {}).get("states")
        stats = {
            "domains": len(self.model.domains),
            "variables": len(self.model.variables),
            "slots": len(gm.layout.slots),
            "rules": len(self.model.actions),
            "ground_actions": len(gm.actions),
            "invariants": len(self.model.invariants),
            "obligations": len(gm.obligations) + sum(gm.trivial.values()),
            "state_space_log10": round(gm.state_space_log10(), 2),
            "slices": len(self.slices),
            "largest_slice_slots": biggest,
            "explored_states": explored,
        }
        if "summary" in self.model.meta:
            stats["security"] = self.model.meta["summary"]
        rules = []
        for name, a in self.model.actions.items():
            rules.append(
                {
                    "name": name,
                    "params": [{"name": p, "domain": d} for p, d in a.params],
                    "guard": a.guard_source,
                    "effect": a.effect_source,
                    "description": a.description,
                    "essential": a.essential,
                    "hint": a.hint,
                    "meta": self.model.meta.get("rules", {}).get(name, {}),
                }
            )
        lines = self.model.meta.get("lines", {})
        sec_line = lines.get("security")
        rules_meta = self.model.meta.get("rules", {})
        locations = {
            "invariants": {n: lines.get(f"invariants.{n}", sec_line) for n in self.model.invariants},
            "rules": {
                n: lines.get(f"actions.{n}")
                or lines.get(f"security.endpoints.{rules_meta.get(n, {}).get('endpoint')}")
                or lines.get("security.lifecycle", sec_line)
                for n in self.model.actions
            },
        }
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in findings:
            counts[f["risk"]["label"]] += 1
        return {
            "tool": {"name": "phantom-state", "version": __version__},
            "model": {
                "name": self.model.name,
                "description": self.model.description,
                "hash": model_hash(self.model),
                "stats": stats,
                "rules": rules,
                "locations": locations,
            },
            "options": self.opts.public(),
            "engines": self.engine_stats,
            "summary": {
                "findings": len(findings),
                "by_risk": counts,
                "violated_invariants": sum(1 for v in verdicts if v["status"] == "violated"),
                "proved_invariants": sum(1 for v in verdicts if v["status"] == "proved"),
                "max_risk": max((f["risk"]["score"] for f in findings), default=0.0),
            },
            "verdicts": verdicts,
            "findings": findings,
            "remediation": plan,
            "graph": attack_graph(findings, self.opts.graph_limit),
            "consistency": self.consistency,
            "duration_ms": round((time.perf_counter() - self.started) * 1000),
        }


def run_scan(model: Model, options: ScanOptions | None = None, progress: Progress | None = None) -> dict[str, Any]:
    """Scan ``model`` and return a JSON-serialisable report."""
    return _Scan(model, options or ScanOptions(), progress).run()
