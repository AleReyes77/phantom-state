"""Graph analysis of explored state spaces (NetworkX + Z3).

* **Chokepoints** — states that *every* path from the initial state to a phantom
  state goes through (dominators). They name the precondition an attack needs.
* **Common conditions** — variable values shared by all phantom states of an
  obligation that differ from the initial state.
* **Remediation plan** — the cheapest set of concrete transitions that, if they
  were rejected, cuts every path to every phantom state in the explored graphs.
  Computed as a minimum-cost hitting set (Z3 ``Optimize``) inside a counterexample-guided loop:
  solve, re-search the graph with those rules blocked, add any new path found,
  repeat until no phantom state is reachable.
* **Alternative routes** — once the flawed step of an attack is fixed, which
  other route still reaches the same phantom state.
"""

from __future__ import annotations

from collections import deque
from typing import Any

import networkx as nx
import z3

from ..engines.explicit import SliceResult
from ..model.grounding import GroundAction, GroundModel

SINK = -1


def slice_graph(res: SliceResult) -> nx.DiGraph:
    g = nx.DiGraph()
    g.add_nodes_from(range(len(res.states)))
    for src, dst, aid in res.edges:
        if not g.has_edge(src, dst):
            g.add_edge(src, dst, action=aid)
    return g


def chokepoints(res: SliceResult, oid: int, graph: nx.DiGraph | None = None) -> list[int]:
    """State ids (excluding the root) that dominate every violating state of ``oid``."""
    bad = [sid for sid, obs in res.violating.items() if oid in obs]
    if not bad:
        return []
    g = (graph or slice_graph(res)).copy()
    g.add_node(SINK)
    for sid in bad:
        g.add_edge(sid, SINK)
    idom = nx.immediate_dominators(g, 0)
    chain = []
    d = idom.get(SINK)
    while d is not None and d != 0:
        if d not in bad:
            chain.append(d)
        nxt = idom.get(d)
        if nxt == d:
            break
        d = nxt
    chain.reverse()
    return chain


def common_conditions(gm: GroundModel, res: SliceResult, oid: int) -> list[dict[str, Any]]:
    bad = [res.states[sid] for sid, obs in res.violating.items() if oid in obs]
    if not bad:
        return []
    init = res.slice.project(gm.layout.init)
    out = []
    for pos, slot in enumerate(res.slice.slots):
        values = {s[pos] for s in bad}
        if len(values) == 1:
            (v,) = values
            if v != init[pos]:
                info = gm.layout.slots[slot]
                out.append({"var": info.name, "value": info.decode(v), "ghost": info.ghost})
    return out


def _adjacency(res: SliceResult) -> dict[int, list[tuple[int, int]]]:
    adj: dict[int, list[tuple[int, int]]] = {}
    for src, dst, aid in res.edges:
        adj.setdefault(src, []).append((dst, aid))
    return adj


def _paths_with_blocked(
    gm: GroundModel, res: SliceResult, adj: dict[int, list[tuple[int, int]]], blocked: set[int]
) -> dict[int, list[int]]:
    """For each violated obligation still reachable, one shortest path (action ids).

    ``blocked`` holds ground action ids that are assumed to be impossible.
    """
    parent: dict[int, tuple[int, int]] = {0: (-1, -1)}
    queue = deque([0])
    found: dict[int, list[int]] = {}
    while queue:
        sid = queue.popleft()
        if sid in res.violating:
            for oid in res.violating[sid]:
                if oid not in found:
                    path = []
                    cur = sid
                    while cur != 0:
                        p, a = parent[cur]
                        path.append(a)
                        cur = p
                    found[oid] = list(reversed(path))
            continue
        for dst, aid in adj.get(sid, ()):
            if dst in parent or aid in blocked:
                continue
            parent[dst] = (sid, aid)
            queue.append(dst)
    return found


def instance_cost(a: GroundAction) -> float:
    """Cost of forbidding one concrete transition.

    Cutting an instance that is part of the intended use (``legitimate``) breaks
    a feature, so it is four times as expensive; transitions without a known
    weakness (no hint) are twice as expensive as ones with a recognised flaw.
    """
    c = a.cost
    if a.legitimate:
        c *= 4
    if not a.hint:
        c *= 2
    return c


def _min_hitting_set(sets: list[frozenset[int]], cost: dict[int, float]) -> set[int] | None:
    items = sorted({x for s in sets for x in s})
    if not items:
        return set()
    opt = z3.Optimize()
    pick = {x: z3.Bool(f"cut_{x}") for x in items}
    for s in sets:
        opt.add(z3.Or(*[pick[x] for x in s]))
    opt.minimize(z3.Sum(*[z3.If(pick[x], int(round(cost[x] * 100)), 0) for x in items]))
    if opt.check() != z3.sat:
        return None
    m = opt.model()
    return {x for x in items if z3.is_true(m.eval(pick[x], model_completion=True))}


def remediation_plan(gm: GroundModel, results: list[SliceResult], max_iterations: int = 60) -> dict[str, Any]:
    """Cheapest set of concrete transitions to forbid so no phantom state stays reachable.

    Counterexample-guided: solve a minimum-cost hitting set over the attack paths
    known so far, search the explored graphs again assuming those transitions are
    impossible, add any new path and repeat. When the loop ends with status
    ``complete`` the plan has been *verified* on every explored graph.
    """
    violated = [r for r in results if r.first_violation]
    if not violated:
        return {"status": "nothing-to-fix", "rules": [], "iterations": 0, "paths_considered": 0, "unfixable": []}
    adjs = {id(r): _adjacency(r) for r in violated}
    cost: dict[int, float] = {}
    constraints: list[frozenset[int]] = []
    unfixable: set[int] = set()
    blocked: set[int] = set()
    iterations = 0
    status = "complete"
    while True:
        iterations += 1
        new = False
        for r in violated:
            for oid, path in _paths_with_blocked(gm, r, adjs[id(r)], blocked).items():
                if oid in unfixable:
                    continue
                cut = frozenset(a for a in path if not gm.actions[a].essential)
                if not cut:
                    unfixable.add(oid)
                    continue
                if cut not in constraints:
                    constraints.append(cut)
                    for a in cut:
                        cost[a] = instance_cost(gm.actions[a])
                    new = True
        if not new:
            break
        if iterations >= max_iterations:
            status = "partial"
            break
        solution = _min_hitting_set(constraints, cost)
        if solution is None:
            status = "partial"
            break
        blocked = solution
    if unfixable:
        status = "partial"
    by_rule: dict[str, list[int]] = {}
    for aid in sorted(blocked):
        by_rule.setdefault(gm.actions[aid].rule, []).append(aid)
    rules_out = []
    for rule, ids in by_rule.items():
        decl = gm.model.actions[rule]
        meta = gm.model.meta.get("rules", {}).get(rule, {})
        hit = sum(1 for c in constraints if any(a in c for a in ids))
        rules_out.append(
            {
                "rule": rule,
                "hint": decl.hint or f"Strengthen the guard of '{rule}' so it rejects the instances below.",
                "instances": [
                    {"label": gm.actions[a].label, "params": gm.actions[a].params, "legitimate": gm.actions[a].legitimate}
                    for a in ids
                ],
                "breaks_intended_use": any(gm.actions[a].legitimate for a in ids),
                "paths": hit,
                "kind": meta.get("kind", "action"),
                "endpoint": meta.get("endpoint"),
                "service": meta.get("service"),
            }
        )
    rules_out.sort(key=lambda r: (-r["paths"], r["rule"]))
    return {
        "status": status,
        "rules": rules_out,
        "cut_transitions": len(blocked),
        "iterations": iterations,
        "paths_considered": len(constraints),
        "unfixable": [gm.obligations[o].key for o in sorted(unfixable)],
    }


def alternative_routes(
    gm: GroundModel, res: SliceResult, oid: int, primary: list[int], max_routes: int = 2
) -> list[dict[str, Any]]:
    """Other ways to reach the same phantom state once the flawed step is fixed.

    For the last non-essential rule of the latest route, every instance that is
    not part of the intended use is assumed fixed; the shortest remaining route
    (if any) is the next alternative.
    """
    adj = _adjacency(res)
    blocked: set[int] = set()
    routes: list[dict[str, Any]] = []
    path = primary
    for _ in range(max_routes):
        rule = next((gm.actions[a].rule for a in reversed(path) if not gm.actions[a].essential), None)
        if rule is None:
            break
        fixed = [a for a in res.action_ids if gm.actions[a].rule == rule and not gm.actions[a].legitimate]
        if not fixed:
            break
        blocked |= set(fixed)
        nxt = _paths_with_blocked(gm, res, adj, blocked).get(oid)
        if nxt is None:
            break
        routes.append({"assumes_fixed": rule, "steps": [gm.actions[a].description for a in nxt], "actions": nxt})
        path = nxt
    return routes


def attack_graph(findings: list[dict[str, Any]], limit: int = 400) -> dict[str, Any]:
    """Union of all counterexample traces as a graph (for the dashboard / DOT)."""
    nodes: dict[str, dict[str, Any]] = {"s0": {"id": "s0", "label": "initial state", "kind": "initial", "depth": 0}}
    edges: dict[tuple[str, str, str], dict[str, Any]] = {}
    for f in findings:
        prev = "s0"
        for step in f["trace"]:
            node = f"s_{step['state_key']}"
            if node not in nodes:
                if len(nodes) >= limit:
                    break
                changed = ", ".join(f"{c['var']}={_fmt(c['to'])}" for c in step["changes"] if not c.get("ghost"))
                nodes[node] = {
                    "id": node,
                    "label": changed or step["action"],
                    "kind": "state",
                    "depth": step["step"],
                    "chokepoint": False,
                    "findings": [],
                }
            if step.get("chokepoint"):
                nodes[node]["chokepoint"] = True
            key = (prev, node, step["action"])
            if key not in edges:
                edges[key] = {"source": prev, "target": node, "label": step["action"], "rule": step["rule"], "findings": []}
            edges[key]["findings"].append(f["id"])
            prev = node
        else:
            last = nodes.get(prev)
            if last is not None and prev != "s0":
                last["kind"] = "phantom"
                last["findings"].append(f["id"])
            elif prev == "s0":
                nodes["s0"]["kind"] = "phantom"
    return {"nodes": list(nodes.values()), "edges": list(edges.values())}


def _fmt(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def to_dot(graph: dict[str, Any], title: str = "phantom-state") -> str:
    def q(s: str) -> str:
        return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'

    lines = [
        f"digraph {q(title)} {{",
        "  rankdir=LR;",
        '  node [shape=box, style="rounded,filled", fontname="Helvetica", fontsize=10];',
    ]
    colors = {"initial": "#d1fae5", "state": "#f3f4f6", "phantom": "#fecaca"}
    for n in graph["nodes"]:
        color = "#fde68a" if n.get("chokepoint") and n["kind"] == "state" else colors.get(n["kind"], "#f3f4f6")
        lines.append(f"  {q(n['id'])} [label={q(n['label'])}, fillcolor={q(color)}];")
    for e in graph["edges"]:
        lines.append(f"  {q(e['source'])} -> {q(e['target'])} [label={q(e['label'])}, fontsize=9];")
    lines.append("}")
    return "\n".join(lines) + "\n"


def to_mermaid(graph: dict[str, Any]) -> str:
    def clean(s: str) -> str:
        return s.replace('"', "'").replace("[", "(").replace("]", ")").replace("|", "/")

    ids = {n["id"]: f"n{i}" for i, n in enumerate(graph["nodes"])}
    lines = ["flowchart LR"]
    for n in graph["nodes"]:
        shape_l, shape_r = ("([", "])") if n["kind"] == "initial" else ("[[", "]]") if n["kind"] == "phantom" else ("[", "]")
        lines.append(f'  {ids[n["id"]]}{shape_l}"{clean(n["label"])}"{shape_r}')
    for e in graph["edges"]:
        lines.append(f'  {ids[e["source"]]} -->|"{clean(e["label"])}"| {ids[e["target"]]}')
    lines.append("  classDef phantom fill:#fecaca,stroke:#b91c1c,color:#111;")
    lines.append("  classDef choke fill:#fde68a,stroke:#b45309,color:#111;")
    phantom = [ids[n["id"]] for n in graph["nodes"] if n["kind"] == "phantom"]
    choke = [ids[n["id"]] for n in graph["nodes"] if n.get("chokepoint") and n["kind"] == "state"]
    if phantom:
        lines.append(f"  class {','.join(phantom)} phantom;")
    if choke:
        lines.append(f"  class {','.join(choke)} choke;")
    return "\n".join(lines) + "\n"
