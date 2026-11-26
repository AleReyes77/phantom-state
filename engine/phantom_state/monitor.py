"""Runtime monitoring: replay real events against the model.

Feed PHANTOM STATE an audit log (one JSON object per line) of what actually
happened in production::

    {"ts": "2026-11-20T10:00:00Z", "action": "login", "params": {"user": "bob"}}
    {"ts": "2026-11-20T10:00:04Z", "action": "get_report", "params": {"user": "bob", "resource": "acme-payroll"}}

Each event is mapped to a concrete action of the model and applied. The monitor
reports two things:

* **violations** — the real system has entered a phantom state;
* **divergences** — the system did something the model says is impossible, so
  the model has drifted from reality and should be updated.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from typing import Any

from .engines.explicit import Replayer
from .model.grounding import ground
from .model.schema import Model


def parse_events(text: str) -> list[dict[str, Any]]:
    events = []
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"line {n}: invalid JSON ({exc.msg})") from None
        if not isinstance(ev, dict):
            raise ValueError(f"line {n}: each event must be a JSON object")
        events.append(ev)
    return events


def monitor(model: Model, events: Iterable[dict[str, Any]], *, strict: bool = False) -> dict[str, Any]:
    gm = ground(model)
    rep = Replayer(gm)
    to_id: dict[str, str] = {}
    labels: dict[str, str] = {}
    for d in model.domains.values():
        for v in d.values:
            to_id.setdefault(v, v)
            to_id.setdefault(d.label(v), v)
            labels.setdefault(v, d.label(v))
    state = gm.layout.init
    violated = {o.id for o in gm.obligations if not rep.holds(o.id, state)}
    timeline: list[dict[str, Any]] = []
    violations: list[dict[str, Any]] = []
    divergences: list[dict[str, Any]] = []
    unknown: list[dict[str, Any]] = []
    for i, ev in enumerate(events, 1):
        rule = ev.get("action") or ev.get("rule")
        raw = ev.get("params") or {}
        params = {str(k): to_id.get(str(v), str(v)) for k, v in raw.items()} if isinstance(raw, dict) else {}
        ga = gm.find_action(str(rule), params) if rule else None
        if ga is None:
            unknown.append(
                {
                    "event": i,
                    "ts": ev.get("ts"),
                    "action": rule,
                    "params": raw,
                    "reason": "no such action/parameters in the model",
                }
            )
            continue
        ca = rep.action(ga.id)
        allowed = bool(ca.guard(state))
        if not allowed:
            divergences.append(
                {
                    "event": i,
                    "ts": ev.get("ts"),
                    "action": ga.label,
                    "reason": "the model does not allow this transition in the current state",
                }
            )
            if strict:
                continue
        new = ca.apply(state)
        changes = gm.layout.diff(state, new)
        state = new
        fresh = [o for o in gm.obligations if o.id not in violated and not rep.holds(o.id, state)]
        for o in fresh:
            violated.add(o.id)
            inv = model.invariants[o.invariant]
            title = inv.title or f"{inv.name} violated"
            for k, v in o.binding:
                title = title.replace("{" + k + "}", labels.get(v, v))
            violations.append(
                {
                    "event": i,
                    "ts": ev.get("ts"),
                    "invariant": o.invariant,
                    "obligation": o.key,
                    "severity": inv.severity,
                    "title": title,
                }
            )
        timeline.append(
            {
                "event": i,
                "ts": ev.get("ts"),
                "action": ga.label,
                "description": ga.description,
                "allowed_by_model": allowed,
                "changes": changes,
                "violations": [o.key for o in fresh],
            }
        )
    return {
        "model": model.name,
        "events": len(timeline) + len(unknown),
        "applied": len(timeline),
        "violations": violations,
        "divergences": divergences,
        "unknown": unknown,
        "timeline": timeline,
        "phantom": bool(violations),
    }
