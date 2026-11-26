"""Static summary and sanity checks of a model (``phantom validate``)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from .engines.slicing import build_slices
from .model.grounding import Limits, ground
from .model.loader import load_model
from .model.schema import Model


def summarize(model: Model, limits: Limits | None = None) -> dict[str, Any]:
    gm = ground(model, limits)
    slices = build_slices(gm)
    per_rule: dict[str, int] = {name: 0 for name in model.actions}
    written: set[str] = set()
    for a in gm.actions:
        per_rule[a.rule] += 1
        for u in a.updates:
            written.add(gm.layout.slots[u.slot].var)
    warnings = []
    for name, n in per_rule.items():
        if n == 0:
            warnings.append(f"action '{name}' can never fire: its guard is false for every parameter binding")
    for name in model.variables:
        if name not in written and name not in model.meta.get("generated_variables", ()):
            warnings.append(f"variable '{name}' is never changed by any action")
    for name in model.invariants:
        if not gm.by_invariant[name]:
            warnings.append(f"invariant '{name}' holds by construction (every instance simplifies to true)")
    var_info = []
    for v in model.variables.values():
        n = 1
        for d in v.index:
            n *= len(model.domains[d].values)
        var_info.append({"name": v.name, "type": v.type.describe(), "index": v.index, "slots": n, "ghost": v.ghost})
    return {
        "name": model.name,
        "description": model.description,
        "domains": {d.name: d.values for d in model.domains.values()},
        "constants": len(model.constants),
        "variables": var_info,
        "rules": [{"name": k, "ground_actions": n} for k, n in per_rule.items()],
        "invariants": [
            {
                "name": inv.name,
                "kind": inv.kind,
                "severity": inv.severity,
                "obligations": len(gm.by_invariant[inv.name]),
                "trivial": gm.trivial.get(inv.name, 0),
            }
            for inv in model.invariants.values()
        ],
        "slots": len(gm.layout.slots),
        "ground_actions": len(gm.actions),
        "obligations": len(gm.obligations),
        "state_space_log10": round(gm.state_space_log10(), 2),
        "slices": len(slices),
        "largest_slice_slots": max((len(s.slots) for s in slices), default=0),
        "security": model.meta.get("summary"),
        "warnings": warnings,
    }


def examples_dir() -> Path | None:
    candidates = []
    if os.environ.get("PHANTOM_EXAMPLES_DIR"):
        candidates.append(Path(os.environ["PHANTOM_EXAMPLES_DIR"]))
    here = Path(__file__).resolve()
    candidates += [here.parents[2] / "examples", Path.cwd() / "examples", Path("/app/examples")]
    for c in candidates:
        if c.is_dir() and any(c.glob("*.yaml")):
            return c
    return None


def list_examples() -> list[dict[str, Any]]:
    folder = examples_dir()
    if folder is None:
        return []
    out = []
    for path in sorted(folder.glob("*.yaml")):
        text = path.read_text(encoding="utf-8")
        try:
            m = load_model(text)
            name, desc = m.name, m.description
        except Exception as exc:  # noqa: BLE001 - shown to the user
            name, desc = path.stem, f"(does not load: {exc})"
        out.append({"id": path.stem, "file": path.name, "name": name, "description": desc, "source": text})
    return out
