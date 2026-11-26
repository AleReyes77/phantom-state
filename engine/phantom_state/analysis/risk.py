"""Risk scoring of findings.

``score = base(severity) x exploitability(path length) x control(actor) x sensitivity``

* **base** — the invariant's declared severity.
* **exploitability** — shorter attack paths are easier: 1.0 up to 2 steps, then
  -0.06 per extra step, never below 0.55.
* **control** — steps performed by the *environment* (an administrator revoking a
  role, a scheduled job) are not under the attacker's control and must happen
  at the right moment: each one lowers the factor (min 0.6).
* **sensitivity** — when the finding is about a resource with a declared
  sensitivity, low/medium/high/critical scale the score by 0.7/0.85/1.0/1.1.
"""

from __future__ import annotations

from typing import Any

BASE = {"critical": 9.6, "high": 7.8, "medium": 5.5, "low": 3.0, "info": 0.5}
SENS = {"low": 0.7, "medium": 0.85, "high": 1.0, "critical": 1.1}


def label_for(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"


def score_finding(
    severity: str,
    steps: list[dict[str, Any]],
    binding: dict[str, str],
    sensitivity: dict[str, str] | None = None,
) -> dict[str, Any]:
    base = BASE.get(severity, 5.0)
    n = len(steps)
    exploit = 1.0 if n <= 2 else max(0.55, 1.0 - 0.06 * (n - 2))
    env_steps = sum(1 for s in steps if s.get("actor") == "environment")
    control = max(0.6, 1.0 - 0.15 * env_steps)
    sens_factor, sens_label = 1.0, None
    if sensitivity:
        for value in binding.values():
            if value in sensitivity:
                sens_label = sensitivity[value]
                sens_factor = SENS.get(sens_label, 1.0)
                break
    score = round(min(10.0, base * exploit * control * sens_factor), 1)
    factors = [
        {"name": "severity", "value": severity, "factor": base},
        {"name": "path length", "value": n, "factor": round(exploit, 2)},
        {"name": "environment steps", "value": env_steps, "factor": round(control, 2)},
    ]
    if sens_label:
        factors.append({"name": "resource sensitivity", "value": sens_label, "factor": sens_factor})
    return {"score": score, "label": label_for(score), "factors": factors}
