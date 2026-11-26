"""Markdown report, suited to pull-request comments and wikis."""

from __future__ import annotations

from typing import Any

ICON = {"violated": "🔴", "proved": "🟢", "bounded": "🟡", "unknown": "⚪"}


def _v(x: Any) -> str:
    if isinstance(x, bool):
        return "true" if x else "false"
    return str(x)


def _cell(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ")


def render_markdown(report: dict[str, Any]) -> str:
    m = report["model"]
    st = m["stats"]
    s = report["summary"]
    out = [f"# PHANTOM STATE report — {m['name']}", ""]
    if m.get("description"):
        out += [m["description"].strip(), ""]
    out += [
        f"**{s['findings']} phantom state(s)** · {s['violated_invariants']} invariant(s) violated · "
        f"{s['proved_invariants']} proved · max risk **{s['max_risk']}**",
        "",
        f"State space ≈ 10^{st['state_space_log10']} · explored {st.get('explored_states') or 0:,} states in "
        f"{st['slices']} slice(s) · {st['ground_actions']} concrete actions · {report['duration_ms']} ms",
        "",
        "## Invariants",
        "",
        "| | invariant | verdict | violated / proved / total | how |",
        "|---|---|---|---|---|",
    ]
    for v in report["verdicts"]:
        o = v["obligations"]
        how = ", ".join(f"{k} ({n})" for k, n in v["methods"].items())
        out.append(
            f"| {ICON.get(v['status'], '')} | `{v['invariant']}` | {v['status']} | {o['violated']} / {o['proved']} / {o['total']} | {_cell(how)} |"
        )
    out.append("")
    if report["findings"]:
        out += ["## Phantom states", ""]
    for f in report["findings"]:
        r = f["risk"]
        out += [
            f"### {f['id']} — {f['title']}",
            "",
            f"**Risk {r['score']} ({r['label']})** · invariant `{f['invariant']}` · {f['category']} · found by {', '.join(f['engines'])}",
            "",
            "| # | step | state change |",
            "|---|---|---|",
        ]
        for step in f["trace"]:
            changes = "<br>".join(f"`{c['var']}` = `{_v(c['to'])}`" for c in step["changes"])
            mark = " ◉ *chokepoint*" if step.get("chokepoint") else ""
            out.append(f"| {step['step']} | {_cell(step['description'])}{mark} | {changes} |")
        out.append("")
        for alt in f.get("alternatives", []):
            out.append(f"> If `{alt['assumes_fixed']}` is fixed, the state is still reachable: " + " → ".join(alt["steps"]))
            out.append("")
        for h in f.get("hints", []):
            out.append(f"- **Fix:** {h}")
        if f.get("recommendation"):
            out.append(f"- **Recommendation:** {f['recommendation']}")
        out.append("")
    plan = report["remediation"]
    if plan["rules"]:
        out += [
            "## Remediation plan",
            "",
            f"Status: **{plan['status']}** — rejecting the transitions below cuts every attack path in the explored state graphs "
            f"({plan['paths_considered']} path(s) considered, {plan['iterations']} iteration(s)).",
            "",
            "| transition | where | reject when | how |",
            "|---|---|---|---|",
        ]
        for r in plan["rules"]:
            where = " / ".join(x for x in (r.get("service"), r.get("endpoint")) if x) or r["kind"]
            inst = "<br>".join(", ".join(f"{k}={v}" for k, v in i["params"].items()) or "-" for i in r["instances"])
            out.append(f"| `{r['rule']}` | {where} | {inst} | {_cell(r['hint'])} |")
        out.append("")
    if report.get("consistency"):
        out += ["## Engine consistency warnings", ""] + [f"- {c}" for c in report["consistency"]] + [""]
    return "\n".join(out)
