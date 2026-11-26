"""Terminal report rendered with Rich."""

from __future__ import annotations

import io
from typing import Any

from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

RISK_STYLE = {"critical": "bold white on red3", "high": "bold red", "medium": "yellow", "low": "cyan", "info": "dim"}
VERDICT_STYLE = {"violated": "bold red", "proved": "bold green", "bounded": "yellow", "unknown": "magenta"}


def fmt_value(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def _changes(step: dict[str, Any]) -> str:
    parts = []
    for c in step["changes"]:
        mark = "◆ " if c.get("ghost") else ""
        parts.append(f"{mark}{c['var']} = {fmt_value(c['to'])}")
    return "\n".join(parts)


def render_text(report: dict[str, Any], *, color: bool = True, width: int = 118) -> str:
    buf = io.StringIO()
    console = Console(file=buf, force_terminal=color, no_color=not color, width=width, highlight=False)
    m = report["model"]
    st = m["stats"]
    title = Text.assemble(("PHANTOM STATE ", "bold magenta"), (f"v{report['tool']['version']}", "dim"))
    head = Text()
    head.append(f"{m['name']}\n", style="bold")
    if m.get("description"):
        head.append(f"{m['description'].strip()}\n", style="dim")
    explored = st.get("explored_states")
    head.append(
        f"{st['slots']} state variables · {st['ground_actions']} concrete actions · "
        f"{st['obligations']} obligations · state space ≈ 10^{st['state_space_log10']}"
    )
    if explored is not None:
        head.append(f" → explored {explored:,} states in {st['slices']} slice(s)")
    console.print(Panel(head, title=title, border_style="magenta"))

    eng = Table(title="Engines", title_justify="left", expand=True, show_edge=False)
    eng.add_column("engine", style="bold")
    eng.add_column("result")
    eng.add_column("time", justify="right")
    e = report["engines"]
    if "explicit" in e:
        x = e["explicit"]
        eng.add_row(
            "explicit (BFS)",
            f"{x['states']:,} states, {x['transitions']:,} transitions, {x['complete_slices']}/{x['slices']} slices exhausted",
            f"{x['time_ms']} ms",
        )
    if "symbolic" in e:
        x = e["symbolic"]
        eng.add_row(
            "symbolic (Z3)",
            f"{x['violated']} violated · {x['proved']} proved · {x['bounded']} bounded · {x['unknown']} unknown (BMC depth {x['bmc_depth']})",
            f"{x['time_ms']} ms",
        )
    if "fuzz" in e:
        x = e["fuzz"]
        eng.add_row(
            "property-based (Hypothesis)",
            f"{x['sequences']:,} sequences, {x['violations']} invariant(s) broken",
            f"{x['time_ms']} ms",
        )
    console.print(eng)

    ver = Table(title="Invariants", title_justify="left", expand=True, show_edge=False)
    ver.add_column("invariant", style="bold")
    ver.add_column("verdict")
    ver.add_column("obligations", justify="right")
    ver.add_column("how")
    for v in report["verdicts"]:
        o = v["obligations"]
        ver.add_row(
            Text(v["invariant"]),
            Text(v["status"].upper(), style=VERDICT_STYLE.get(v["status"], "")),
            f"{o['violated']} ✗ / {o['proved']} ✓ / {o['total']}",
            Text(", ".join(f"{k} ({n})" for k, n in v["methods"].items())),
        )
    console.print(ver)

    findings = report["findings"]
    if not findings:
        console.print(Panel(Text("No phantom state is reachable.", style="bold green"), border_style="green"))
    for f in findings:
        risk = f["risk"]
        header = Text.assemble(
            (f" {f['id']} ", "bold reverse"),
            " ",
            (f" {risk['label'].upper()} {risk['score']} ", RISK_STYLE.get(risk["label"], "")),
            " ",
            (f["title"], "bold"),
        )
        trace = Table(show_edge=False, expand=True, pad_edge=False)
        trace.add_column("#", justify="right", style="dim", width=3)
        trace.add_column("step", ratio=3)
        trace.add_column("state change", ratio=2, style="cyan")
        for s in f["trace"]:
            desc = Text(s["description"])
            if s.get("chokepoint"):
                desc.append("  ◉ chokepoint", style="yellow")
            trace.add_row(str(s["step"]), desc, Text(_changes(s)))
        parts: list[Any] = [
            Text.assemble(("invariant ", "dim"), (f["invariant"], "bold"), ("  found by ", "dim"), (", ".join(f["engines"]), "")),
            trace,
        ]
        if f.get("related"):
            parts.append(Text(f"the same trace also violates: {', '.join(f['related'])}", style="dim"))
        for alt in f.get("alternatives", []):
            parts.append(Text(f"if '{alt['assumes_fixed']}' is fixed, still reachable via:", style="yellow"))
            parts.append(Text("  → " + "\n  → ".join(alt["steps"]), style="dim"))
        for h in f.get("hints", []):
            parts.append(Text(f"fix: {h}", style="green"))
        console.print(Panel(Group(*parts), title=header, title_align="left", border_style="red"))

    plan = report["remediation"]
    if plan["rules"]:
        tab = Table(
            title=f"Remediation plan ({plan['status']}, verified on the explored graphs)",
            title_justify="left",
            expand=True,
            show_edge=False,
        )
        tab.add_column("transition", style="bold")
        tab.add_column("where")
        tab.add_column("reject when", style="cyan")
        tab.add_column("how", ratio=2)
        for r in plan["rules"]:
            where = " / ".join(x for x in (r.get("service"), r.get("endpoint")) if x) or r["kind"]
            inst = "\n".join(", ".join(f"{k}={v}" for k, v in i["params"].items()) or "-" for i in r["instances"])
            tab.add_row(Text(r["rule"]), Text(where), Text(inst), Text(r["hint"]))
        console.print(tab)
    if report.get("consistency"):
        console.print(Panel(Text("\n".join(report["consistency"])), title="engine consistency warnings", border_style="yellow"))
    s = report["summary"]
    console.print(
        Text.assemble(
            ("result: ", "bold"),
            (f"{s['findings']} phantom state(s)", "bold red" if s["findings"] else "bold green"),
            f" · {s['violated_invariants']} invariant(s) violated · {s['proved_invariants']} proved · {report['duration_ms']} ms",
        )
    )
    return buf.getvalue()
