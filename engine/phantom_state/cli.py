"""Command line interface: ``phantom <command> ...``."""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path
from typing import Any

import yaml

from . import __version__
from .analysis.diff import diff_reports, render_diff_markdown, render_diff_text
from .errors import LimitExceeded, ModelError
from .model.loader import load_model
from .monitor import monitor, parse_events
from .overview import examples_dir, list_examples, summarize
from .report import FORMATS, render
from .scan import ENGINES, ScanOptions, run_scan

LEVELS = ("critical", "high", "medium", "low", "none")
RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _engines(value: str) -> tuple[str, ...]:
    items = tuple(x.strip() for x in value.split(",") if x.strip())
    for x in items:
        if x not in ENGINES:
            raise argparse.ArgumentTypeError(f"unknown engine '{x}' (choose from {', '.join(ENGINES)})")
    return items


def _positive(value: str) -> int:
    n = int(value)
    if n <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return n


def _add_scan_options(p: argparse.ArgumentParser) -> None:
    p.add_argument("--engines", type=_engines, default=ENGINES, help="comma separated: explicit,symbolic,fuzz (default: all)")
    p.add_argument("--max-states", type=_positive, default=200_000, help="state budget per slice for BFS (default 200000)")
    p.add_argument("--max-depth", type=_positive, default=None, help="depth bound for BFS (default: none)")
    p.add_argument("--bmc-depth", type=_positive, default=12, help="unrolling depth for Z3 (default 12)")
    p.add_argument("--fuzz-examples", type=_positive, default=300, help="sequences per invariant for Hypothesis (default 300)")
    p.add_argument("--fuzz-steps", type=_positive, default=30, help="max steps per sequence (default 30)")
    p.add_argument("--no-slicing", action="store_true", help="explore the whole model at once (no cone-of-influence slicing)")
    p.add_argument("--seed", type=int, default=0, help="random seed for fuzzing")
    p.add_argument("--time-budget", type=float, default=120.0, help="overall time budget in seconds (default 120)")


def _options(a: argparse.Namespace) -> ScanOptions:
    return ScanOptions(
        engines=a.engines,
        max_states=a.max_states,
        max_depth=a.max_depth,
        bmc_depth=a.bmc_depth,
        fuzz_examples=a.fuzz_examples,
        fuzz_steps=a.fuzz_steps,
        slicing=not a.no_slicing,
        seed=a.seed,
        time_budget=a.time_budget,
    )


def _write(text: str, output: str | None) -> None:
    if output:
        Path(output).write_text(text, encoding="utf-8")
        print(f"written {output}", file=sys.stderr)
    else:
        sys.stdout.write(text)


def _load(path: str):  # type: ignore[no-untyped-def]
    p = Path(path)
    if not p.is_file():
        raise ModelError(f"file not found: {path}")
    return load_model(p)


def cmd_scan(a: argparse.Namespace) -> int:
    model = _load(a.model)
    report = run_scan(model, _options(a))
    color = not a.no_color and a.output is None and sys.stdout.isatty()
    _write(render(report, a.format, model_path=a.model, color=color), a.output)
    if a.fail_on == "none":
        return 0
    threshold = RANK[a.fail_on]
    return 1 if any(RANK[f["risk"]["label"]] >= threshold for f in report["findings"]) else 0


def cmd_validate(a: argparse.Namespace) -> int:
    s = summarize(_load(a.model))
    if a.json:
        print(json.dumps(s, indent=2))
        return 0
    print(f"✓ {s['name']} is valid")
    print(f"  domains      {', '.join(f'{k}({len(v)})' for k, v in s['domains'].items())}")
    print(f"  variables    {len(s['variables'])} declared, {s['slots']} concrete")
    print(f"  actions      {len(s['rules'])} rules, {s['ground_actions']} concrete")
    print(f"  invariants   {len(s['invariants'])} ({s['obligations']} obligations)")
    print(
        f"  state space  ≈ 10^{s['state_space_log10']}, split into {s['slices']} slice(s) (largest: {s['largest_slice_slots']} variables)"
    )
    for w in s["warnings"]:
        print(f"  ! {w}")
    return 0


def cmd_expand(a: argparse.Namespace) -> int:
    model = _load(a.model)
    data: dict[str, Any] = {k: v for k, v in model.expanded.items() if k != "meta"}
    data.setdefault("name", model.name)
    _write(yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=110), a.output)
    return 0


def cmd_graph(a: argparse.Namespace) -> int:
    report = run_scan(_load(a.model), ScanOptions(engines=("explicit",), time_budget=a.time_budget))
    if a.format == "json":
        _write(json.dumps(report["graph"], indent=2) + "\n", a.output)
    else:
        _write(render(report, a.format), a.output)
    return 0


def cmd_monitor(a: argparse.Namespace) -> int:
    model = _load(a.model)
    events = parse_events(Path(a.log).read_text(encoding="utf-8"))
    result = monitor(model, events, strict=a.strict)
    if a.format == "json":
        _write(json.dumps(result, indent=2, ensure_ascii=False) + "\n", a.output)
    else:
        lines = [f"PHANTOM STATE monitor — {result['model']}", f"{result['applied']} event(s) applied", ""]
        for t in result["timeline"]:
            flag = "" if t["allowed_by_model"] else "   ⚠ not allowed by the model"
            lines.append(f"  #{t['event']:<3} {t['description']}{flag}")
            for v in t["violations"]:
                lines.append(f"        ✗ PHANTOM STATE REACHED: {v}")
        for u in result["unknown"]:
            lines.append(f"  #{u['event']:<3} ? unknown event {u['action']} {u['params']}")
        lines.append("")
        lines.append(
            f"{len(result['violations'])} violation(s), {len(result['divergences'])} divergence(s), {len(result['unknown'])} unknown event(s)"
        )
        _write("\n".join(lines) + "\n", a.output)
    return 1 if result["violations"] else 0


def cmd_diff(a: argparse.Namespace) -> int:
    opts = _options(a)
    old = run_scan(_load(a.old), opts)
    new = run_scan(_load(a.new), opts)
    d = diff_reports(old, new)
    if a.format == "json":
        _write(json.dumps(d, indent=2) + "\n", a.output)
    elif a.format == "markdown":
        _write(render_diff_markdown(d), a.output)
    else:
        _write(render_diff_text(d), a.output)
    return 1 if d["regression"] and a.fail_on_regression else 0


def cmd_serve(a: argparse.Namespace) -> int:
    try:
        import uvicorn
    except ImportError:
        print("the API needs the 'api' extra: pip install 'phantom-state[api]'", file=sys.stderr)
        return 2
    uvicorn.run("phantom_state.api.app:create_app", factory=True, host=a.host, port=a.port, log_level="info")
    return 0


def cmd_examples(a: argparse.Namespace) -> int:
    if a.copy:
        src = examples_dir()
        if src is None:
            print("no bundled examples found", file=sys.stderr)
            return 2
        dest = Path(a.copy)
        dest.mkdir(parents=True, exist_ok=True)
        for f in sorted(src.iterdir()):
            if f.is_file():
                shutil.copy2(f, dest / f.name)
                print(f"copied {dest / f.name}")
        return 0
    for ex in list_examples():
        print(f"{ex['file']:<34} {ex['name']}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="phantom",
        description="PHANTOM STATE — find the security states a system should never reach.",
    )
    p.add_argument("--version", action="version", version=f"phantom-state {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="explore the model and report phantom states")
    s.add_argument("model")
    _add_scan_options(s)
    s.add_argument("-f", "--format", choices=FORMATS, default="text")
    s.add_argument("-o", "--output", help="write the report to a file")
    s.add_argument("--fail-on", choices=LEVELS, default="none", help="exit with 1 if a finding reaches this risk level")
    s.add_argument("--no-color", action="store_true")
    s.set_defaults(func=cmd_scan)

    v = sub.add_parser("validate", help="check a model and print a summary")
    v.add_argument("model")
    v.add_argument("--json", action="store_true")
    v.set_defaults(func=cmd_validate)

    e = sub.add_parser("expand", help="print the core model generated from a security section")
    e.add_argument("model")
    e.add_argument("-o", "--output")
    e.set_defaults(func=cmd_expand)

    g = sub.add_parser("graph", help="export the attack graph")
    g.add_argument("model")
    g.add_argument("-f", "--format", choices=("dot", "mermaid", "json"), default="dot")
    g.add_argument("-o", "--output")
    g.add_argument("--time-budget", type=float, default=60.0)
    g.set_defaults(func=cmd_graph)

    m = sub.add_parser("monitor", help="replay an audit log (JSON lines) against the model")
    m.add_argument("model")
    m.add_argument("--log", required=True)
    m.add_argument("--strict", action="store_true", help="skip events the model does not allow")
    m.add_argument("-f", "--format", choices=("text", "json"), default="text")
    m.add_argument("-o", "--output")
    m.set_defaults(func=cmd_monitor)

    d = sub.add_parser("diff", help="compare two versions of a model")
    d.add_argument("old")
    d.add_argument("new")
    _add_scan_options(d)
    d.add_argument("-f", "--format", choices=("text", "json", "markdown"), default="text")
    d.add_argument("-o", "--output")
    d.add_argument("--fail-on-regression", action="store_true")
    d.set_defaults(func=cmd_diff)

    sv = sub.add_parser("serve", help="run the REST API (and the dashboard backend)")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8000)
    sv.set_defaults(func=cmd_serve)

    ex = sub.add_parser("examples", help="list or copy the bundled example models")
    ex.add_argument("--copy", metavar="DIR", help="copy the examples into DIR")
    ex.set_defaults(func=cmd_examples)
    return p


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
        except (ValueError, OSError):
            pass
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except ModelError as exc:
        print(f"model error: {exc}", file=sys.stderr)
        return 2
    except (LimitExceeded, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
