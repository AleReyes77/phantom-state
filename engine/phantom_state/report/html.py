"""Self-contained HTML report (no external assets, safe to attach or archive)."""

from __future__ import annotations

import html
from typing import Any

CSS = """
:root{--bg:#0b0d12;--panel:#12151d;--line:#232836;--text:#e6e8ee;--dim:#8b93a7;--red:#ff5c6c;--amber:#f5b94a;
--green:#3ddc97;--cyan:#5cc8ff;--violet:#b18cff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
main{max-width:1180px;margin:0 auto;padding:40px 28px 80px}
h1{font-size:28px;margin:0 0 4px;letter-spacing:-.02em}h2{font-size:19px;margin:44px 0 14px;color:var(--violet);letter-spacing:.02em;text-transform:uppercase}
.brand{font:600 12px/1 ui-monospace,SFMono-Regular,Consolas,monospace;letter-spacing:.3em;color:var(--violet)}
.dim{color:var(--dim)}code,.mono{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:.92em}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-top:22px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.card b{display:block;font-size:26px;letter-spacing:-.02em}.card span{color:var(--dim);font-size:13px}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:9px 12px;border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--dim);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.06em}
tr:last-child td{border-bottom:0}
.pill{display:inline-block;padding:1px 9px;border-radius:999px;font:600 12px/20px ui-monospace,Consolas,monospace;border:1px solid}
.violated{color:var(--red);border-color:var(--red)}.proved{color:var(--green);border-color:var(--green)}.bounded{color:var(--amber);border-color:var(--amber)}.unknown{color:var(--dim);border-color:var(--dim)}
.critical{background:var(--red);color:#1a0004;border-color:var(--red)}.high{color:var(--red);border-color:var(--red)}.medium{color:var(--amber);border-color:var(--amber)}.low{color:var(--cyan);border-color:var(--cyan)}
.finding{background:var(--panel);border:1px solid var(--line);border-left:3px solid var(--red);border-radius:10px;padding:18px 20px;margin:14px 0}
.finding h3{margin:0 0 6px;font-size:17px}.meta{color:var(--dim);font-size:13px;margin-bottom:12px}
ol.trace{list-style:none;margin:0;padding:0;border-left:2px solid var(--line)}
ol.trace li{position:relative;padding:6px 0 10px 22px}ol.trace li:before{content:attr(data-n);position:absolute;left:-12px;top:6px;width:22px;height:22px;border-radius:50%;
background:var(--bg);border:2px solid var(--line);font:600 11px/18px ui-monospace,monospace;text-align:center;color:var(--dim)}
ol.trace li.last:before{border-color:var(--red);color:var(--red)}ol.trace li.choke:before{border-color:var(--amber);color:var(--amber)}
.chg{display:block;color:var(--cyan);font:12.5px/1.6 ui-monospace,Consolas,monospace}.ghost{color:var(--violet)}
.fix{margin-top:10px;padding:10px 12px;border-radius:8px;background:#0f1a15;border:1px solid #1d3a2c;color:#bdf3d8;font-size:14px}
.alt{margin-top:8px;padding:10px 12px;border-radius:8px;background:#1b1609;border:1px solid #3d3112;color:#f3dfb0;font-size:14px}
svg text{font-family:ui-monospace,Consolas,monospace}
footer{margin-top:60px;color:var(--dim);font-size:13px}
"""


def e(x: Any) -> str:
    return html.escape(str(x), quote=True)


def _val(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def _graph_svg(graph: dict[str, Any]) -> str:
    nodes = graph["nodes"]
    if len(nodes) <= 1:
        return ""
    by_depth: dict[int, list[dict[str, Any]]] = {}
    for n in nodes:
        by_depth.setdefault(int(n.get("depth", 0)), []).append(n)
    w, h, gx, gy = 200, 46, 64, 22
    pos: dict[str, tuple[float, float]] = {}
    rows = max(len(v) for v in by_depth.values())
    for d, group in sorted(by_depth.items()):
        for i, n in enumerate(group):
            pos[n["id"]] = (20 + d * (w + gx), 20 + i * (h + gy))
    width = 40 + (max(by_depth) + 1) * (w + gx) - gx
    height = 40 + rows * (h + gy) - gy
    parts = [f'<svg viewBox="0 0 {width} {height}" width="100%" role="img" aria-label="attack graph">']
    parts.append(
        '<defs><marker id="arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0L10,5L0,10z" fill="#4a5168"/></marker></defs>'
    )
    for ed in graph["edges"]:
        if ed["source"] not in pos or ed["target"] not in pos:
            continue
        x1, y1 = pos[ed["source"]]
        x2, y2 = pos[ed["target"]]
        x1, y1, x2, y2 = x1 + w, y1 + h / 2, x2, y2 + h / 2
        mx = (x1 + x2) / 2
        parts.append(
            f'<path d="M{x1},{y1} C{mx},{y1} {mx},{y2} {x2},{y2}" fill="none" stroke="#4a5168" stroke-width="1.4" marker-end="url(#arr)"><title>{e(ed["label"])}</title></path>'
        )
    colors = {"initial": ("#0f2a20", "#3ddc97"), "phantom": ("#2a0f14", "#ff5c6c"), "state": ("#161a24", "#39405a")}
    for n in nodes:
        x, y = pos[n["id"]]
        fill, stroke = colors.get(n["kind"], colors["state"])
        if n.get("chokepoint") and n["kind"] == "state":
            fill, stroke = "#2a2210", "#f5b94a"
        label = n["label"]
        short = label if len(label) <= 30 else label[:29] + "…"
        parts.append(
            f'<g><rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="{fill}" stroke="{stroke}" stroke-width="1.5"/>'
            f'<text x="{x + 10}" y="{y + 19}" fill="#e6e8ee" font-size="11">{e(short)}</text>'
            f'<text x="{x + 10}" y="{y + 35}" fill="#8b93a7" font-size="10">{e(n["kind"])}{" · " + ", ".join(n.get("findings", [])) if n.get("findings") else ""}</text>'
            f"<title>{e(label)}</title></g>"
        )
    parts.append("</svg>")
    return "".join(parts)


def render_html(report: dict[str, Any]) -> str:
    m = report["model"]
    st = m["stats"]
    s = report["summary"]
    out = [
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width,initial-scale=1'>",
        f"<title>PHANTOM STATE — {e(m['name'])}</title><style>{CSS}</style></head><body><main>",
        "<div class='brand'>PHANTOM STATE</div>",
        f"<h1>{e(m['name'])}</h1>",
        f"<div class='dim'>{e(m.get('description') or '')}</div>",
        "<div class='cards'>",
        f"<div class='card'><b style='color:var(--red)'>{s['findings']}</b><span>phantom states</span></div>",
        f"<div class='card'><b>{s['violated_invariants']} / {len(report['verdicts'])}</b><span>invariants violated</span></div>",
        f"<div class='card'><b style='color:var(--green)'>{s['proved_invariants']}</b><span>invariants proved</span></div>",
        f"<div class='card'><b>{s['max_risk']}</b><span>highest risk score</span></div>",
        f"<div class='card'><b>10<sup>{st['state_space_log10']}</sup></b><span>possible states</span></div>",
        f"<div class='card'><b>{(st.get('explored_states') or 0):,}</b><span>states explored ({st['slices']} slices)</span></div>",
        "</div>",
        "<h2>Invariants</h2><table><tr><th>invariant</th><th>verdict</th><th>obligations</th><th>how it was decided</th></tr>",
    ]
    for v in report["verdicts"]:
        o = v["obligations"]
        how = ", ".join(f"{k} ({n})" for k, n in v["methods"].items())
        out.append(
            f"<tr><td><code>{e(v['invariant'])}</code><div class='dim'>{e(v['description'])}</div></td>"
            f"<td><span class='pill {e(v['status'])}'>{e(v['status'])}</span></td>"
            f"<td class='mono'>{o['violated']} ✗ · {o['proved']} ✓ · {o['total']}</td><td>{e(how)}</td></tr>"
        )
    out.append("</table>")
    svg = _graph_svg(report["graph"])
    if svg:
        out += ["<h2>Attack graph</h2>", "<div class='card' style='overflow:auto'>", svg, "</div>"]
    if report["findings"]:
        out.append("<h2>Phantom states</h2>")
    for f in report["findings"]:
        r = f["risk"]
        out.append("<div class='finding'>")
        out.append(
            f"<h3><span class='pill {e(r['label'])}'>{e(r['label'])} {r['score']}</span> {e(f['id'])} — {e(f['title'])}</h3>"
        )
        out.append(
            f"<div class='meta'>invariant <code>{e(f['invariant'])}</code> · {e(f['category'])} · found by {e(', '.join(f['engines']))} · {f['depth']} steps</div><ol class='trace'>"
        )
        for i, step in enumerate(f["trace"]):
            cls = "last" if i == len(f["trace"]) - 1 else "choke" if step.get("chokepoint") else ""
            changes = "".join(
                f"<span class='chg{' ghost' if c.get('ghost') else ''}'>{e(c['var'])} = {e(_val(c['to']))}</span>"
                for c in step["changes"]
            )
            choke = " <span class='pill bounded'>chokepoint</span>" if step.get("chokepoint") else ""
            out.append(f"<li data-n='{step['step']}' class='{cls}'>{e(step['description'])}{choke}{changes}</li>")
        out.append("</ol>")
        for alt in f.get("alternatives", []):
            out.append(
                f"<div class='alt'>If <code>{e(alt['assumes_fixed'])}</code> is fixed, still reachable: {e(' → '.join(alt['steps']))}</div>"
            )
        for h in f.get("hints", []):
            out.append(f"<div class='fix'>{e(h)}</div>")
        out.append("</div>")
    plan = report["remediation"]
    if plan["rules"]:
        out.append(
            f"<h2>Remediation plan</h2><p class='dim'>Status <b>{e(plan['status'])}</b>: rejecting these transitions cuts every attack path "
            f"in the explored state graphs ({plan['paths_considered']} paths, {plan['iterations']} iterations).</p>"
            "<table><tr><th>transition</th><th>where</th><th>reject when</th><th>how</th></tr>"
        )
        for rr in plan["rules"]:
            where = " / ".join(x for x in (rr.get("service"), rr.get("endpoint")) if x) or rr["kind"]
            inst = "<br>".join(e(", ".join(f"{k}={v}" for k, v in i["params"].items()) or "-") for i in rr["instances"])
            out.append(
                f"<tr><td><code>{e(rr['rule'])}</code></td><td>{e(where)}</td><td class='mono'>{inst}</td><td>{e(rr['hint'])}</td></tr>"
            )
        out.append("</table>")
    out.append(
        f"<footer>Generated by PHANTOM STATE {e(report['tool']['version'])} in {report['duration_ms']} ms · model hash {e(m['hash'])}</footer>"
    )
    out.append("</main></body></html>")
    return "\n".join(out)
