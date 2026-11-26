"""Compare two scan reports (e.g. before and after a change) to spot regressions."""

from __future__ import annotations

from typing import Any


def _brief(f: dict[str, Any]) -> dict[str, Any]:
    return {
        "obligation": f["obligation"],
        "title": f["title"],
        "invariant": f["invariant"],
        "risk": f["risk"]["score"],
        "depth": f["depth"],
    }


def diff_reports(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    before = {f["obligation"]: f for f in old["findings"]}
    after = {f["obligation"]: f for f in new["findings"]}
    introduced = [_brief(after[k]) for k in after if k not in before]
    fixed = [_brief(before[k]) for k in before if k not in after]
    persisting = [_brief(after[k]) for k in after if k in before]
    old_v = {v["invariant"]: v["status"] for v in old["verdicts"]}
    new_v = {v["invariant"]: v["status"] for v in new["verdicts"]}
    verdicts = [
        {"invariant": name, "before": old_v.get(name), "after": new_v.get(name)}
        for name in dict.fromkeys([*old_v, *new_v])
        if old_v.get(name) != new_v.get(name)
    ]
    return {
        "old": old["model"]["name"],
        "new": new["model"]["name"],
        "introduced": sorted(introduced, key=lambda x: -x["risk"]),
        "fixed": sorted(fixed, key=lambda x: -x["risk"]),
        "persisting": sorted(persisting, key=lambda x: -x["risk"]),
        "verdict_changes": verdicts,
        "regression": bool(introduced),
    }


def render_diff_text(d: dict[str, Any]) -> str:
    lines = [f"PHANTOM STATE diff: {d['old']}  →  {d['new']}", ""]
    for title, key, mark in (("introduced", "introduced", "+"), ("fixed", "fixed", "-"), ("still present", "persisting", "=")):
        items = d[key]
        lines.append(f"{title}: {len(items)}")
        for it in items:
            lines.append(f"  {mark} [{it['risk']:>4}] {it['title']}  ({it['obligation']})")
        lines.append("")
    if d["verdict_changes"]:
        lines.append("verdict changes:")
        for v in d["verdict_changes"]:
            lines.append(f"  {v['invariant']}: {v['before'] or 'not checked'} → {v['after'] or 'no longer applies'}")
        lines.append("")
    lines.append("REGRESSION: new phantom states were introduced" if d["regression"] else "no regression")
    return "\n".join(lines) + "\n"


def render_diff_markdown(d: dict[str, Any]) -> str:
    out = [f"## PHANTOM STATE diff — `{d['old']}` → `{d['new']}`", ""]
    out.append(f"**{len(d['introduced'])} introduced** · {len(d['fixed'])} fixed · {len(d['persisting'])} still present")
    out.append("")
    for title, key in (("Introduced", "introduced"), ("Fixed", "fixed"), ("Still present", "persisting")):
        if d[key]:
            out += [f"### {title}", ""] + [f"- **{it['risk']}** {it['title']} (`{it['obligation']}`)" for it in d[key]] + [""]
    return "\n".join(out)
