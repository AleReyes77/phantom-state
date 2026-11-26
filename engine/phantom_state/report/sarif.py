"""SARIF 2.1.0 output, for GitHub code scanning and other SARIF viewers."""

from __future__ import annotations

from typing import Any

LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def render_sarif(report: dict[str, Any], *, model_path: str | None = None) -> dict[str, Any]:
    uri = (model_path or "model.yaml").replace("\\", "/")
    locations = report["model"].get("locations", {})
    inv_lines = locations.get("invariants", {})
    rule_lines = locations.get("rules", {})
    rules: list[dict[str, Any]] = []
    index: dict[str, int] = {}
    for v in report["verdicts"]:
        index[v["invariant"]] = len(rules)
        top = max((f["risk"]["score"] for f in report["findings"] if f["invariant"] == v["invariant"]), default=0.0)
        rules.append(
            {
                "id": v["invariant"],
                "name": v["invariant"],
                "shortDescription": {"text": v["description"] or v["invariant"]},
                "fullDescription": {"text": f"{v['kind']}: {v['expression']}"},
                "help": {"text": v["description"] or v["invariant"]},
                "properties": {
                    "tags": ["security", v["category"]],
                    "security-severity": f"{top:.1f}" if top else "0.0",
                    "verdict": v["status"],
                },
            }
        )

    def loc(line: int | None, text: str | None = None) -> dict[str, Any]:
        out: dict[str, Any] = {
            "physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": max(1, int(line or 1))}}
        }
        if text:
            out["message"] = {"text": text}
        return out

    results = []
    for f in report["findings"]:
        steps = " → ".join(s["description"] for s in f["trace"])
        flow = [
            {"location": loc(rule_lines.get(s["rule"]), f"{s['step']}. {s['description']}"), "kinds": ["call"]}
            for s in f["trace"]
        ]
        results.append(
            {
                "ruleId": f["invariant"],
                "ruleIndex": index.get(f["invariant"], 0),
                "level": LEVEL.get(f["risk"]["label"], "warning"),
                "message": {"text": f"{f['title']} ({len(f['trace'])} steps: {steps})"},
                "locations": [loc(inv_lines.get(f["invariant"]))],
                "partialFingerprints": {"phantomObligation/v1": f["obligation"]},
                "codeFlows": [{"threadFlows": [{"locations": flow}]}] if flow else [],
                "properties": {"risk": f["risk"]["score"], "engines": f["engines"], "id": f["id"]},
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "PHANTOM STATE",
                        "version": report["tool"]["version"],
                        "informationUri": "https://github.com/AleReyes77/phantom-state",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
