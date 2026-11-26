"""Reports, CLI, monitor, diff and the REST API."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from phantom_state.analysis.diff import diff_reports
from phantom_state.cli import main
from phantom_state.model import load_model
from phantom_state.monitor import monitor, parse_events
from phantom_state.report import FORMATS, render

from .conftest import EXAMPLES, scan_file, scan_text


@pytest.fixture(scope="module")
def report():  # type: ignore[no-untyped-def]
    return scan_file("confused-deputy-cache.yaml")


@pytest.mark.parametrize("fmt", FORMATS)
def test_every_format_renders(report, fmt: str) -> None:  # type: ignore[no-untyped-def]
    out = render(report, fmt, model_path="examples/confused-deputy-cache.yaml", color=False)
    assert out.strip()
    if fmt == "json":
        assert json.loads(out)["summary"]["findings"] == len(report["findings"])
    if fmt == "text":
        assert "session[mallory]" in out  # brackets are not swallowed as markup


def test_sarif_structure(report) -> None:  # type: ignore[no-untyped-def]
    sarif = json.loads(render(report, "sarif", model_path="m.yaml"))
    run = sarif["runs"][0]
    assert sarif["version"] == "2.1.0"
    assert {r["id"] for r in run["tool"]["driver"]["rules"]} == {v["invariant"] for v in report["verdicts"]}
    res = run["results"][0]
    assert res["level"] == "error"
    assert res["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1
    assert res["codeFlows"][0]["threadFlows"][0]["locations"]


def test_html_escapes_model_content() -> None:
    text = (EXAMPLES / "payment-approval-sod.yaml").read_text(encoding="utf-8")
    text = text.replace("name: Payment approvals (four-eyes principle)", 'name: "<script>alert(1)</script>"')
    html = render(scan_text(text), "html")
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_monitor_detects_real_phantom_state() -> None:
    model = load_model(EXAMPLES / "confused-deputy-cache.yaml")
    events = parse_events((EXAMPLES / "audit-log.jsonl").read_text(encoding="utf-8"))
    result = monitor(model, events)
    assert result["phantom"] is True
    assert {v["event"] for v in result["violations"]} == {5}
    assert result["divergences"] == [] and result["unknown"] == []


def test_monitor_flags_divergence_and_unknown_events() -> None:
    model = load_model(EXAMPLES / "confused-deputy-cache.yaml")
    events = [
        {"action": "cached_report", "params": {"user": "bob", "resource": "acme-payroll"}},
        {"action": "teleport", "params": {}},
    ]
    result = monitor(model, events, strict=True)
    assert result["divergences"][0]["event"] == 1
    assert result["unknown"][0]["event"] == 2
    with pytest.raises(ValueError, match="line 1"):
        parse_events("{not json")


def test_diff_detects_fixes_and_regressions() -> None:
    old = scan_file("confused-deputy-cache.yaml", engines=("explicit",))
    new = scan_file("reports-platform-fixed.yaml", engines=("explicit",))
    d = diff_reports(old, new)
    assert not d["regression"] and len(d["fixed"]) == len(old["findings"])
    back = diff_reports(new, old)
    assert back["regression"] and len(back["introduced"]) == len(old["findings"])


def test_cli_exit_codes(tmp_path: Path, capsys) -> None:  # type: ignore[no-untyped-def]
    model = str(EXAMPLES / "confused-deputy-cache.yaml")
    fixed = str(EXAMPLES / "reports-platform-fixed.yaml")
    assert main(["validate", model]) == 0
    assert main(["scan", model, "--engines", "explicit", "--fail-on", "high", "-f", "json", "-o", str(tmp_path / "r.json")]) == 1
    assert json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))["summary"]["findings"] > 0
    assert main(["scan", fixed, "--engines", "explicit", "--fail-on", "low", "--no-color"]) == 0
    assert main(["scan", str(tmp_path / "missing.yaml")]) == 2
    bad = tmp_path / "bad.yaml"
    bad.write_text("name: x\ndomains: {D: [a]}\ninvariants: {i: 'nope'}\n", encoding="utf-8")
    assert main(["scan", str(bad)]) == 2
    assert "unknown name 'nope'" in capsys.readouterr().err
    assert main(["monitor", model, "--log", str(EXAMPLES / "audit-log.jsonl")]) == 1
    assert main(["diff", model, fixed, "--engines", "explicit", "--fail-on-regression"]) == 0
    assert main(["expand", model, "-o", str(tmp_path / "ir.yaml")]) == 0
    assert "inflight_get_report_render_as_service" in (tmp_path / "ir.yaml").read_text(encoding="utf-8")
    assert main(["graph", model, "-f", "dot"]) == 0
    assert main(["examples"]) == 0


# ---------------------------------------------------------------------- REST API

fastapi = pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from phantom_state.api.app import create_app  # noqa: E402
from phantom_state.api.settings import Settings  # noqa: E402


@pytest.fixture()
def client(tmp_path: Path):  # type: ignore[no-untyped-def]
    url = os.environ.get("PHANTOM_TEST_DATABASE_URL") or f"sqlite:///{tmp_path / 'api.db'}"
    app = create_app(Settings(database_url=url, api_key=""))
    with TestClient(app) as c:
        yield c


def test_api_end_to_end(client) -> None:  # type: ignore[no-untyped-def]
    assert client.get("/api/health").json()["status"] == "ok"
    ex = client.get("/api/examples").json()
    assert any(e["id"] == "confused-deputy-cache" for e in ex)
    source = (EXAMPLES / "confused-deputy-cache.yaml").read_text(encoding="utf-8")

    bad = client.post("/api/validate", json={"source": "name: x\ninvariants: {i: 'zz'}"})
    assert bad.status_code == 422 and "unknown name" in bad.json()["error"]["message"]
    ok = client.post("/api/validate", json={"source": source}).json()
    assert ok["summary"]["ground_actions"] > 0

    m = client.post("/api/models", json={"source": source}).json()
    r = client.post("/api/scans?wait=true", json={"model_id": m["id"], "options": {"engines": ["explicit"]}})
    assert r.status_code == 200
    scan = r.json()
    assert scan["status"] == "completed" and scan["report"]["summary"]["findings"] == 7
    for fmt in ("json", "sarif", "html", "markdown", "dot", "mermaid"):
        resp = client.get(f"/api/scans/{scan['id']}/report.{fmt}")
        assert resp.status_code == 200 and resp.text
    assert "default-src 'none'" in client.get(f"/api/scans/{scan['id']}/report.html").headers["content-security-policy"]
    assert client.get(f"/api/scans/{scan['id']}/report.exe").status_code == 404
    assert len(client.get("/api/findings?min_risk=9").json()) >= 1
    assert client.get("/api/scans").json()[0]["id"] == scan["id"]

    mon = client.post(
        "/api/monitor", json={"source": source, "log": (EXAMPLES / "audit-log.jsonl").read_text(encoding="utf-8")}
    ).json()
    assert mon["phantom"] is True

    fixed = (EXAMPLES / "reports-platform-fixed.yaml").read_text(encoding="utf-8")
    d = client.post("/api/diff", json={"old_source": source, "new_source": fixed}).json()
    assert len(d["fixed"]) == 7

    assert client.delete(f"/api/scans/{scan['id']}").status_code == 204
    assert client.get(f"/api/scans/{scan['id']}").status_code == 404
    assert client.delete(f"/api/models/{m['id']}").status_code == 204


def test_api_rejects_bad_input(client) -> None:  # type: ignore[no-untyped-def]
    assert client.post("/api/scans", json={}).status_code == 422
    assert client.post("/api/scans", json={"source": "x", "model_id": "y"}).status_code == 422
    assert client.post("/api/scans", json={"source": "a", "options": {"engines": ["magic"]}}).status_code == 422
    assert client.post("/api/validate", json={"source": "a: &x 1\nb: *x"}).status_code == 422
    assert client.post("/api/validate", json={"source": "x", "extra": 1}).status_code == 422


def test_api_key_is_enforced(tmp_path: Path) -> None:
    app = create_app(Settings(database_url=f"sqlite:///{tmp_path / 'k.db'}", api_key="s3cret"))
    with TestClient(app) as c:
        assert c.get("/api/health").status_code == 200
        assert c.get("/api/models").status_code == 401
        assert c.get("/api/models", headers={"X-API-Key": "wrong"}).status_code == 401
        assert c.get("/api/models", headers={"X-API-Key": "s3cret"}).status_code == 200
        assert c.get("/api/health").headers["x-content-type-options"] == "nosniff"
