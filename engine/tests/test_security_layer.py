"""The security layer and the bundled examples."""

from __future__ import annotations

import pytest

from phantom_state.errors import ModelError
from phantom_state.model import load_model

from .conftest import EXAMPLES, scan_file, scan_text, verdicts


def test_confused_deputy_and_cache_leak() -> None:
    r = scan_file("confused-deputy-cache.yaml")
    v = verdicts(r)
    assert v == {
        "no_unauthorized_disclosure": "violated",
        "no_cross_tenant_disclosure": "violated",
        "no_confused_deputy": "violated",
    }
    keys = {f["obligation"] for f in r["findings"]}
    assert "no_unauthorized_disclosure[user=bob, resource=acme_payroll]" in keys
    assert "no_cross_tenant_disclosure[user=mallory, resource=acme_payroll]" in keys
    # alice is entitled to the payroll: never reported
    assert not any("user=alice" in k for k in keys)
    top = r["findings"][0]
    assert top["depth"] == 3 and top["risk"]["label"] == "critical"
    # once the deputy hop is fixed, the shared cache still leaks the data
    alt = next(f for f in r["findings"] if f["obligation"].startswith("no_unauthorized_disclosure[user=bob"))
    assert alt["alternatives"] and "cached-report" in alt["alternatives"][0]["steps"][-1]
    plan = r["remediation"]
    assert plan["status"] == "complete"
    assert {x["rule"] for x in plan["rules"]} == {"render_via_get_report", "cached_report"}
    assert not any(x["breaks_intended_use"] for x in plan["rules"])
    assert r["consistency"] == []


def test_fixed_platform_is_proved() -> None:
    r = scan_file("reports-platform-fixed.yaml")
    assert r["findings"] == []
    assert set(verdicts(r).values()) == {"proved"}


def test_stale_session_after_revocation() -> None:
    r = scan_file("stale-session-revocation.yaml")
    assert verdicts(r)["no_stale_authorization"] == "violated"
    f = r["findings"][0]
    assert [s["rule"] for s in f["trace"]] == ["login", "revoke_role", "approve_deploy"]
    assert f["trace"][1]["actor"] == "environment"


def test_separation_of_duties_core_language() -> None:
    r = scan_file("payment-approval-sod.yaml")
    v = verdicts(r)
    assert v["four_eyes"] == "violated" and v["paid_means_approved"] == "proved"
    assert v["big_payments_need_two"] == "violated"


def test_fintech_platform_scales() -> None:
    r = scan_file("fintech-platform.yaml", engines=("explicit",))
    st = r["model"]["stats"]
    assert st["security"]["roles"] == 12 and st["security"]["endpoints"] == 30 and st["security"]["services"] == 4
    assert st["explored_states"] < 10 ** st["state_space_log10"] / 1e40
    titles = " ".join(f["title"] for f in r["findings"])
    assert "sofia acquires role teller" in titles
    assert "carla obtains data of emma-account" in titles
    assert verdicts(r)["no_confused_deputy"] == "proved"


OWN = """
name: bola
security:
  roles:
    customer: { permissions: ["accounts:read@own"] }
  users:
    ann: { roles: [customer] }
    ben: { roles: [customer] }
  resources:
    ann-acct: { owner: ann, read: accounts:read }
  endpoints:
    get: { service: api, authorize: { permission: resource.read, object_level: {OL} }, effects: [disclose] }
  services: { api: {} }
  lifecycle: { revocation: false }
"""


@pytest.mark.parametrize(("object_level", "leak"), [("true", False), ("false", True)])
def test_object_level_authorization(object_level: str, leak: bool) -> None:
    r = scan_text(OWN.replace("{OL}", object_level))
    keys = {f["obligation"] for f in r["findings"]}
    assert ("no_unauthorized_disclosure[user=ben, resource=ann_acct]" in keys) is leak
    if leak:
        assert "BOLA" in " ".join(r["findings"][0]["hints"])


def test_tenant_scoped_store_leaks_within_tenant_only() -> None:
    text = """
name: tenant-cache
security:
  tenants: [t1, t2]
  roles: { reader: { permissions: [r] }, guest: { permissions: [] } }
  users:
    a: { roles: [reader], tenant: t1 }
    g: { roles: [guest], tenant: t1 }
    x: { roles: [reader], tenant: t2 }
  resources: { doc: { tenant: t1, read: r } }
  services: { svc: {} }
  stores: { cache: tenant }
  endpoints:
    read: { service: svc, authorize: { permission: resource.read }, tenant_check: true, effects: [disclose, { cache: cache }] }
    cached: { service: svc, effects: [{ serve: cache }] }
  lifecycle: { revocation: false }
"""
    r = scan_text(text)
    keys = {f["obligation"] for f in r["findings"]}
    assert "no_unauthorized_disclosure[user=g, resource=doc]" in keys
    assert not any("user=x" in k for k in keys)


@pytest.mark.parametrize(
    ("snippet", "message"),
    [
        ("roles: { a: { inherits: [b] }, b: { inherits: [a] } }", "cycle"),
        ("roles: { a: { inherits: [zz] } }", "unknown role"),
        ("endpoints: { e: { service: nope, effects: [disclose] } }", "unknown service"),
        ("endpoints: { e: { service: s, effects: [teleport] } }", "unknown effect"),
        ("endpoints: { e: { service: s, kind: internal, auth: session } }", "internal endpoints"),
        ("checks: [no_such_check]", "unknown check"),
    ],
)
def test_security_validation_errors(snippet: str, message: str) -> None:
    base = {
        "roles": "roles: { a: { permissions: [p] } }",
        "endpoints": "endpoints: { e: { service: s, effects: [disclose] } }",
        "checks": "",
    }
    key = snippet.split(":")[0]
    base[key] = snippet
    text = (
        "name: x\nsecurity:\n  "
        + base["roles"]
        + "\n  users: { u: { roles: [a] } }\n  resources: { r: { read: p } }\n  services: { s: {} }\n  "
        + base["endpoints"]
        + ("\n  " + base["checks"] if base["checks"] else "")
        + "\n"
    )
    with pytest.raises(ModelError, match=message):
        load_model(text)


def test_names_are_sanitised_and_labelled() -> None:
    m = load_model(EXAMPLES / "confused-deputy-cache.yaml")
    assert "acme_payroll" in m.domains["Resource"].values
    assert m.domains["Resource"].label("acme_payroll") == "acme-payroll"
    assert m.domains["Perm"].label("payroll_read") == "payroll:read"
