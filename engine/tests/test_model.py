"""Loader validation and grounding semantics."""

from __future__ import annotations

import pytest

from phantom_state.errors import LimitExceeded, ModelError
from phantom_state.model import Limits, ground, load_model
from phantom_state.model.grounding import FALSE, TRUE, GConst, GVar, evaluate

BASE = """
name: t
domains:
  User: [alice, bob]
  Mode: [none, up, down]
  Other: [none, x]
variables:
  flag: { type: bool, index: [User] }
  mode: { type: Mode, default: none }
  owner: { type: User }
  n: { type: "int[0..2]" }
actions:
  {actions}
invariants:
  ok: "{inv}"
"""


def model(actions: str = "noop: {}", inv: str = "true"):  # type: ignore[no-untyped-def]
    return load_model(BASE.replace("{actions}", actions).replace("{inv}", inv))


def test_yaml_aliases_are_rejected() -> None:
    with pytest.raises(ModelError, match="aliases"):
        load_model("name: x\ndomains: &a {D: [a]}\nconstants: *a\ninvariants: {i: 'true'}")


def test_duplicate_keys_are_rejected() -> None:
    with pytest.raises(ModelError, match="duplicate key"):
        load_model("name: x\ndomains: {D: [a]}\ndomains: {E: [b]}\ninvariants: {i: 'true'}")


def test_unknown_names_get_suggestions() -> None:
    with pytest.raises(ModelError) as info:
        ground(model(inv="forall u in User: flg[u]"))
    assert "did you mean 'flag'" in str(info.value)
    with pytest.raises(ModelError, match="unknown type"):
        load_model("name: x\ndomains: {D: [a]}\nvariables: {v: {type: Bool}}\ninvariants: {i: 'true'}")


def test_invalid_identifiers_and_yaml_booleans() -> None:
    with pytest.raises(ModelError, match="valid identifier"):
        load_model("name: x\ndomains: {D: [yes, no]}\ninvariants: {i: 'true'}")
    with pytest.raises(ModelError, match="unknown top-level key"):
        load_model("name: x\ndomain: {D: [a]}\ninvariants: {i: 'true'}")
    with pytest.raises(ModelError, match="no invariants"):
        load_model("name: x\ndomains: {D: [a]}")


def test_type_errors() -> None:
    with pytest.raises(ModelError, match="cannot compare"):
        ground(model(inv="mode == owner"))
    with pytest.raises(ModelError, match="expected bool"):
        ground(model(inv="n + 1"))
    with pytest.raises(ModelError, match="constant|parameter|unknown variable"):
        ground(model(actions="a: { params: {u: User}, effect: 'u := alice' }"))


def test_ambiguous_values_resolve_by_context() -> None:
    gm = ground(model(inv="mode == none"))
    ob = gm.obligations[0]
    assert ob.holds.a == GVar(gm.layout.slot("mode", ())) and ob.holds.b == GConst(0)
    with pytest.raises(ModelError, match="cannot tell"):
        ground(model(inv="none == none"))


def test_constant_folding_and_trivial_obligations() -> None:
    gm = ground(model(inv="forall u in User: u == alice or u == bob"))
    assert gm.obligations == [] and gm.trivial["ok"] == 2
    gm = ground(model(actions="never: { guard: 'false' }"))
    assert gm.actions == []


def test_dynamic_index_expands_to_cases() -> None:
    gm = ground(model(actions="set: { effect: 'flag[owner] := true' }", inv="forall u in User: not flag[u]"))
    (a,) = gm.actions
    assert len(a.updates) == 2  # one conditional update per possible owner
    state = list(gm.layout.init)
    state[gm.layout.slot("owner", ())] = 1  # owner = bob
    targets = [u.slot for u in a.updates if evaluate(u.cond, state)]  # type: ignore[arg-type]
    assert targets == [gm.layout.slot("flag", ("bob",))]


def test_int_range_disables_overflowing_actions() -> None:
    gm = ground(model(actions="inc: { effect: 'n := n + 1' }", inv="n <= 2"))
    (a,) = gm.actions
    s = list(gm.layout.init)
    s[gm.layout.slot("n", ())] = 2
    assert evaluate(a.guard, s) == 0
    s[gm.layout.slot("n", ())] = 1
    assert evaluate(a.guard, s) == 1


def test_effects_read_the_pre_state_and_last_write_wins() -> None:
    from phantom_state.engines.compiled import compile_action

    gm = ground(model(actions='swap: { effect: "flag[alice] := flag[bob]\\nflag[bob] := flag[alice]\\nn := 1\\nn := 2" }'))
    ca = compile_action(gm.actions[0])
    s = list(gm.layout.init)
    s[gm.layout.slot("flag", ("bob",))] = 1
    out = ca.apply(tuple(s))
    assert out[gm.layout.slot("flag", ("alice",))] == 1
    assert out[gm.layout.slot("flag", ("bob",))] == 0
    assert out[gm.layout.slot("n", ())] == 2


def test_never_invariants_split_on_exists() -> None:
    m = load_model(
        BASE.replace("{actions}", "noop: {}").replace('  ok: "{inv}"', '  bad: { never: "exists u in User: flag[u]" }')
    )
    g = ground(m)
    assert [o.key for o in g.obligations] == ["bad[u=alice]", "bad[u=bob]"]


def test_limits() -> None:
    with pytest.raises(LimitExceeded):
        ground(model(), Limits(max_slots=3))
    with pytest.raises(LimitExceeded):
        ground(model(actions="a: { params: {u: User, v: User, w: User} }"), Limits(max_ground_actions=4))


def test_simplifier_constants() -> None:
    from phantom_state.model.grounding import mk_and, mk_ite, mk_not, mk_or

    v = GVar(0)
    assert mk_and([v, TRUE]) == v
    assert mk_and([v, mk_not(v)]) == FALSE
    assert mk_or([v, FALSE]) == v
    assert mk_or([v, mk_not(v)]) == TRUE
    assert mk_ite(v, TRUE, FALSE) == v
    assert GConst(1, "b") != GConst(1, "i")  # booleans and integers never collapse
