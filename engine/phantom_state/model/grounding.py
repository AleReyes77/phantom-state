"""Grounding: turn a parameterised model into a flat, finite transition system.

Every parameter, quantifier and index is expanded over its finite domain, static
constants are folded away and the result is simplified. What remains are:

* a **layout**: one numbered *slot* per concrete variable (``session[alice]``),
* **ground actions**: one per rule and parameter binding, with a guard and a list
  of updates that only mention slots,
* **obligations**: one per instance of a universally quantified invariant
  (``no_leak[u=alice, r=payroll]``), each a ground boolean expression.

Both exploration engines (explicit BFS and the Z3 encoder) consume this form, so
they agree on semantics by construction.

Semantics of an effect: every right-hand side and condition is evaluated in the
state *before* the action; assignments are then applied in order (last one wins).
An assignment that would put an integer outside its declared range disables the
action instead of producing an ill-typed state.
"""

from __future__ import annotations

import itertools
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

from ..dsl import ast
from ..errors import LimitExceeded, ModelError
from .loader import _suggest
from .schema import ActionDecl, InvariantDecl, Model, TypeRef

# =========================================================================== ground AST


@dataclass(frozen=True, slots=True)
class G:
    pass


@dataclass(frozen=True, slots=True)
class GConst(G):
    value: int
    kind: str = "i"  # "b" for booleans (stored as 0/1), "i" for integers/enum indices


@dataclass(frozen=True, slots=True)
class GVar(G):
    slot: int


@dataclass(frozen=True, slots=True)
class GNot(G):
    arg: G


@dataclass(frozen=True, slots=True)
class GAnd(G):
    items: tuple[G, ...]


@dataclass(frozen=True, slots=True)
class GOr(G):
    items: tuple[G, ...]


@dataclass(frozen=True, slots=True)
class GCmp(G):
    op: str
    a: G
    b: G


@dataclass(frozen=True, slots=True)
class GArith(G):
    op: str
    a: G
    b: G


@dataclass(frozen=True, slots=True)
class GIte(G):
    cond: G
    then: G
    other: G


TRUE = GConst(1, "b")
FALSE = GConst(0, "b")


def gbool(value: bool) -> GConst:
    return TRUE if value else FALSE


def gint(value: int) -> GConst:
    return GConst(int(value), "i")


def mk_not(a: G) -> G:
    if isinstance(a, GConst):
        return gbool(not a.value)
    if isinstance(a, GNot):
        return a.arg
    if isinstance(a, GCmp) and a.op in ("==", "!="):
        return GCmp("!=" if a.op == "==" else "==", a.a, a.b)
    return GNot(a)


def _flatten(items: list[G] | tuple[G, ...], cls: type) -> list[G]:
    out: list[G] = []
    for it in items:
        if isinstance(it, cls):
            out.extend(it.items)  # type: ignore[attr-defined]
        else:
            out.append(it)
    return out


def mk_and(items: list[G] | tuple[G, ...]) -> G:
    out: list[G] = []
    seen: set[G] = set()
    for it in _flatten(items, GAnd):
        if it == TRUE:
            continue
        if it == FALSE:
            return FALSE
        if it in seen:
            continue
        if mk_not(it) in seen:
            return FALSE
        seen.add(it)
        out.append(it)
    if not out:
        return TRUE
    return out[0] if len(out) == 1 else GAnd(tuple(out))


def mk_or(items: list[G] | tuple[G, ...]) -> G:
    out: list[G] = []
    seen: set[G] = set()
    for it in _flatten(items, GOr):
        if it == FALSE:
            continue
        if it == TRUE:
            return TRUE
        if it in seen:
            continue
        if mk_not(it) in seen:
            return TRUE
        seen.add(it)
        out.append(it)
    if not out:
        return FALSE
    return out[0] if len(out) == 1 else GOr(tuple(out))


def mk_implies(a: G, b: G) -> G:
    return mk_or([mk_not(a), b])


_CMP = {
    "==": lambda x, y: x == y,
    "!=": lambda x, y: x != y,
    "<": lambda x, y: x < y,
    "<=": lambda x, y: x <= y,
    ">": lambda x, y: x > y,
    ">=": lambda x, y: x >= y,
}


def mk_cmp(op: str, a: G, b: G, *, boolean: bool = False) -> G:
    if isinstance(a, GConst) and isinstance(b, GConst):
        return gbool(_CMP[op](a.value, b.value))
    if a == b:
        return gbool(op in ("==", "<=", ">="))
    if boolean and op in ("==", "!="):
        # x == true -> x, x == false -> not x (and the mirrored forms)
        if isinstance(b, GConst):
            a, b = b, a
        if isinstance(a, GConst):
            positive = bool(a.value) == (op == "==")
            return b if positive else mk_not(b)
        if op == "==":
            return mk_or([mk_and([a, b]), mk_and([mk_not(a), mk_not(b)])])
        return mk_or([mk_and([a, mk_not(b)]), mk_and([mk_not(a), b])])
    return GCmp(op, a, b)


def mk_arith(op: str, a: G, b: G) -> G:
    if isinstance(a, GConst) and isinstance(b, GConst):
        if op == "+":
            return gint(a.value + b.value)
        if op == "-":
            return gint(a.value - b.value)
        return gint(a.value * b.value)
    if op == "+" and a == gint(0):
        return b
    if op in ("+", "-") and b == gint(0):
        return a
    if op == "*":
        if gint(0) in (a, b):
            return gint(0)
        if a == gint(1):
            return b
        if b == gint(1):
            return a
    return GArith(op, a, b)


def mk_ite(c: G, a: G, b: G) -> G:
    if c == TRUE:
        return a
    if c == FALSE:
        return b
    if a == b:
        return a
    if a == TRUE and b == FALSE:
        return c
    if a == FALSE and b == TRUE:
        return mk_not(c)
    if a == TRUE and isinstance(b, GConst) is False and _is_boolish(b):
        return mk_or([c, b])
    if b == FALSE and _is_boolish(a):
        return mk_and([c, a])
    return GIte(c, a, b)


def _is_boolish(g: G) -> bool:
    return isinstance(g, (GNot, GAnd, GOr, GCmp)) or (isinstance(g, GConst) and g.kind == "b")


def slots_of(g: G) -> frozenset[int]:
    """Every slot read by ``g``."""
    out: set[int] = set()
    stack = [g]
    while stack:
        n = stack.pop()
        if isinstance(n, GVar):
            out.add(n.slot)
        elif isinstance(n, GNot):
            stack.append(n.arg)
        elif isinstance(n, (GAnd, GOr)):
            stack.extend(n.items)
        elif isinstance(n, (GCmp, GArith)):
            stack.append(n.a)
            stack.append(n.b)
        elif isinstance(n, GIte):
            stack.extend((n.cond, n.then, n.other))
    return frozenset(out)


def substitute(g: G, values: dict[int, int]) -> G:
    """Replace the slots in ``values`` by constants and re-simplify (used for slicing)."""
    if isinstance(g, GVar):
        return g
    if isinstance(g, GConst):
        return g
    if isinstance(g, GNot):
        return mk_not(substitute(g.arg, values))
    if isinstance(g, GAnd):
        return mk_and([substitute(i, values) for i in g.items])
    if isinstance(g, GOr):
        return mk_or([substitute(i, values) for i in g.items])
    if isinstance(g, GCmp):
        return mk_cmp(g.op, substitute(g.a, values), substitute(g.b, values))
    if isinstance(g, GArith):
        return mk_arith(g.op, substitute(g.a, values), substitute(g.b, values))
    if isinstance(g, GIte):
        return mk_ite(substitute(g.cond, values), substitute(g.then, values), substitute(g.other, values))
    raise TypeError(type(g))


def evaluate(g: G, state: tuple[int, ...] | list[int]) -> int:
    """Reference interpreter (slow, used by tests and the monitor)."""
    if isinstance(g, GConst):
        return g.value
    if isinstance(g, GVar):
        return int(state[g.slot])
    if isinstance(g, GNot):
        return int(not evaluate(g.arg, state))
    if isinstance(g, GAnd):
        return int(all(evaluate(i, state) for i in g.items))
    if isinstance(g, GOr):
        return int(any(evaluate(i, state) for i in g.items))
    if isinstance(g, GCmp):
        return int(_CMP[g.op](evaluate(g.a, state), evaluate(g.b, state)))
    if isinstance(g, GArith):
        x, y = evaluate(g.a, state), evaluate(g.b, state)
        return x + y if g.op == "+" else x - y if g.op == "-" else x * y
    if isinstance(g, GIte):
        return evaluate(g.then if evaluate(g.cond, state) else g.other, state)
    raise TypeError(type(g))


def size_of(g: G) -> int:
    n, stack = 0, [g]
    while stack:
        x = stack.pop()
        n += 1
        if isinstance(x, GNot):
            stack.append(x.arg)
        elif isinstance(x, (GAnd, GOr)):
            stack.extend(x.items)
        elif isinstance(x, (GCmp, GArith)):
            stack.extend((x.a, x.b))
        elif isinstance(x, GIte):
            stack.extend((x.cond, x.then, x.other))
    return n


# =========================================================================== layout


@dataclass(frozen=True)
class Slot:
    id: int
    var: str
    idx: tuple[str, ...]
    type: TypeRef
    ghost: bool
    domain_values: tuple[str, ...] = ()

    @property
    def name(self) -> str:
        return f"{self.var}[{', '.join(self.idx)}]" if self.idx else self.var

    def decode(self, value: int) -> bool | int | str:
        if self.type.kind == "bool":
            return bool(value)
        if self.type.kind == "int":
            return int(value)
        return self.domain_values[int(value)]

    def fmt(self, value: int) -> str:
        v = self.decode(value)
        if isinstance(v, bool):
            return "true" if v else "false"
        return str(v)

    @property
    def cardinality(self) -> int:
        if self.type.kind == "enum":
            return len(self.domain_values)
        return self.type.size


@dataclass
class Layout:
    slots: list[Slot]
    key_to_slot: dict[tuple[str, tuple[str, ...]], int]
    init: tuple[int, ...]

    def slot(self, var: str, idx: tuple[str, ...]) -> int:
        return self.key_to_slot[(var, idx)]

    def describe(self, state: tuple[int, ...], slots: list[int] | None = None) -> dict[str, object]:
        ids = range(len(self.slots)) if slots is None else slots
        return {self.slots[i].name: self.slots[i].decode(state[i]) for i in ids}

    def diff(self, before: tuple[int, ...], after: tuple[int, ...]) -> list[dict[str, Any]]:
        out = []
        for i, (a, b) in enumerate(zip(before, after, strict=True)):
            if a != b:
                s = self.slots[i]
                out.append({"var": s.name, "from": s.decode(a), "to": s.decode(b), "ghost": s.ghost})
        return out


# =========================================================================== ground model


@dataclass(frozen=True)
class Update:
    slot: int
    cond: G | None
    value: G


@dataclass
class GroundAction:
    id: int
    rule: str
    binding: tuple[tuple[str, str], ...]
    guard: G
    updates: tuple[Update, ...]
    label: str
    description: str
    actor: str | None
    essential: bool
    hint: str
    cost: float
    tags: tuple[str, ...]
    legitimate: bool = False
    guard_reads: frozenset[int] = field(default_factory=frozenset)
    writes: frozenset[int] = field(default_factory=frozenset)
    reads: frozenset[int] = field(default_factory=frozenset)

    @property
    def params(self) -> dict[str, str]:
        return dict(self.binding)


@dataclass
class Obligation:
    id: int
    invariant: str
    binding: tuple[tuple[str, str], ...]
    part: int
    holds: G
    reads: frozenset[int]

    @property
    def key(self) -> str:
        inner = ", ".join(f"{k}={v}" for k, v in self.binding)
        suffix = f"#{self.part}" if self.part else ""
        return f"{self.invariant}[{inner}]{suffix}" if inner else f"{self.invariant}{suffix}"


@dataclass
class GroundModel:
    model: Model
    layout: Layout
    actions: list[GroundAction]
    obligations: list[Obligation]
    by_invariant: dict[str, list[int]]
    trivial: dict[str, int]  # invariant -> number of obligations that folded to true
    action_index: dict[tuple[str, tuple[tuple[str, str], ...]], int]

    def find_action(self, rule: str, params: dict[str, str]) -> GroundAction | None:
        decl = self.model.actions.get(rule)
        if decl is None:
            return None
        key = (rule, tuple((p, str(params.get(p))) for p, _ in decl.params))
        idx = self.action_index.get(key)
        return None if idx is None else self.actions[idx]

    def state_space_log10(self) -> float:
        import math

        return sum(math.log10(s.cardinality) for s in self.layout.slots)


@dataclass
class Limits:
    max_slots: int = 20_000
    max_ground_actions: int = 50_000
    max_index_expansion: int = 4_096
    max_expr_nodes: int = 200_000


# =========================================================================== grounder


@dataclass(frozen=True)
class Ty:
    kind: str  # bool | int | enum | sym
    domain: str | None = None
    sym: str | None = None
    cands: tuple[str, ...] = ()

    def describe(self) -> str:
        if self.kind == "enum":
            return str(self.domain)
        if self.kind == "sym":
            return f"value '{self.sym}'"
        return self.kind


T_BOOL = Ty("bool")
T_INT = Ty("int")

Env = dict[str, tuple[int, str]]  # bound name -> (value index, domain)


def _ty_of(t: TypeRef) -> Ty:
    if t.kind == "enum":
        return Ty("enum", t.domain)
    return T_BOOL if t.kind == "bool" else T_INT


class Grounder:
    def __init__(self, model: Model, limits: Limits | None = None) -> None:
        self.m = model
        self.limits = limits or Limits()
        self.value_domains: dict[str, list[str]] = {}
        for d in model.domains.values():
            for v in d.values:
                self.value_domains.setdefault(v, []).append(d.name)
        self.layout = self._build_layout()
        self.consts = self._build_constants()
        self.path = ""

    # ----------------------------------------------------------- layout & constants
    def _index_tuples(self, index: list[str]) -> Iterator[tuple[str, ...]]:
        return itertools.product(*(self.m.domains[d].values for d in index))

    def _encode(self, t: TypeRef, value: object) -> int:
        if t.kind == "bool":
            return int(bool(value))
        if t.kind == "int":
            return int(value)  # type: ignore[call-overload]
        assert t.domain is not None
        return self.m.domains[t.domain].index_of(str(value))

    def _build_layout(self) -> Layout:
        total = 0
        for v in self.m.variables.values():
            n = 1
            for d in v.index:
                n *= len(self.m.domains[d].values)
            total += n
        if total > self.limits.max_slots:
            raise LimitExceeded(
                f"the model has {total} concrete state variables (limit {self.limits.max_slots}); "
                "reduce domain sizes or index dimensions"
            )
        slots: list[Slot] = []
        keys: dict[tuple[str, tuple[str, ...]], int] = {}
        init: list[int] = []
        for v in self.m.variables.values():
            dom_values = tuple(self.m.domains[v.type.domain].values) if v.type.kind == "enum" else ()  # type: ignore[index]
            for idx in self._index_tuples(v.index):
                sid = len(slots)
                slots.append(Slot(sid, v.name, idx, v.type, v.ghost, dom_values))
                keys[(v.name, idx)] = sid
                init.append(self._encode(v.type, v.values.get(idx, v.default)))
        return Layout(slots, keys, tuple(init))

    def _build_constants(self) -> dict[tuple[str, tuple[str, ...]], int]:
        out: dict[tuple[str, tuple[str, ...]], int] = {}
        for c in self.m.constants.values():
            for idx in self._index_tuples(c.index):
                out[(c.name, idx)] = self._encode(c.type, c.values.get(idx, c.default))
        return out

    # ----------------------------------------------------------- errors
    def err(self, message: str, node: ast.Expr | ast.Stmt | None, hint: str | None = None) -> ModelError:
        line, col = node.pos if node is not None else (None, None)
        return ModelError(message, path=self.path, line=line, col=col, hint=hint)

    # ----------------------------------------------------------- typing helpers
    def resolve(self, g: G, t: Ty, expected: Ty, node: ast.Expr) -> G:
        if t.kind == "sym":
            if expected.kind == "enum" and expected.domain in t.cands:
                return gint(self.m.domains[expected.domain].index_of(t.sym))  # type: ignore[arg-type]
            raise self.err(
                f"'{t.sym}' is ambiguous here (it belongs to {', '.join(t.cands)}); expected {expected.describe()}",
                node,
            )
        if t.kind != expected.kind or (t.kind == "enum" and t.domain != expected.domain):
            raise self.err(f"expected {expected.describe()} but found {t.describe()}", node)
        return g

    def unify(self, a: tuple[G, Ty], b: tuple[G, Ty], node: ast.Expr) -> tuple[G, G, Ty]:
        (ga, ta), (gb, tb) = a, b
        if ta.kind == "sym" and tb.kind == "sym":
            common = [d for d in ta.cands if d in tb.cands]
            if len(common) != 1:
                raise self.err(f"cannot tell which domain '{ta.sym}' and '{tb.sym}' belong to", node)
            t = Ty("enum", common[0])
            return self.resolve(ga, ta, t, node), self.resolve(gb, tb, t, node), t
        if ta.kind == "sym":
            return self.resolve(ga, ta, tb, node), gb, tb
        if tb.kind == "sym":
            return ga, self.resolve(gb, tb, ta, node), ta
        if ta.kind != tb.kind or (ta.kind == "enum" and ta.domain != tb.domain):
            raise self.err(f"cannot compare {ta.describe()} with {tb.describe()}", node)
        return ga, gb, ta

    def want_bool(self, e: ast.Expr, env: Env) -> G:
        g, t = self.expr(e, env)
        return self.resolve(g, t, T_BOOL, e)

    def want_int(self, e: ast.Expr, env: Env) -> G:
        g, t = self.expr(e, env)
        return self.resolve(g, t, T_INT, e)

    def bind(self, var: str, domain: str, env: Env, node: ast.Expr | ast.Stmt) -> list[Env]:
        if domain not in self.m.domains:
            raise self.err(f"unknown domain '{domain}'", node, _suggest(domain, self.m.domains))
        if var in env or var in self.m.variables or var in self.m.constants or var in self.value_domains:
            raise self.err(f"'{var}' is already defined; pick another name", node)
        return [{**env, var: (i, domain)} for i in range(len(self.m.domains[domain].values))]

    # ----------------------------------------------------------- expressions
    def expr(self, e: ast.Expr, env: Env) -> tuple[G, Ty]:  # noqa: C901 - a dispatcher
        if isinstance(e, ast.IntLit):
            return gint(e.value), T_INT
        if isinstance(e, ast.BoolLit):
            return gbool(e.value), T_BOOL
        if isinstance(e, ast.Name):
            return self.name(e, env)
        if isinstance(e, ast.Index):
            return self.index(e, env)
        if isinstance(e, ast.Unary):
            if e.op == "not":
                return mk_not(self.want_bool(e.operand, env)), T_BOOL
            return mk_arith("-", gint(0), self.want_int(e.operand, env)), T_INT
        if isinstance(e, ast.Binary):
            op = e.op
            if op in ("and", "or", "=>"):
                a, b = self.want_bool(e.left, env), self.want_bool(e.right, env)
                if op == "and":
                    return mk_and([a, b]), T_BOOL
                if op == "or":
                    return mk_or([a, b]), T_BOOL
                return mk_implies(a, b), T_BOOL
            if op in ("==", "!="):
                ga, gb, t = self.unify(self.expr(e.left, env), self.expr(e.right, env), e)
                return mk_cmp(op, ga, gb, boolean=t.kind == "bool"), T_BOOL
            if op in ("<", "<=", ">", ">="):
                return mk_cmp(op, self.want_int(e.left, env), self.want_int(e.right, env)), T_BOOL
            return mk_arith(op, self.want_int(e.left, env), self.want_int(e.right, env)), T_INT
        if isinstance(e, ast.Quant):
            envs = self.bind(e.var, e.domain, env, e)
            bodies = [self.want_bool(e.body, en) for en in envs]
            if e.kind == "forall":
                return mk_and(bodies), T_BOOL
            if e.kind == "exists":
                return mk_or(bodies), T_BOOL
            total: G = gint(0)
            for b in bodies:
                total = mk_arith("+", total, mk_ite(b, gint(1), gint(0)))
            return total, T_INT
        if isinstance(e, ast.SetIn):
            left = self.expr(e.element, env)
            options = []
            for item in e.items:
                ga, gb, t = self.unify(left, self.expr(item, env), item)
                options.append(mk_cmp("==", ga, gb, boolean=t.kind == "bool"))
            return mk_or(options), T_BOOL
        if isinstance(e, ast.Ite):
            c = self.want_bool(e.cond, env)
            ga, gb, t = self.unify(self.expr(e.then, env), self.expr(e.other, env), e)
            return mk_ite(c, ga, gb), t
        raise self.err(f"unsupported expression {type(e).__name__}", e)

    def name(self, e: ast.Name, env: Env) -> tuple[G, Ty]:
        n = e.id
        if n in env:
            idx, dom = env[n]
            return gint(idx), Ty("enum", dom)
        if n in self.m.variables:
            v = self.m.variables[n]
            if v.index:
                raise self.err(f"'{n}' is indexed by {', '.join(v.index)}; write {n}[...]", e)
            return GVar(self.layout.slot(n, ())), _ty_of(v.type)
        if n in self.m.constants:
            c = self.m.constants[n]
            if c.index:
                raise self.err(f"'{n}' is indexed by {', '.join(c.index)}; write {n}[...]", e)
            return self._const_value(c.type, self.consts[(n, ())]), _ty_of(c.type)
        if n in self.value_domains:
            cands = self.value_domains[n]
            if len(cands) == 1:
                return gint(self.m.domains[cands[0]].index_of(n)), Ty("enum", cands[0])
            return gint(-1), Ty("sym", sym=n, cands=tuple(cands))
        if n in self.m.domains:
            raise self.err(f"'{n}' is a domain, not a value", e, "quantify over it: forall x in " + n)
        options = list(env) + list(self.m.variables) + list(self.m.constants) + list(self.value_domains)
        raise self.err(f"unknown name '{n}'", e, _suggest(n, options))

    @staticmethod
    def _const_value(t: TypeRef, raw: int) -> G:
        return gbool(bool(raw)) if t.kind == "bool" else gint(raw)

    def index(self, e: ast.Index, env: Env) -> tuple[G, Ty]:
        decl = self.m.variables.get(e.base) or self.m.constants.get(e.base)
        if decl is None:
            options = list(self.m.variables) + list(self.m.constants)
            raise self.err(f"unknown variable or constant '{e.base}'", e, _suggest(e.base, options))
        if len(e.args) != len(decl.index):
            raise self.err(
                f"'{e.base}' takes {len(decl.index)} index(es) ({', '.join(decl.index) or 'none'}), got {len(e.args)}",
                e,
            )
        is_var = e.base in self.m.variables
        args = self._ground_index_args(e, env, decl.index)
        out_t = _ty_of(decl.type)

        def leaf(idx: tuple[str, ...]) -> G:
            if is_var:
                return GVar(self.layout.slot(e.base, idx))
            return self._const_value(decl.type, self.consts[(e.base, idx)])

        return self._expand_dynamic(args, decl.index, leaf, e), out_t

    def _ground_index_args(self, e: ast.Index, env: Env, index: list[str]) -> list[G]:
        out = []
        for arg, dom in zip(e.args, index, strict=True):
            g, t = self.expr(arg, env)
            out.append(self.resolve(g, t, Ty("enum", dom), arg))
        return out

    def _expand_dynamic(self, args: list[G], index: list[str], leaf, node: ast.Expr) -> G:  # type: ignore[no-untyped-def]
        """Index with possibly non-constant arguments: expand into an if-then-else chain."""
        values = [self.m.domains[d].values for d in index]
        dynamic = [i for i, a in enumerate(args) if not isinstance(a, GConst)]
        if not dynamic:
            return leaf(tuple(values[i][a.value] for i, a in enumerate(args)))  # type: ignore[attr-defined]
        combos = list(itertools.product(*(range(len(values[i])) for i in dynamic)))
        if len(combos) > self.limits.max_index_expansion:
            raise self.err("dynamic index expands to too many cases", node)
        result: G | None = None
        for combo in reversed(combos):
            picked = [a.value if isinstance(a, GConst) else 0 for a in args]
            for pos, val in zip(dynamic, combo, strict=True):
                picked[pos] = val
            value = leaf(tuple(values[i][picked[i]] for i in range(len(args))))
            if result is None:
                result = value  # last case is the default: the domain is exhausted
                continue
            cond = mk_and([mk_cmp("==", args[p], gint(v)) for p, v in zip(dynamic, combo, strict=True)])
            result = mk_ite(cond, value, result)
        assert result is not None
        return result

    # ----------------------------------------------------------- statements
    def stmts(
        self,
        body: tuple[ast.Stmt, ...],
        env: Env,
        cond: G,
        updates: list[Update],
        guards: list[G],
    ) -> None:
        for s in body:
            if isinstance(s, ast.Assign):
                self.assign(s, env, cond, updates, guards)
            elif isinstance(s, ast.ForallStmt):
                for en in self.bind(s.var, s.domain, env, s):
                    self.stmts(s.body, en, cond, updates, guards)
            elif isinstance(s, ast.IfStmt):
                c = self.want_bool(s.cond, env)
                self.stmts(s.then, env, mk_and([cond, c]), updates, guards)
                self.stmts(s.other, env, mk_and([cond, mk_not(c)]), updates, guards)
            else:  # pragma: no cover - parser only builds the three kinds
                raise self.err("unsupported statement", s)

    def assign(self, s: ast.Assign, env: Env, cond: G, updates: list[Update], guards: list[G]) -> None:
        target = s.target
        base = target.id if isinstance(target, ast.Name) else target.base
        if base in self.m.constants:
            raise self.err(f"'{base}' is a constant and cannot be assigned", s)
        if base in env:
            raise self.err(f"'{base}' is a parameter and cannot be assigned", s)
        decl = self.m.variables.get(base)
        if decl is None:
            raise self.err(f"unknown variable '{base}'", s, _suggest(base, self.m.variables))
        g, t = self.expr(s.value, env)
        value = self.resolve(g, t, _ty_of(decl.type), s.value)
        if isinstance(target, ast.Name):
            if decl.index:
                raise self.err(f"'{base}' is indexed; write {base}[...] := ...", s)
            cases = [(cond, self.layout.slot(base, ()))]
        else:
            if len(target.args) != len(decl.index):
                raise self.err(f"'{base}' takes {len(decl.index)} index(es)", s)
            args = self._ground_index_args(target, env, decl.index)
            cases = self._target_cases(base, decl.index, args, cond, target)
        for case_cond, slot in cases:
            if case_cond == FALSE:
                continue
            if decl.type.kind == "int":
                in_range = mk_and([mk_cmp(">=", value, gint(decl.type.lo)), mk_cmp("<=", value, gint(decl.type.hi))])
                guards.append(mk_implies(case_cond, in_range))
            updates.append(Update(slot, None if case_cond == TRUE else case_cond, value))

    def _target_cases(self, base: str, index: list[str], args: list[G], cond: G, node: ast.Expr) -> list[tuple[G, int]]:
        values = [self.m.domains[d].values for d in index]
        dynamic = [i for i, a in enumerate(args) if not isinstance(a, GConst)]
        combos = list(itertools.product(*(range(len(values[i])) for i in dynamic)))
        if len(combos) > self.limits.max_index_expansion:
            raise self.err("dynamic assignment target expands to too many cases", node)
        cases = []
        for combo in combos:
            picked = [a.value if isinstance(a, GConst) else 0 for a in args]
            for pos, val in zip(dynamic, combo, strict=True):
                picked[pos] = val
            eqs = [mk_cmp("==", args[p], gint(v)) for p, v in zip(dynamic, combo, strict=True)]
            slot = self.layout.slot(base, tuple(values[i][picked[i]] for i in range(len(args))))
            cases.append((mk_and([cond, *eqs]), slot))
        return cases

    # ----------------------------------------------------------- actions
    def ground_actions(self) -> list[GroundAction]:
        total = 0
        for a in self.m.actions.values():
            n = 1
            for _, d in a.params:
                n *= len(self.m.domains[d].values)
            total += n
        if total > self.limits.max_ground_actions:
            raise LimitExceeded(f"the model expands to {total} concrete actions (limit {self.limits.max_ground_actions})")
        out: list[GroundAction] = []
        for decl in self.m.actions.values():
            out.extend(self._ground_action(decl, len(out)))
        return out

    def _ground_action(self, decl: ActionDecl, start: int) -> list[GroundAction]:
        names = [p for p, _ in decl.params]
        doms = [d for _, d in decl.params]
        result: list[GroundAction] = []
        for combo in itertools.product(*(range(len(self.m.domains[d].values)) for d in doms)):
            env: Env = {n: (i, d) for n, i, d in zip(names, combo, doms, strict=True)}
            binding = tuple((n, self.m.domains[d].values[i]) for n, i, d in zip(names, combo, doms, strict=True))
            self.path = f"actions.{decl.name}.guard"
            guard = self.want_bool(decl.guard, env) if decl.guard is not None else TRUE
            self.path = f"actions.{decl.name}.effect"
            updates: list[Update] = []
            range_guards: list[G] = []
            self.stmts(decl.effect, env, TRUE, updates, range_guards)
            full_guard = mk_and([guard, *range_guards])
            if full_guard == FALSE:
                continue
            updates = [u for u in updates if not (u.cond is None and u.value == GVar(u.slot))]
            guard_reads = slots_of(full_guard)
            reads = set(guard_reads)
            for u in updates:
                reads |= slots_of(u.value)
                if u.cond is not None:
                    reads |= slots_of(u.cond)
            labels = {n: self.m.value_label(d, v) for (n, v), d in zip(binding, doms, strict=True)}
            label = f"{decl.name}({', '.join(f'{k}={v}' for k, v in binding)})" if binding else decl.name
            description = decl.description or label
            for k, v in labels.items():
                description = description.replace("{" + k + "}", v)
            legitimate = False
            if decl.legitimate is not None:
                self.path = f"actions.{decl.name}.legitimate"
                lg = self.want_bool(decl.legitimate, env)
                legitimate = isinstance(lg, GConst) and bool(lg.value)
            actor = None
            if decl.actor == "environment":
                actor = "environment"
            elif decl.actor:
                actor = dict(binding)[decl.actor]
            result.append(
                GroundAction(
                    id=start + len(result),
                    rule=decl.name,
                    binding=binding,
                    guard=full_guard,
                    updates=tuple(updates),
                    label=label,
                    description=description,
                    actor=actor,
                    essential=decl.essential,
                    hint=decl.hint,
                    cost=decl.cost,
                    tags=tuple(decl.tags),
                    legitimate=legitimate,
                    guard_reads=guard_reads,
                    writes=frozenset(u.slot for u in updates),
                    reads=frozenset(reads),
                )
            )
        return result

    # ----------------------------------------------------------- invariants
    def ground_invariant(self, inv: InvariantDecl, start: int) -> tuple[list[Obligation], int]:
        self.path = f"invariants.{inv.name}.{inv.kind}"
        found: list[tuple[tuple[tuple[str, str], ...], G]] = []
        split_q = "forall" if inv.kind == "always" else "exists"
        split_op = "and" if inv.kind == "always" else "or"

        def split(e: ast.Expr, env: Env, binding: tuple[tuple[str, str], ...]) -> None:
            if isinstance(e, ast.Quant) and e.kind == split_q:
                for en in self.bind(e.var, e.domain, env, e):
                    value = self.m.domains[e.domain].values[en[e.var][0]]
                    split(e.body, en, (*binding, (e.var, value)))
                return
            if isinstance(e, ast.Binary) and e.op == split_op:
                split(e.left, env, binding)
                split(e.right, env, binding)
                return
            g = self.want_bool(e, env)
            found.append((binding, g if inv.kind == "always" else mk_not(g)))

        split(inv.expr, {}, ())
        obligations: list[Obligation] = []
        trivial = 0
        parts: dict[tuple[tuple[str, str], ...], int] = {}
        for binding, g in found:
            if g == TRUE:
                trivial += 1
                continue
            part = parts.get(binding, 0)
            parts[binding] = part + 1
            obligations.append(Obligation(start + len(obligations), inv.name, binding, part, g, slots_of(g)))
        return obligations, trivial


def ground(model: Model, limits: Limits | None = None) -> GroundModel:
    """Ground ``model`` (see the module docstring)."""
    g = Grounder(model, limits)
    actions = g.ground_actions()
    obligations: list[Obligation] = []
    by_inv: dict[str, list[int]] = {}
    trivial: dict[str, int] = {}
    for inv in model.invariants.values():
        obs, triv = g.ground_invariant(inv, len(obligations))
        by_inv[inv.name] = [o.id for o in obs]
        trivial[inv.name] = triv
        obligations.extend(obs)
    index = {(a.rule, a.binding): a.id for a in actions}
    return GroundModel(model, g.layout, actions, obligations, by_inv, trivial, index)
