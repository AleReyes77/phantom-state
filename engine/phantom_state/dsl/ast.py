"""Surface syntax tree of the Phantom Modeling Language (PML).

Expressions appear in guards and invariants; statements appear in action effects.
Every node keeps the position where it was written so errors can point at it.
The ``to_source`` functions print nodes back as PML; ``parse(to_source(x)) == x``
(ignoring positions) is checked by the property-based tests.
"""

from __future__ import annotations

from dataclasses import dataclass, field

Pos = tuple[int, int]  # (line, column), both 1-based


@dataclass(frozen=True)
class Expr:
    pos: Pos = field(default=(1, 1), compare=False, kw_only=True)


@dataclass(frozen=True)
class IntLit(Expr):
    value: int


@dataclass(frozen=True)
class BoolLit(Expr):
    value: bool


@dataclass(frozen=True)
class Name(Expr):
    """A bare identifier: parameter, bound variable, scalar variable/constant or value."""

    id: str


@dataclass(frozen=True)
class Index(Expr):
    """``base[a, b]`` — indexed variable or constant."""

    base: str
    args: tuple[Expr, ...]


@dataclass(frozen=True)
class Unary(Expr):
    op: str  # "not" | "-"
    operand: Expr


@dataclass(frozen=True)
class Binary(Expr):
    op: str  # and or => == != < <= > >= + - *
    left: Expr
    right: Expr


@dataclass(frozen=True)
class Quant(Expr):
    """``forall x in D: body`` / ``exists x in D: body`` / ``count(x in D: body)``."""

    kind: str  # "forall" | "exists" | "count"
    var: str
    domain: str
    body: Expr


@dataclass(frozen=True)
class SetIn(Expr):
    """``x in {a, b, c}``."""

    element: Expr
    items: tuple[Expr, ...]


@dataclass(frozen=True)
class Ite(Expr):
    """``if c then a else b``."""

    cond: Expr
    then: Expr
    other: Expr


# --------------------------------------------------------------------------- statements


@dataclass(frozen=True)
class Stmt:
    pos: Pos = field(default=(1, 1), compare=False, kw_only=True)


@dataclass(frozen=True)
class Assign(Stmt):
    target: Name | Index
    value: Expr


@dataclass(frozen=True)
class ForallStmt(Stmt):
    var: str
    domain: str
    body: tuple[Stmt, ...]


@dataclass(frozen=True)
class IfStmt(Stmt):
    cond: Expr
    then: tuple[Stmt, ...]
    other: tuple[Stmt, ...] = ()


# --------------------------------------------------------------------------- printing

_PREC = {
    "=>": 1,
    "or": 2,
    "and": 3,
    "not": 4,
    "==": 5,
    "!=": 5,
    "<": 5,
    "<=": 5,
    ">": 5,
    ">=": 5,
    "in": 5,
    "+": 6,
    "-": 6,
    "*": 7,
    "neg": 8,
}


def _prec(e: Expr) -> int:
    if isinstance(e, Binary):
        return _PREC[e.op]
    if isinstance(e, Unary):
        return _PREC["not"] if e.op == "not" else _PREC["neg"]
    if isinstance(e, SetIn):
        return _PREC["in"]
    if isinstance(e, (Quant, Ite)) and not (isinstance(e, Quant) and e.kind == "count"):
        return 0
    return 9


def to_source(e: Expr) -> str:
    """Print an expression as PML with the minimum parentheses needed."""
    if isinstance(e, IntLit):
        return str(e.value)
    if isinstance(e, BoolLit):
        return "true" if e.value else "false"
    if isinstance(e, Name):
        return e.id
    if isinstance(e, Index):
        return f"{e.base}[{', '.join(to_source(a) for a in e.args)}]"
    if isinstance(e, Unary):
        inner = _wrap(e.operand, _prec(e) + (0 if e.op == "not" else 0), strict=False)
        return f"not {inner}" if e.op == "not" else f"-{inner}"
    if isinstance(e, Binary):
        p = _PREC[e.op]
        if e.op == "=>":  # right associative
            return f"{_wrap(e.left, p, strict=True)} => {_wrap(e.right, p, strict=False)}"
        if p == 5:  # comparisons are non associative
            return f"{_wrap(e.left, p, strict=True)} {e.op} {_wrap(e.right, p, strict=True)}"
        return f"{_wrap(e.left, p, strict=False)} {e.op} {_wrap(e.right, p, strict=True)}"
    if isinstance(e, SetIn):
        items = ", ".join(to_source(i) for i in e.items)
        return f"{_wrap(e.element, 5, strict=True)} in {{{items}}}"
    if isinstance(e, Quant):
        if e.kind == "count":
            return f"count({e.var} in {e.domain}: {to_source(e.body)})"
        return f"{e.kind} {e.var} in {e.domain}: {to_source(e.body)}"
    if isinstance(e, Ite):
        return f"if {to_source(e.cond)} then {to_source(e.then)} else {to_source(e.other)}"
    raise TypeError(f"unknown expression node {type(e).__name__}")


def _wrap(e: Expr, parent: int, *, strict: bool) -> str:
    text = to_source(e)
    p = _prec(e)
    if p < parent or (strict and p == parent) or p == 0:
        return f"({text})"
    return text


def stmt_to_source(s: Stmt, indent: int = 0) -> str:
    pad = "  " * indent
    if isinstance(s, Assign):
        return f"{pad}{to_source(s.target)} := {to_source(s.value)}"
    if isinstance(s, ForallStmt):
        body = "\n".join(stmt_to_source(b, indent + 1) for b in s.body)
        return f"{pad}forall {s.var} in {s.domain} {{\n{body}\n{pad}}}"
    if isinstance(s, IfStmt):
        then = "\n".join(stmt_to_source(b, indent + 1) for b in s.then)
        text = f"{pad}if {to_source(s.cond)} {{\n{then}\n{pad}}}"
        if s.other:
            other = "\n".join(stmt_to_source(b, indent + 1) for b in s.other)
            text += f" else {{\n{other}\n{pad}}}"
        return text
    raise TypeError(f"unknown statement node {type(s).__name__}")
