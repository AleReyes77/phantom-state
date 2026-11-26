"""Validated in-memory representation of a model (the IR).

A model is a finite transition system:

* ``domains``    finite sets of named values (``User: [alice, bob]``)
* ``constants``  static facts, possibly indexed by domains (``grants[Role, Perm]``)
* ``variables``  the mutable state, possibly indexed (``session[User]``)
* ``actions``    parameterised transitions with a guard and an effect
* ``invariants`` properties every reachable state must satisfy
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..dsl import ast

SEVERITIES = ("critical", "high", "medium", "low", "info")


@dataclass(frozen=True)
class TypeRef:
    kind: str  # "bool" | "int" | "enum"
    domain: str | None = None
    lo: int = 0
    hi: int = 0

    @property
    def size(self) -> int:
        if self.kind == "bool":
            return 2
        if self.kind == "int":
            return self.hi - self.lo + 1
        raise ValueError("enum size depends on its domain")

    def describe(self) -> str:
        if self.kind == "bool":
            return "bool"
        if self.kind == "int":
            return f"int[{self.lo}..{self.hi}]"
        return str(self.domain)


BOOL = TypeRef("bool")


@dataclass
class Domain:
    name: str
    values: list[str]
    labels: dict[str, str] = field(default_factory=dict)

    def index_of(self, value: str) -> int:
        return self.values.index(value)

    def label(self, value: str) -> str:
        return self.labels.get(value, value)


@dataclass
class StoreDecl:
    """Shared fields of variables and constants."""

    name: str
    type: TypeRef
    index: list[str]
    default: Any
    values: dict[tuple[str, ...], Any]
    description: str = ""


@dataclass
class VarDecl(StoreDecl):
    ghost: bool = False


@dataclass
class ConstDecl(StoreDecl):
    pass


@dataclass
class ActionDecl:
    name: str
    params: list[tuple[str, str]]
    guard: ast.Expr | None
    effect: tuple[ast.Stmt, ...]
    description: str = ""
    actor: str | None = None  # parameter naming who performs the action, or "environment"
    essential: bool = False  # never proposed for removal by the remediation planner
    hint: str = ""  # how to harden this transition
    cost: float = 1.0
    tags: list[str] = field(default_factory=list)
    guard_source: str = ""
    effect_source: str = ""
    legitimate: ast.Expr | None = None  # static: is this instance part of intended use?
    legitimate_source: str = ""


@dataclass
class InvariantDecl:
    name: str
    kind: str  # "always" | "never"
    expr: ast.Expr
    severity: str = "high"
    category: str = "custom"
    description: str = ""
    title: str = ""
    recommendation: str = ""
    source: str = ""


@dataclass
class Model:
    name: str
    description: str
    domains: dict[str, Domain]
    constants: dict[str, ConstDecl]
    variables: dict[str, VarDecl]
    actions: dict[str, ActionDecl]
    invariants: dict[str, InvariantDecl]
    meta: dict[str, Any] = field(default_factory=dict)
    source_text: str = ""
    expanded: dict[str, Any] = field(default_factory=dict)  # the IR as plain data

    def value_label(self, domain: str, value: str) -> str:
        dom = self.domains.get(domain)
        return dom.label(value) if dom else value
