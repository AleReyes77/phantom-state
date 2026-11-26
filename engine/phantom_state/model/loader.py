"""Load models from YAML/JSON text or Python dictionaries and validate them."""

from __future__ import annotations

import difflib
import hashlib
import re
from pathlib import Path
from typing import Any

import yaml

from ..dsl import parse_expr, parse_statements
from ..dsl.lexer import KEYWORDS
from ..errors import ModelError
from .schema import (
    SEVERITIES,
    ActionDecl,
    ConstDecl,
    Domain,
    InvariantDecl,
    Model,
    TypeRef,
    VarDecl,
)

MAX_MODEL_BYTES = 1_000_000
IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
INT_TYPE_RE = re.compile(r"^int\s*\[\s*(-?\d+)\s*\.\.\s*(-?\d+)\s*\]$")
TOP_LEVEL_KEYS = {
    "phantom",
    "name",
    "description",
    "domains",
    "constants",
    "variables",
    "actions",
    "invariants",
    "security",
    "meta",
}


# --------------------------------------------------------------------------- YAML


class _SafeNoAliasLoader(yaml.SafeLoader):
    """SafeLoader that rejects aliases (billion-laughs) and duplicate keys."""

    def compose_node(self, parent: Any, index: Any) -> Any:  # type: ignore[override]
        if self.check_event(yaml.AliasEvent):
            event = self.peek_event()
            raise ModelError(
                "YAML aliases are not allowed in models",
                line=event.start_mark.line + 1,
                col=event.start_mark.column + 1,
            )
        return super().compose_node(parent, index)

    def construct_mapping(self, node: Any, deep: bool = False) -> Any:  # type: ignore[override]
        seen: set[Any] = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            try:
                hashable = key in seen
            except TypeError:
                hashable = False
            if hashable:
                raise ModelError(
                    f"duplicate key {key!r}",
                    line=key_node.start_mark.line + 1,
                    col=key_node.start_mark.column + 1,
                )
            try:
                seen.add(key)
            except TypeError:
                pass
        return super().construct_mapping(node, deep=deep)


def parse_yaml(text: str) -> Any:
    if len(text.encode("utf-8")) > MAX_MODEL_BYTES:
        raise ModelError(f"model is larger than {MAX_MODEL_BYTES // 1000} KB")
    try:
        return yaml.load(text, Loader=_SafeNoAliasLoader)  # noqa: S506 - safe loader subclass
    except ModelError:
        raise
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        raise ModelError(
            f"invalid YAML: {getattr(exc, 'problem', None) or exc}",
            line=(mark.line + 1) if mark else None,
            col=(mark.column + 1) if mark else None,
        ) from None


def _line_index(text: str) -> dict[str, int]:
    """Map dotted paths like ``invariants.no_leak`` to their 1-based line."""
    lines: dict[str, int] = {}
    try:
        root = yaml.compose(text, Loader=_SafeNoAliasLoader)  # noqa: S506
    except Exception:  # noqa: BLE001 - best effort only
        return lines

    def walk(node: Any, prefix: str, depth: int) -> None:
        if depth > 4 or not isinstance(node, yaml.MappingNode):
            return
        for key_node, value_node in node.value:
            if not isinstance(key_node, yaml.ScalarNode):
                continue
            path = f"{prefix}.{key_node.value}" if prefix else str(key_node.value)
            lines[path] = key_node.start_mark.line + 1
            walk(value_node, path, depth + 1)

    walk(root, "", 0)
    return lines


# --------------------------------------------------------------------------- helpers


def _suggest(name: str, options: Any) -> str | None:
    match = difflib.get_close_matches(name, list(options), n=1, cutoff=0.6)
    return f"did you mean '{match[0]}'?" if match else None


def _ident(name: Any, path: str, what: str) -> str:
    if not isinstance(name, str) or not IDENT_RE.match(name) or name in KEYWORDS:
        raise ModelError(
            f"{what} {name!r} is not a valid identifier",
            path=path,
            hint="use letters, digits and '_' (quote values like 'yes'/'no' in YAML)",
        )
    return name


def _mapping(value: Any, path: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ModelError("expected a mapping", path=path)
    return value


def _text(value: Any, path: str) -> str:
    if value is None:
        return ""
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        raise ModelError("expected text", path=path)
    return str(value)


class _Builder:
    def __init__(self, data: dict[str, Any]) -> None:
        self.data = data
        self.domains: dict[str, Domain] = {}
        self.value_domains: dict[str, list[str]] = {}

    # ----------------------------------------------------------- domains
    def build_domains(self) -> dict[str, Domain]:
        raw = _mapping(self.data.get("domains"), "domains")
        for name, spec in raw.items():
            path = f"domains.{name}"
            _ident(name, path, "domain name")
            labels: dict[str, str] = {}
            if isinstance(spec, dict):
                values = spec.get("values")
                labels = {str(k): str(v) for k, v in _mapping(spec.get("labels"), path).items()}
            else:
                values = spec
            if not isinstance(values, list) or not values:
                raise ModelError("a domain needs a non-empty list of values", path=path)
            seen: set[str] = set()
            for v in values:
                _ident(v, path, "domain value")
                if v in seen:
                    raise ModelError(f"value '{v}' appears twice", path=path)
                seen.add(v)
                self.value_domains.setdefault(v, []).append(name)
            self.domains[name] = Domain(name, list(values), labels)
        return self.domains

    # ----------------------------------------------------------- types/values
    def parse_type(self, spec: Any, path: str) -> TypeRef:
        if not isinstance(spec, str):
            raise ModelError("type must be 'bool', 'int[lo..hi]' or a domain name", path=path)
        spec = spec.strip()
        if spec == "bool":
            return TypeRef("bool")
        m = INT_TYPE_RE.match(spec)
        if m:
            lo, hi = int(m.group(1)), int(m.group(2))
            if lo > hi:
                raise ModelError("empty integer range", path=path)
            if hi - lo > 10_000:
                raise ModelError("integer range is too large (max 10000 values)", path=path)
            return TypeRef("int", lo=lo, hi=hi)
        if spec in self.domains:
            return TypeRef("enum", domain=spec)
        raise ModelError(
            f"unknown type '{spec}'",
            path=path,
            hint=_suggest(spec, list(self.domains) + ["bool"]),
        )

    def check_value(self, ty: TypeRef, value: Any, path: str) -> Any:
        if ty.kind == "bool":
            if not isinstance(value, bool):
                raise ModelError(f"expected true/false, got {value!r}", path=path)
            return value
        if ty.kind == "int":
            if isinstance(value, bool) or not isinstance(value, int):
                raise ModelError(f"expected an integer, got {value!r}", path=path)
            if not ty.lo <= value <= ty.hi:
                raise ModelError(f"{value} is outside {ty.describe()}", path=path)
            return value
        assert ty.domain is not None
        dom = self.domains[ty.domain]
        if not isinstance(value, str) or value not in dom.values:
            raise ModelError(
                f"{value!r} is not a value of {ty.domain}",
                path=path,
                hint=_suggest(str(value), dom.values),
            )
        return value

    def default_for(self, ty: TypeRef) -> Any:
        if ty.kind == "bool":
            return False
        if ty.kind == "int":
            return 0 if ty.lo <= 0 <= ty.hi else ty.lo
        assert ty.domain is not None
        return self.domains[ty.domain].values[0]

    def parse_index(self, spec: Any, path: str) -> list[str]:
        if spec is None:
            return []
        if isinstance(spec, str):
            spec = [spec]
        if not isinstance(spec, list):
            raise ModelError("index must be a list of domain names", path=path)
        for d in spec:
            if d not in self.domains:
                raise ModelError(f"unknown domain '{d}' in index", path=path, hint=_suggest(str(d), self.domains))
        if len(spec) > 4:
            raise ModelError("at most 4 index dimensions are supported", path=path)
        return list(spec)

    def parse_entries(self, raw: Any, ty: TypeRef, index: list[str], path: str) -> dict[tuple[str, ...], Any]:
        """Parse ``{"alice.viewer": true}`` or the list shorthand ``[alice.viewer]``."""
        if raw is None:
            return {}
        if isinstance(raw, list):
            if ty.kind != "bool":
                raise ModelError("the list form is only allowed for bool values", path=path)
            raw = {str(k): True for k in raw}
        if not isinstance(raw, dict):
            raise ModelError("expected a mapping of index -> value", path=path)
        if not index:
            raise ModelError("scalar declarations take 'default', not per-index values", path=path)
        result: dict[tuple[str, ...], Any] = {}
        for key, value in raw.items():
            parts = tuple(str(key).split("."))
            if len(parts) != len(index):
                raise ModelError(f"key '{key}' needs {len(index)} part(s) separated by '.'", path=path)
            for part, dom in zip(parts, index, strict=True):
                if part not in self.domains[dom].values:
                    raise ModelError(
                        f"'{part}' is not a value of {dom}",
                        path=f"{path}.{key}",
                        hint=_suggest(part, self.domains[dom].values),
                    )
            result[parts] = self.check_value(ty, value, f"{path}.{key}")
        return result

    def parse_store(self, name: str, spec: Any, path: str, kind: str) -> dict[str, Any]:
        _ident(name, path, f"{kind} name")
        if isinstance(spec, str):
            spec = {"type": spec}
        spec = _mapping(spec, path)
        ty = self.parse_type(spec.get("type", "bool"), f"{path}.type")
        index = self.parse_index(spec.get("index"), f"{path}.index")
        default = spec.get("default", spec.get("init") if not isinstance(spec.get("init"), (dict, list)) else None)
        default = self.default_for(ty) if default is None else self.check_value(ty, default, f"{path}.default")
        entries_key = "init" if kind == "variable" else "values"
        entries = spec.get(entries_key)
        if not isinstance(entries, (dict, list)):
            entries = None
        values = self.parse_entries(entries, ty, index, f"{path}.{entries_key}")
        return {
            "name": name,
            "type": ty,
            "index": index,
            "default": default,
            "values": values,
            "description": _text(spec.get("description"), f"{path}.description"),
            "ghost": bool(spec.get("ghost", False)),
        }


def _parse_guard(raw: Any, path: str) -> tuple[Any, str]:
    if raw is None:
        return None, ""
    if isinstance(raw, list):
        parts = [_text(p, path) for p in raw if _text(p, path).strip()]
        if not parts:
            return None, ""
        source = " and ".join(f"({p})" for p in parts)
    elif isinstance(raw, bool):
        source = "true" if raw else "false"
    else:
        source = _text(raw, path)
    if not source.strip():
        return None, ""
    return parse_expr(source, path=path), source


def _literal(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _parse_effect(raw: Any, path: str) -> tuple[tuple[Any, ...], str]:
    if raw is None:
        return (), ""
    if isinstance(raw, dict):
        source = "\n".join(f"{k} := {_literal(v)}" for k, v in raw.items())
    elif isinstance(raw, list):
        source = "\n".join(_text(s, path) for s in raw)
    else:
        source = _text(raw, path)
    return parse_statements(source, path=path), source


def build_model(data: dict[str, Any], *, source_text: str = "", lines: dict[str, int] | None = None) -> Model:
    """Validate the IR dictionary ``data`` and build a :class:`Model`."""
    if not isinstance(data, dict):
        raise ModelError("a model must be a mapping at the top level")
    unknown = set(data) - TOP_LEVEL_KEYS
    if unknown:
        key = sorted(unknown)[0]
        raise ModelError(f"unknown top-level key '{key}'", hint=_suggest(key, TOP_LEVEL_KEYS))

    expanded = dict(data)
    meta: dict[str, Any] = dict(_mapping(data.get("meta"), "meta"))
    if "security" in data:
        from .security import expand_security

        generated = expand_security(data["security"])
        expanded = merge_ir(data, generated)
        meta = {**generated.get("meta", {}), **meta}
        expanded.pop("security", None)
        expanded["meta"] = meta

    b = _Builder(expanded)
    domains = b.build_domains()

    constants: dict[str, ConstDecl] = {}
    for name, spec in _mapping(expanded.get("constants"), "constants").items():
        fields = b.parse_store(name, spec, f"constants.{name}", "constant")
        fields.pop("ghost")
        constants[name] = ConstDecl(**fields)

    variables: dict[str, VarDecl] = {}
    for name, spec in _mapping(expanded.get("variables"), "variables").items():
        if name in constants:
            raise ModelError(f"'{name}' is both a constant and a variable", path=f"variables.{name}")
        variables[name] = VarDecl(**b.parse_store(name, spec, f"variables.{name}", "variable"))

    taken = set(domains) | set(constants) | set(variables)
    for name in list(constants) + list(variables):
        if name in b.value_domains:
            raise ModelError(f"'{name}' is used both as a declaration and as a domain value")

    actions: dict[str, ActionDecl] = {}
    for name, spec in _mapping(expanded.get("actions"), "actions").items():
        path = f"actions.{name}"
        _ident(name, path, "action name")
        spec = _mapping(spec, path)
        params: list[tuple[str, str]] = []
        for pname, pdom in _mapping(spec.get("params"), f"{path}.params").items():
            _ident(pname, f"{path}.params", "parameter name")
            if pdom not in domains:
                raise ModelError(
                    f"unknown domain '{pdom}' for parameter '{pname}'",
                    path=f"{path}.params",
                    hint=_suggest(str(pdom), domains),
                )
            if pname in taken or pname in b.value_domains:
                raise ModelError(
                    f"parameter '{pname}' shadows a declaration or a domain value",
                    path=f"{path}.params",
                )
            params.append((pname, pdom))
        guard, guard_src = _parse_guard(spec.get("guard"), f"{path}.guard")
        effect, effect_src = _parse_effect(spec.get("effect"), f"{path}.effect")
        legit, legit_src = _parse_guard(spec.get("legitimate"), f"{path}.legitimate")
        actor = spec.get("actor")
        if actor is not None and actor != "environment" and actor not in dict(params):
            raise ModelError(f"actor '{actor}' must be a parameter or 'environment'", path=f"{path}.actor")
        tags = spec.get("tags") or []
        if not isinstance(tags, list):
            raise ModelError("tags must be a list", path=f"{path}.tags")
        cost = spec.get("cost", 1)
        if isinstance(cost, bool) or not isinstance(cost, (int, float)) or cost <= 0:
            raise ModelError("cost must be a positive number", path=f"{path}.cost")
        actions[name] = ActionDecl(
            name=name,
            params=params,
            guard=guard,
            effect=effect,
            description=_text(spec.get("description"), f"{path}.description"),
            actor=actor,
            essential=bool(spec.get("essential", False)),
            hint=_text(spec.get("hint"), f"{path}.hint"),
            cost=float(cost),
            tags=[str(t) for t in tags],
            guard_source=guard_src,
            effect_source=effect_src,
            legitimate=legit,
            legitimate_source=legit_src,
        )

    invariants: dict[str, InvariantDecl] = {}
    for name, spec in _mapping(expanded.get("invariants"), "invariants").items():
        path = f"invariants.{name}"
        _ident(name, path, "invariant name")
        if isinstance(spec, str):
            spec = {"always": spec}
        spec = _mapping(spec, path)
        kinds = [k for k in ("always", "never") if k in spec]
        if len(kinds) != 1:
            raise ModelError("an invariant needs exactly one of 'always' or 'never'", path=path)
        kind = kinds[0]
        source = _text(spec[kind], f"{path}.{kind}")
        severity = str(spec.get("severity", "high")).lower()
        if severity not in SEVERITIES:
            raise ModelError(f"severity must be one of {', '.join(SEVERITIES)}", path=f"{path}.severity")
        invariants[name] = InvariantDecl(
            name=name,
            kind=kind,
            expr=parse_expr(source, path=f"{path}.{kind}"),
            severity=severity,
            category=_text(spec.get("category", "custom"), f"{path}.category"),
            description=_text(spec.get("description"), f"{path}.description"),
            title=_text(spec.get("title"), f"{path}.title"),
            recommendation=_text(spec.get("recommendation"), f"{path}.recommendation"),
            source=source,
        )
    if not invariants:
        raise ModelError("the model declares no invariants, so there is nothing to check")

    if lines:
        meta = {**meta, "lines": lines}
    name = _text(data.get("name") or "unnamed model", "name")
    return Model(
        name=name,
        description=_text(data.get("description"), "description"),
        domains=domains,
        constants=constants,
        variables=variables,
        actions=actions,
        invariants=invariants,
        meta=meta,
        source_text=source_text,
        expanded=expanded,
    )


def merge_ir(user: dict[str, Any], generated: dict[str, Any]) -> dict[str, Any]:
    """Merge IR sections generated by the security layer with hand-written ones."""
    merged: dict[str, Any] = {k: v for k, v in user.items() if k not in ("security",)}
    for section in ("domains", "constants", "variables", "actions", "invariants"):
        gen = generated.get(section) or {}
        mine = _mapping(user.get(section), section)
        for key in mine:
            if key in gen:
                raise ModelError(
                    f"'{key}' is generated by the security section; choose another name",
                    path=f"{section}.{key}",
                )
        merged[section] = {**gen, **mine}
    return merged


def load_model(source: str | dict[str, Any] | Path, *, path: str | None = None) -> Model:
    """Load a model from YAML/JSON text, a file path or an already parsed dict."""
    text = ""
    if isinstance(source, Path):
        text = source.read_text(encoding="utf-8")
        data = parse_yaml(text)
    elif isinstance(source, str):
        text = source
        data = parse_yaml(text)
    else:
        data = source
    if data is None:
        raise ModelError("the model is empty")
    lines = _line_index(text) if text else {}
    try:
        return build_model(data, source_text=text, lines=lines)
    except ModelError as exc:
        if exc.path and exc.line is None and exc.path in lines:
            raise type(exc)(exc.message, path=exc.path, line=lines[exc.path], hint=exc.hint) from None
        raise


def model_hash(model: Model) -> str:
    return hashlib.sha256(model.source_text.encode("utf-8")).hexdigest()[:16]
