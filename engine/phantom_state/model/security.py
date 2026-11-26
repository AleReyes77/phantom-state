"""The security layer: describe a system in security terms, get a formal model.

Instead of writing variables and actions by hand you describe *tenants, roles,
users, resources, services, stores (caches, queues, logs) and endpoints*. This
module expands that description into the plain IR (domains, constants,
variables, actions, invariants) understood by every engine. ``phantom expand``
prints the generated IR so nothing is hidden.

Each hop between services is modelled as an *in-flight request* that carries
the identity chosen by the sender (the end user, or the sender's own service
account). That makes races between hops (a role revoked while a request is in
flight) and confused-deputy situations explicit states of the system.

Generated invariants (only the ones that apply to the description):

``no_unauthorized_disclosure``  a user ends up knowing data they were never entitled to
``no_cross_tenant_disclosure``  a user obtains data that belongs to another tenant
``no_unauthorized_modification`` a resource is modified on behalf of someone without write access
``no_privilege_escalation``     a user holds a role that was never assigned
``no_stale_authorization``      a request is authorised by a session snapshot after the permission was revoked
``no_confused_deputy``          a service uses its own privileges for a caller who lacks them
"""

from __future__ import annotations

import re
from typing import Any

from ..dsl.lexer import KEYWORDS
from ..errors import ModelError

SCOPES = ("global", "tenant", "user")
SENSITIVITY = ("low", "medium", "high", "critical")
RESERVED = KEYWORDS | {
    "user",
    "resource",
    "role",
    "none",
    "active",
    "nobody",
    "_role",
    "_t",
    "_x",
}
ALL_CHECKS = (
    "no_unauthorized_disclosure",
    "no_cross_tenant_disclosure",
    "no_unauthorized_modification",
    "no_privilege_escalation",
    "no_stale_authorization",
    "no_confused_deputy",
)


def _sid(raw: Any, path: str) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise ModelError(f"expected a name, got {raw!r}", path=path)
    s = re.sub(r"[^A-Za-z0-9_]", "_", raw.strip())
    if s[0].isdigit():
        s = "_" + s
    return s


def _map(value: Any, path: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ModelError("expected a mapping", path=path)
    return value


def _list(value: Any, path: str) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if not isinstance(value, list):
        raise ModelError("expected a list", path=path)
    return value


class _Names:
    """Sanitised identifiers per kind, with the original spelling kept as a label."""

    def __init__(self) -> None:
        self.kinds: dict[str, dict[str, str]] = {}  # kind -> original -> id
        self.used: set[str] = set()

    def add(self, kind: str, original: str, path: str) -> str:
        table = self.kinds.setdefault(kind, {})
        if original in table:
            raise ModelError(f"'{original}' is declared twice", path=path)
        ident = _sid(original, path)
        if ident in RESERVED:
            ident = ident + "_"
        base, n = ident, 2
        while ident in self.used:
            ident = f"{base}_{n}"
            n += 1
        self.used.add(ident)
        table[original] = ident
        return ident

    def get(self, kind: str, original: Any, path: str) -> str:
        table = self.kinds.get(kind, {})
        if not isinstance(original, str) or original not in table:
            import difflib

            match = difflib.get_close_matches(str(original), list(table), n=1)
            raise ModelError(
                f"unknown {kind} '{original}'",
                path=path,
                hint=f"did you mean '{match[0]}'?" if match else None,
            )
        return table[original]

    def labels(self, kind: str) -> dict[str, str]:
        return {ident: orig for orig, ident in self.kinds.get(kind, {}).items() if ident != orig}

    def ids(self, kind: str) -> list[str]:
        return list(self.kinds.get(kind, {}).values())


class _Expander:
    def __init__(self, spec: dict[str, Any]) -> None:
        self.spec = spec
        self.n = _Names()
        self.domains: dict[str, Any] = {}
        self.constants: dict[str, Any] = {}
        self.variables: dict[str, Any] = {}
        self.actions: dict[str, Any] = {}
        self.invariants: dict[str, Any] = {}
        self.rules_meta: dict[str, Any] = {}

    # ------------------------------------------------------------------ parsing
    def run(self) -> dict[str, Any]:
        s = self.spec
        roles_raw = _map(s.get("roles"), "security.roles")
        users_raw = _map(s.get("users"), "security.users")
        res_raw = _map(s.get("resources"), "security.resources")
        svc_raw = _map(s.get("services"), "security.services")
        stores_raw = _map(s.get("stores"), "security.stores")
        eps_raw = _map(s.get("endpoints"), "security.endpoints")
        life = _map(s.get("lifecycle"), "security.lifecycle")
        if not users_raw:
            raise ModelError("declare at least one user", path="security.users")
        if not res_raw:
            raise ModelError("declare at least one resource", path="security.resources")

        # --- tenants
        tenants = [str(t) for t in _list(s.get("tenants"), "security.tenants")]
        if not tenants:
            seen: list[str] = []
            for spec in list(users_raw.values()) + list(res_raw.values()):
                t = (spec or {}).get("tenant") if isinstance(spec, dict) else None
                if t and t not in seen:
                    seen.append(str(t))
            tenants = seen or ["default"]
        for t in tenants:
            self.n.add("tenant", t, "security.tenants")
        self.multi_tenant = len(tenants) > 1

        # --- permissions: collected from everywhere
        perms: list[str] = [str(p) for p in _list(s.get("permissions"), "security.permissions")]

        def note_perm(p: Any, path: str) -> None:
            if not isinstance(p, str):
                raise ModelError(f"permission must be text, got {p!r}", path=path)
            if p not in perms:
                perms.append(p)

        role_specs: dict[str, dict[str, Any]] = {}
        for rname, rspec in roles_raw.items():
            path = f"security.roles.{rname}"
            if isinstance(rspec, list) or rspec is None:
                rspec = {"permissions": rspec or []}
            rspec = _map(rspec, path)
            for p in _list(rspec.get("permissions"), f"{path}.permissions"):
                if not isinstance(p, str):
                    raise ModelError(f"permission must be text, got {p!r}", path=f"{path}.permissions")
                note_perm(p.removesuffix("@own"), f"{path}.permissions")
            role_specs[str(rname)] = rspec
        svc_specs: dict[str, dict[str, Any]] = {}
        for sname, sspec in svc_raw.items():
            path = f"security.services.{sname}"
            if isinstance(sspec, list) or sspec is None:
                sspec = {"permissions": sspec or []}
            sspec = _map(sspec, path)
            for p in _list(sspec.get("permissions"), f"{path}.permissions"):
                note_perm(p, f"{path}.permissions")
            svc_specs[str(sname)] = sspec
        for rname, rspec in res_raw.items():
            rspec = _map(rspec, f"security.resources.{rname}")
            if "read" not in rspec:
                raise ModelError("a resource needs a 'read' permission", path=f"security.resources.{rname}")
            note_perm(rspec["read"], f"security.resources.{rname}.read")
            if rspec.get("write") is not None:
                note_perm(rspec["write"], f"security.resources.{rname}.write")
        for p in perms:
            self.n.add("perm", p, "security.permissions")
        self.n.add("perm", "__nobody__", "security.permissions")
        nobody = self.n.get("perm", "__nobody__", "")

        # --- roles (with inheritance)
        for rname in role_specs:
            self.n.add("role", rname, f"security.roles.{rname}")
        effective: dict[str, set[tuple[str, bool]]] = {}

        def closure(rname: str, stack: tuple[str, ...]) -> set[tuple[str, bool]]:
            if rname in effective:
                return effective[rname]
            if rname in stack:
                raise ModelError(
                    f"role inheritance cycle: {' -> '.join((*stack, rname))}",
                    path=f"security.roles.{rname}",
                )
            spec = role_specs[rname]
            # "perm@own" grants the permission only on resources the user owns
            out = {
                (self.n.get("perm", p.removesuffix("@own"), ""), p.endswith("@own")) for p in _list(spec.get("permissions"), "")
            }
            for parent in _list(spec.get("inherits"), f"security.roles.{rname}.inherits"):
                if parent not in role_specs:
                    self.n.get("role", parent, f"security.roles.{rname}.inherits")
                out |= closure(parent, (*stack, rname))
            effective[rname] = out
            return out

        for rname in role_specs:
            closure(rname, ())

        # --- users
        user_roles: dict[str, set[str]] = {}
        user_tenant: dict[str, str] = {}
        for uname, uspec in users_raw.items():
            path = f"security.users.{uname}"
            uid = self.n.add("user", str(uname), path)
            uspec = _map(uspec, path)
            user_roles[uid] = {self.n.get("role", r, f"{path}.roles") for r in _list(uspec.get("roles"), f"{path}.roles")}
            user_tenant[uid] = self.n.get("tenant", uspec.get("tenant", tenants[0]), f"{path}.tenant")
        role_perms = {self.n.get("role", r, ""): {p for p, own in ps if not own} for r, ps in effective.items()}
        role_own = {
            self.n.get("role", r, ""): {p for p, own in ps if own} - role_perms[self.n.get("role", r, "")]
            for r, ps in effective.items()
        }

        # --- resources
        res_info: dict[str, dict[str, Any]] = {}
        for rname, rspec in res_raw.items():
            path = f"security.resources.{rname}"
            rid = self.n.add("resource", str(rname), path)
            rspec = _map(rspec, path)
            sens = str(rspec.get("sensitivity", "medium")).lower()
            if sens not in SENSITIVITY:
                raise ModelError(f"sensitivity must be one of {', '.join(SENSITIVITY)}", path=f"{path}.sensitivity")
            res_info[rid] = {
                "tenant": self.n.get("tenant", rspec.get("tenant", tenants[0]), f"{path}.tenant"),
                "read": self.n.get("perm", rspec["read"], f"{path}.read"),
                "write": self.n.get("perm", rspec["write"], f"{path}.write") if rspec.get("write") is not None else nobody,
                "sensitivity": sens,
                "shared": bool(rspec.get("shared", False)),
                "owners": {
                    self.n.get("user", o, f"{path}.owner")
                    for o in _list(rspec.get("owners", rspec.get("owner")), f"{path}.owner")
                },
            }

        # --- services and stores
        svc_perms: dict[str, set[str]] = {}
        for sname, sspec in svc_specs.items():
            sid = self.n.add("service", sname, f"security.services.{sname}")
            svc_perms[sid] = {
                self.n.get("perm", p, f"security.services.{sname}.permissions") for p in _list(sspec.get("permissions"), "")
            }
        store_scope: dict[str, str] = {}
        for stname, stspec in stores_raw.items():
            path = f"security.stores.{stname}"
            stid = self.n.add("store", str(stname), path)
            if isinstance(stspec, str):
                stspec = {"scope": stspec}
            stspec = _map(stspec, path)
            scope = str(stspec.get("scope", "global"))
            if scope not in SCOPES:
                raise ModelError(f"scope must be one of {', '.join(SCOPES)}", path=f"{path}.scope")
            store_scope[stid] = scope

        # --- endpoints (parsed first, compiled after so forwards can point anywhere)
        endpoints: dict[str, dict[str, Any]] = {}
        for ename in eps_raw:
            self.n.add("endpoint", str(ename), f"security.endpoints.{ename}")
        for ename, espec in eps_raw.items():
            endpoints[self.n.get("endpoint", ename, "")] = self._parse_endpoint(
                str(ename), _map(espec, f"security.endpoints.{ename}")
            )

        self.user_roles, self.user_tenant, self.role_perms = user_roles, user_tenant, role_perms
        self.role_own = role_own
        self.uses_own = any(role_own.values())
        self.res_info, self.svc_perms, self.store_scope = res_info, svc_perms, store_scope
        self.endpoints = endpoints
        self.uses_session = any(e["kind"] == "entry" and e["auth"] == "session" for e in endpoints.values())
        self.uses_snapshot = any(e["authorize"] is not None and e["authorize"]["source"] == "session" for e in endpoints.values())
        self.uses_modify = any("modify" in [x[0] for x in e["effects"]] for e in endpoints.values())
        self.uses_grant = any("grant_role" in [x[0] for x in e["effects"]] for e in endpoints.values())
        self.revocation = bool(life.get("revocation", True))
        self.logout = bool(life.get("logout", True))
        self.revoke_ends_sessions = bool(life.get("revocation_ends_sessions", False))
        if self.uses_snapshot and not self.uses_session:
            raise ModelError(
                "authorize.source 'session' needs endpoints with auth: session",
                path="security.endpoints",
            )

        self._emit_declarations()
        self._emit_lifecycle()
        self.forwards: list[tuple[str, str, str]] = []
        for eid, ep in endpoints.items():
            if ep["kind"] == "entry":
                self._emit_endpoint(eid, ep, via=None)
        i = 0
        while i < len(self.forwards):  # hops may forward again: process as a worklist
            src, dst, identity = self.forwards[i]
            self._emit_endpoint(dst, endpoints[dst], via=(src, identity))
            i += 1
        self._emit_invariants(_list(s.get("checks"), "security.checks"))
        return self._result()

    def _parse_endpoint(self, ename: str, e: dict[str, Any]) -> dict[str, Any]:
        path = f"security.endpoints.{ename}"
        known = {"service", "kind", "route", "resource", "auth", "authorize", "tenant_check", "effects", "description"}
        for key in e:
            if key not in known:
                raise ModelError(f"unknown endpoint field '{key}'", path=path)
        svc = self.n.get("service", e.get("service"), f"{path}.service")
        kind = str(e.get("kind", "entry"))
        if kind not in ("entry", "internal"):
            raise ModelError("kind must be 'entry' or 'internal'", path=f"{path}.kind")
        auth = str(e.get("auth", "session" if kind == "entry" else "none"))
        if auth not in ("session", "none"):
            raise ModelError("auth must be 'session' or 'none'", path=f"{path}.auth")
        scoped = bool(e.get("resource", True))
        authorize = None
        raw_auth = e.get("authorize")
        if raw_auth not in (None, False, "none"):
            if isinstance(raw_auth, str):
                raw_auth = {"permission": raw_auth}
            raw_auth = _map(raw_auth, f"{path}.authorize")
            perm = raw_auth.get("permission")
            if perm in ("resource.read", "resource.write"):
                if not scoped:
                    raise ModelError("resource permissions need a resource-scoped endpoint", path=f"{path}.authorize")
                perm_expr = "read_perm[resource]" if perm == "resource.read" else "write_perm[resource]"
            else:
                perm_expr = self.n.get("perm", perm, f"{path}.authorize.permission")
            subject = str(raw_auth.get("subject", "caller" if kind == "entry" else "identity"))
            if subject not in ("caller", "identity"):
                raise ModelError("subject must be 'caller' or 'identity'", path=f"{path}.authorize.subject")
            source = str(raw_auth.get("source", "live"))
            if source not in ("live", "session"):
                raise ModelError("source must be 'live' or 'session'", path=f"{path}.authorize.source")
            authorize = {
                "perm": perm_expr,
                "subject": subject,
                "source": source,
                "object_level": bool(raw_auth.get("object_level", True)),
            }
        effects: list[tuple[str, Any]] = []
        for i, item in enumerate(_list(e.get("effects"), f"{path}.effects")):
            ipath = f"{path}.effects[{i}]"
            if isinstance(item, str):
                name, arg = item, None
            else:
                item = _map(item, ipath)
                if len(item) != 1:
                    raise ModelError("each effect is a single key", path=ipath)
                name, arg = next(iter(item.items()))
            if name in ("disclose", "modify"):
                effects.append((name, None))
            elif name == "forward":
                if isinstance(arg, str):
                    arg = {"to": arg}
                arg = _map(arg, ipath)
                identity = str(arg.get("identity", "caller"))
                if identity not in ("caller", "service"):
                    raise ModelError("identity must be 'caller' or 'service'", path=ipath)
                effects.append(("forward", (self.n.get("endpoint", arg.get("to"), ipath), identity)))
            elif name in ("cache", "serve", "purge"):
                effects.append((name, self.n.get("store", arg, ipath)))
            elif name == "grant_role":
                effects.append((name, self.n.get("role", arg, ipath)))
            else:
                raise ModelError(
                    f"unknown effect '{name}'",
                    path=ipath,
                    hint="use disclose, modify, forward, cache, serve, purge or grant_role",
                )
            if name in ("disclose", "modify", "cache", "serve", "purge") and not scoped:
                raise ModelError(f"effect '{name}' needs a resource-scoped endpoint", path=ipath)
        if kind == "internal" and auth == "session":
            raise ModelError("internal endpoints are reached through forwards; use auth: none", path=f"{path}.auth")
        return {
            "name": ename,
            "service": svc,
            "kind": kind,
            "route": str(e.get("route", "")),
            "scoped": scoped,
            "auth": auth,
            "authorize": authorize,
            "tenant_check": bool(e.get("tenant_check", False)),
            "effects": effects,
            "description": str(e.get("description", "")),
        }

    # ------------------------------------------------------------------ IR
    def _emit_declarations(self) -> None:
        for kind, dom in (
            ("tenant", "Tenant"),
            ("perm", "Perm"),
            ("role", "Role"),
            ("user", "User"),
            ("resource", "Resource"),
            ("service", "Service"),
        ):
            ids = self.n.ids(kind)
            if not ids:
                if kind == "role":
                    raise ModelError("declare at least one role", path="security.roles")
                if kind == "service":
                    continue
            labels = self.n.labels(kind)
            if kind == "perm":
                labels[self.n.get("perm", "__nobody__", "")] = "(nobody)"
            self.domains[dom] = {"values": ids, "labels": labels} if labels else ids
        if self.uses_session:
            self.domains["SessionState"] = ["none", "active"]

        self.constants["grants"] = {
            "type": "bool",
            "index": ["Role", "Perm"],
            "values": [f"{r}.{p}" for r, ps in self.role_perms.items() for p in sorted(ps)],
            "description": "effective permissions of each role (inheritance resolved)",
        }
        if self.uses_own:
            self.constants["grants_own"] = {
                "type": "bool",
                "index": ["Role", "Perm"],
                "values": [f"{r}.{p}" for r, ps in self.role_own.items() for p in sorted(ps)],
                "description": "permissions a role holds only on resources the user owns",
            }
            self.constants["owns"] = {
                "type": "bool",
                "index": ["User", "Resource"],
                "values": [f"{u}.{r}" for r, i in self.res_info.items() for u in sorted(i["owners"])],
            }
        if self.svc_perms:
            self.constants["svc_grants"] = {
                "type": "bool",
                "index": ["Service", "Perm"],
                "values": [f"{s}.{p}" for s, ps in self.svc_perms.items() for p in sorted(ps)],
                "description": "permissions of each service account",
            }
        self.constants["user_tenant"] = {"type": "Tenant", "index": ["User"], "values": dict(self.user_tenant)}
        self.constants["res_tenant"] = {
            "type": "Tenant",
            "index": ["Resource"],
            "values": {r: i["tenant"] for r, i in self.res_info.items()},
        }
        self.constants["read_perm"] = {
            "type": "Perm",
            "index": ["Resource"],
            "values": {r: i["read"] for r, i in self.res_info.items()},
        }
        self.constants["write_perm"] = {
            "type": "Perm",
            "index": ["Resource"],
            "values": {r: i["write"] for r, i in self.res_info.items()},
        }
        self.constants["shared"] = {
            "type": "bool",
            "index": ["Resource"],
            "values": [r for r, i in self.res_info.items() if i["shared"]],
        }
        self.constants["initial_role"] = {
            "type": "bool",
            "index": ["User", "Role"],
            "values": [f"{u}.{r}" for u, rs in self.user_roles.items() for r in sorted(rs)],
            "description": "the role assignment the system was designed with",
        }

        def entitled(u: str, perm: str, r: str) -> bool:
            has = any(
                perm in self.role_perms[ro] or (perm in self.role_own[ro] and u in self.res_info[r]["owners"])
                for ro in self.user_roles[u]
            )
            same = self.user_tenant[u] == self.res_info[r]["tenant"] or self.res_info[r]["shared"]
            return has and same

        self.constants["intended_read"] = {
            "type": "bool",
            "index": ["User", "Resource"],
            "values": [f"{u}.{r}" for u in self.user_roles for r, i in self.res_info.items() if entitled(u, i["read"], r)],
            "description": "who may read what according to the intended policy",
        }
        self.constants["intended_write"] = {
            "type": "bool",
            "index": ["User", "Resource"],
            "values": [f"{u}.{r}" for u in self.user_roles for r, i in self.res_info.items() if entitled(u, i["write"], r)],
            "description": "who may modify what according to the intended policy",
        }

        if self.uses_session:
            self.variables["session"] = {"type": "SessionState", "index": ["User"], "default": "none"}
        self.variables["has_role"] = {
            "type": "bool",
            "index": ["User", "Role"],
            "init": [f"{u}.{r}" for u, rs in self.user_roles.items() for r in sorted(rs)],
            "description": "current (live) role assignment",
        }
        if self.uses_snapshot:
            self.variables["sess_role"] = {
                "type": "bool",
                "index": ["User", "Role"],
                "description": "roles copied into the session/token at sign-in",
            }
        self.variables["knows"] = {
            "type": "bool",
            "index": ["User", "Resource"],
            "description": "the user has received data of the resource",
        }
        if self.uses_modify:
            self.variables["modified"] = {
                "type": "bool",
                "index": ["User", "Resource"],
                "description": "the resource was modified on behalf of the user",
            }
        for st, scope in self.store_scope.items():
            index = {"global": ["Resource"], "tenant": ["Tenant", "Resource"], "user": ["User", "Resource"]}[scope]
            self.variables[f"store_{st}"] = {
                "type": "bool",
                "index": index,
                "description": f"{scope}-scoped store holding resource data",
            }
        if self.uses_snapshot and self.revocation:
            self.variables["stale_auth"] = {"type": "bool", "index": ["User"], "ghost": True}
        if any(
            ident == "service" for e in self.endpoints.values() for k, a in e["effects"] if k == "forward" for ident in [a[1]]
        ):
            self.variables["deputy_abuse"] = {"type": "bool", "index": ["User"], "ghost": True}

    def _emit_lifecycle(self) -> None:
        if self.uses_session:
            effect = ["session[user] := active"]
            if self.uses_snapshot:
                effect.append("forall _role in Role { sess_role[user, _role] := has_role[user, _role] }")
            self.actions["login"] = {
                "params": {"user": "User"},
                "guard": "session[user] == none",
                "effect": "\n".join(effect),
                "description": "{user} signs in",
                "actor": "user",
                "essential": True,
                "tags": ["lifecycle"],
            }
            self.rules_meta["login"] = {"kind": "lifecycle"}
            if self.logout:
                self.actions["logout"] = {
                    "params": {"user": "User"},
                    "guard": "session[user] == active",
                    "effect": "session[user] := none",
                    "description": "{user} signs out",
                    "actor": "user",
                    "essential": True,
                    "tags": ["lifecycle"],
                }
                self.rules_meta["logout"] = {"kind": "lifecycle"}
        if self.revocation:
            effect = ["has_role[user, role] := false"]
            if self.revoke_ends_sessions and self.uses_session:
                effect.append("session[user] := none")
            self.actions["revoke_role"] = {
                "params": {"user": "User", "role": "Role"},
                "guard": "has_role[user, role]",
                "effect": "\n".join(effect),
                "description": "an administrator revokes role {role} from {user}",
                "actor": "environment",
                "essential": True,
                "tags": ["lifecycle", "admin"],
            }
            self.rules_meta["revoke_role"] = {"kind": "lifecycle"}

    def _authz(self, var: str, perm: str, scoped: bool, object_level: bool = True) -> str:
        """PML for "the user holds ``perm`` (on this resource)", reading roles from ``var``."""
        if not (self.uses_own and scoped):
            return f"(exists _role in Role: {var}[user, _role] and grants[_role, {perm}])"
        own = "owns[user, resource]" if object_level else "true"
        return f"(exists _role in Role: {var}[user, _role] and (grants[_role, {perm}] or (grants_own[_role, {perm}] and {own})))"

    def _store_key(self, store: str) -> str:
        scope = self.store_scope[store]
        if scope == "global":
            return f"store_{store}[resource]"
        if scope == "tenant":
            return f"store_{store}[user_tenant[user], resource]"
        return f"store_{store}[user, resource]"

    def _emit_endpoint(self, eid: str, ep: dict[str, Any], via: tuple[str, str] | None) -> None:
        guard: list[str] = []
        effect: list[str] = []
        hints: list[str] = []
        svc_label = self.n.labels("service").get(ep["service"], ep["service"])
        ep_label = ep["name"]
        if via is None:
            name = eid
            if ep["auth"] == "session":
                guard.append("session[user] == active")
        else:
            src, identity = via
            name = f"{eid}_via_{src}"
            if name in self.actions:
                name = f"{name}_{identity}"
            inflight = f"inflight_{src}_{eid}" if identity == "caller" else f"inflight_{src}_{eid}_as_service"
            guard.append(f"{inflight}[user, resource]" if ep["scoped"] else f"{inflight}[user]")
            effect.append(f"{inflight}[user, resource] := false" if ep["scoped"] else f"{inflight}[user] := false")
            src_svc = self.endpoints[src]["service"]
            if identity == "service":
                hints.append(
                    f"Propagate the end-user identity from {self.endpoints[src]['name']} to {ep_label} "
                    f"and authorise the caller there instead of trusting the service account of "
                    f"{self.n.labels('service').get(src_svc, src_svc)}."
                )
        auth = ep["authorize"]
        if auth is not None:
            perm = auth["perm"]
            by_service = via is not None and via[1] == "service" and auth["subject"] == "identity"
            if by_service:
                src_svc = self.endpoints[via[0]]["service"]  # type: ignore[index]
                guard.append(f"svc_grants[{src_svc}, {perm}]" if self.svc_perms else "false")
                if "deputy_abuse" in self.variables:
                    entitled = self._authz("has_role", perm, ep["scoped"])
                    if ep["scoped"] and self.multi_tenant:
                        entitled = f"({entitled} and (user_tenant[user] == res_tenant[resource] or shared[resource]))"
                    effect.append(f"if not {entitled} {{ deputy_abuse[user] := true }}")
            elif auth["source"] == "session":
                guard.append(self._authz("sess_role", perm, ep["scoped"], auth["object_level"]))
                if "stale_auth" in self.variables:
                    live = self._authz("has_role", perm, ep["scoped"])
                    effect.append(f"if not {live} {{ stale_auth[user] := true }}")
                hints.append(
                    f"Check permissions against live role assignments in {ep_label} "
                    "(or terminate sessions and tokens when roles change)."
                )
            else:
                guard.append(self._authz("has_role", perm, ep["scoped"], auth["object_level"]))
            if self.uses_own and ep["scoped"] and not auth["object_level"]:
                hints.append(
                    f"Enforce object-level authorisation (ownership) in {ep_label}: it checks the permission "
                    "but not whether the resource belongs to the caller (BOLA/IDOR)."
                )
        elif any(k in ("disclose", "modify", "serve") for k, _ in ep["effects"]):
            hints.append(f"Add an authorisation check to {ep_label} before it returns or changes data.")
        if ep["tenant_check"] and ep["scoped"]:
            guard.append("(user_tenant[user] == res_tenant[resource] or shared[resource])")
        elif ep["scoped"] and self.multi_tenant and any(k in ("disclose", "modify", "serve") for k, _ in ep["effects"]):
            hints.append(f"Enforce tenant isolation in {ep_label} (tenant_check: true).")

        for kind, arg in ep["effects"]:
            if kind == "disclose":
                effect.append("knows[user, resource] := true")
            elif kind == "modify":
                effect.append("modified[user, resource] := true")
            elif kind == "forward":
                dst, identity = arg
                dst_ep = self.endpoints[dst]
                inflight = f"inflight_{eid}_{dst}" if identity == "caller" else f"inflight_{eid}_{dst}_as_service"
                index = ["User", "Resource"] if dst_ep["scoped"] else ["User"]
                if not ep["scoped"] and dst_ep["scoped"]:
                    raise ModelError(
                        f"{ep_label} is not resource-scoped but forwards to {dst_ep['name']}, which is",
                        path=f"security.endpoints.{ep_label}",
                    )
                self.variables.setdefault(
                    inflight,
                    {
                        "type": "bool",
                        "index": index,
                        "description": f"request in flight from {ep_label} to {dst_ep['name']} ({identity} identity)",
                    },
                )
                effect.append(f"{inflight}[user, resource] := true" if dst_ep["scoped"] else f"{inflight}[user] := true")
                if (eid, dst, identity) not in self.forwards:
                    self.forwards.append((eid, dst, identity))
            elif kind == "cache":
                effect.append(f"{self._store_key(arg)} := true")
                if self.store_scope[arg] != "user":
                    st_label = self.n.labels("store").get(arg, arg)
                    hints.append(
                        f"Partition store {st_label} per user, or include the caller's authorisation context in its key."
                    )
            elif kind == "serve":
                guard.append(self._store_key(arg))
                effect.append("knows[user, resource] := true")
                if auth is None:
                    hints.append(f"Re-authorise the caller in {ep_label} before serving stored data.")
            elif kind == "purge":
                scope = self.store_scope[arg]
                if scope == "global":
                    effect.append(f"store_{arg}[resource] := false")
                elif scope == "tenant":
                    effect.append(f"forall _t in Tenant {{ store_{arg}[_t, resource] := false }}")
                else:
                    effect.append(f"forall _x in User {{ store_{arg}[_x, resource] := false }}")
            elif kind == "grant_role":
                effect.append(f"has_role[user, {arg}] := true")
                hints.append(f"Require an approval step before {ep_label} grants role {self.n.labels('role').get(arg, arg)}.")

        params = {"user": "User", "resource": "Resource"} if ep["scoped"] else {"user": "User"}
        route = f" {ep['route']}" if ep["route"] else ""
        target = " on {resource}" if ep["scoped"] else ""
        if via is None:
            desc = f"{{user}} calls {svc_label}.{ep_label}{route}{target}"
        else:
            how = "with the caller's identity" if via[1] == "caller" else "with its own service account"
            desc = f"{svc_label}.{ep_label}{route} processes the request of {{user}}{target} {how}"
        if ep["description"]:
            desc = ep["description"]
        # Is a given (user, resource) instance part of the intended use of this endpoint?
        # The remediation planner prefers cutting instances that are not.
        legit: list[str] = []
        kinds = [k for k, _ in ep["effects"]]
        if ep["scoped"]:
            legit.append("intended_write[user, resource]" if "modify" in kinds else "intended_read[user, resource]")
        legit += [f"initial_role[user, {arg}]" for k, arg in ep["effects"] if k == "grant_role"]
        self.actions[name] = {
            "params": params,
            "guard": guard or None,
            "effect": "\n".join(effect),
            "legitimate": legit or None,
            "description": desc,
            "actor": "user",
            "hint": " ".join(dict.fromkeys(hints)),
            "tags": ["endpoint" if via is None else "hop", ep["service"]],
        }
        self.rules_meta[name] = {
            "kind": "endpoint" if via is None else "hop",
            "endpoint": ep_label,
            "service": svc_label,
            "route": ep["route"],
            "via": self.endpoints[via[0]]["name"] if via else None,
            "identity": via[1] if via else None,
        }

    def _emit_invariants(self, selected: list[Any]) -> None:
        wanted = set(ALL_CHECKS) if not selected or selected == ["all"] else {str(c) for c in selected}
        for c in wanted:
            if c not in ALL_CHECKS:
                raise ModelError(f"unknown check '{c}'", path="security.checks", hint=", ".join(ALL_CHECKS))
        inv = self.invariants
        if "no_unauthorized_disclosure" in wanted:
            inv["no_unauthorized_disclosure"] = {
                "always": "forall user in User: forall resource in Resource: knows[user, resource] => intended_read[user, resource]",
                "severity": "critical",
                "category": "information-disclosure",
                "title": "{user} obtains data of {resource} without being entitled to it",
                "description": "Data reaches a user that the intended access policy never allowed to read it.",
                "recommendation": "Authorise every hop that returns data with the end user's identity and scope shared stores.",
            }
        if "no_cross_tenant_disclosure" in wanted and self.multi_tenant:
            inv["no_cross_tenant_disclosure"] = {
                "always": "forall user in User: forall resource in Resource: knows[user, resource] => (user_tenant[user] == res_tenant[resource] or shared[resource])",
                "severity": "critical",
                "category": "tenant-isolation",
                "title": "{user} obtains data of {resource}, which belongs to another tenant",
                "description": "Data crosses a tenant boundary.",
                "recommendation": "Enforce tenant isolation in every endpoint and partition shared stores by tenant.",
            }
        if "no_unauthorized_modification" in wanted and self.uses_modify:
            inv["no_unauthorized_modification"] = {
                "always": "forall user in User: forall resource in Resource: modified[user, resource] => intended_write[user, resource]",
                "severity": "critical",
                "category": "integrity",
                "title": "{resource} is modified on behalf of {user}, who has no write permission",
                "description": "A write is performed for a user the intended policy never allowed to write.",
                "recommendation": "Authorise writes with the end user's live permissions at the service that performs them.",
            }
        if "no_privilege_escalation" in wanted and self.uses_grant:
            inv["no_privilege_escalation"] = {
                "always": "forall user in User: forall role in Role: has_role[user, role] => initial_role[user, role]",
                "severity": "high",
                "category": "privilege-escalation",
                "title": "{user} acquires role {role}, which was never assigned",
                "description": "A user ends up holding a role outside the designed role assignment.",
                "recommendation": "Gate role grants behind an approval workflow with separation of duties.",
            }
        if "no_stale_authorization" in wanted and "stale_auth" in self.variables:
            inv["no_stale_authorization"] = {
                "always": "forall user in User: not stale_auth[user]",
                "severity": "high",
                "category": "session-management",
                "title": "a request of {user} is authorised by a stale session after the permission was revoked",
                "description": "Authorisation used roles copied into a session that no longer match the live assignment.",
                "recommendation": "Re-check live permissions, shorten token lifetime or revoke sessions on role changes.",
            }
        if "no_confused_deputy" in wanted and "deputy_abuse" in self.variables:
            inv["no_confused_deputy"] = {
                "always": "forall user in User: not deputy_abuse[user]",
                "severity": "high",
                "category": "confused-deputy",
                "title": "a service uses its own privileges on behalf of {user}, who lacks them",
                "description": "A downstream service authorised a request with the caller service's account instead of the end user.",
                "recommendation": "Propagate the end-user identity (e.g. token exchange) and authorise it at every hop.",
            }

    def _result(self) -> dict[str, Any]:
        sensitivity = {r: i["sensitivity"] for r, i in self.res_info.items()}
        return {
            "domains": self.domains,
            "constants": self.constants,
            "variables": self.variables,
            "actions": self.actions,
            "invariants": self.invariants,
            "meta": {
                "layer": "security",
                "generated_variables": sorted(self.variables),
                "resource_sensitivity": sensitivity,
                "rules": self.rules_meta,
                "summary": {
                    "tenants": len(self.n.ids("tenant")),
                    "roles": len(self.n.ids("role")),
                    "users": len(self.n.ids("user")),
                    "resources": len(self.n.ids("resource")),
                    "services": len(self.n.ids("service")),
                    "stores": len(self.n.ids("store")),
                    "endpoints": len(self.n.ids("endpoint")),
                    "permissions": len(self.n.ids("perm")) - 1,
                },
            },
        }


def expand_security(spec: Any) -> dict[str, Any]:
    """Expand the ``security:`` section of a model into IR sections."""
    if not isinstance(spec, dict):
        raise ModelError("the security section must be a mapping", path="security")
    return _Expander(spec).run()
