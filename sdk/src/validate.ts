/**
 * Client-side validation of model documents.
 *
 * Catches the common mistakes (unknown references, malformed expressions,
 * invalid scopes) before a model is sent to the engine. The engine remains the
 * authority: it also type-checks every expression during grounding.
 */

import { checkExpr } from "./expr.js";
import type { EffectSpec, ModelDocument, SecuritySpec } from "./types.js";

export interface Issue {
  path: string;
  message: string;
}

const SCOPES = new Set(["global", "tenant", "user"]);
const EFFECTS = new Set(["disclose", "modify", "forward", "cache", "serve", "purge", "grant_role"]);

function names(record: Record<string, unknown> | undefined): Set<string> {
  return new Set(Object.keys(record ?? {}));
}

function effectName(e: EffectSpec): string {
  return typeof e === "string" ? e : (Object.keys(e)[0] ?? "");
}

export function validateSecurity(spec: SecuritySpec, base = "security"): Issue[] {
  const issues: Issue[] = [];
  const add = (path: string, message: string) => issues.push({ path: `${base}.${path}`, message });
  const roles = names(spec.roles);
  const users = names(spec.users);
  const services = names(spec.services);
  const stores = names(spec.stores);
  const endpoints = names(spec.endpoints);
  const tenants = spec.tenants ? new Set(spec.tenants) : null;

  if (users.size === 0) add("users", "declare at least one user");
  if (Object.keys(spec.resources ?? {}).length === 0) add("resources", "declare at least one resource");
  for (const [name, role] of Object.entries(spec.roles ?? {})) {
    const inherits = Array.isArray(role) ? [] : (role.inherits ?? []);
    for (const parent of inherits) if (!roles.has(parent)) add(`roles.${name}.inherits`, `unknown role '${parent}'`);
  }
  for (const [name, user] of Object.entries(spec.users ?? {})) {
    for (const r of user.roles ?? []) if (!roles.has(r)) add(`users.${name}.roles`, `unknown role '${r}'`);
    if (tenants && user.tenant && !tenants.has(user.tenant)) add(`users.${name}.tenant`, `unknown tenant '${user.tenant}'`);
  }
  for (const [name, res] of Object.entries(spec.resources ?? {})) {
    if (!res.read) add(`resources.${name}`, "a resource needs a 'read' permission");
    if (tenants && res.tenant && !tenants.has(res.tenant)) add(`resources.${name}.tenant`, `unknown tenant '${res.tenant}'`);
    for (const o of [...(res.owners ?? []), ...(res.owner ? [res.owner] : [])]) {
      if (!users.has(o)) add(`resources.${name}.owner`, `unknown user '${o}'`);
    }
  }
  for (const [name, st] of Object.entries(spec.stores ?? {})) {
    const scope = typeof st === "string" ? st : st.scope;
    if (!SCOPES.has(scope)) add(`stores.${name}.scope`, `scope must be global, tenant or user`);
  }
  for (const [name, ep] of Object.entries(spec.endpoints ?? {})) {
    const path = `endpoints.${name}`;
    if (!services.has(ep.service)) add(`${path}.service`, `unknown service '${ep.service}'`);
    if (ep.kind === "internal" && ep.auth === "session") add(`${path}.auth`, "internal endpoints are reached through forwards; use auth: none");
    (ep.effects ?? []).forEach((e, i) => {
      const kind = effectName(e);
      if (!EFFECTS.has(kind)) {
        add(`${path}.effects[${i}]`, `unknown effect '${kind}'`);
        return;
      }
      if (typeof e === "object") {
        const arg = (e as Record<string, unknown>)[kind];
        if (kind === "forward") {
          const to = typeof arg === "string" ? arg : (arg as { to: string }).to;
          if (!endpoints.has(to)) add(`${path}.effects[${i}]`, `unknown endpoint '${to}'`);
        } else if (kind === "grant_role") {
          if (!roles.has(String(arg))) add(`${path}.effects[${i}]`, `unknown role '${String(arg)}'`);
        } else if (!stores.has(String(arg))) {
          add(`${path}.effects[${i}]`, `unknown store '${String(arg)}'`);
        }
      }
    });
  }
  return issues;
}

/** Validate a whole model document (security section and/or core language). */
export function validateModel(doc: ModelDocument): Issue[] {
  const issues: Issue[] = [];
  if (!doc.name) issues.push({ path: "name", message: "a model needs a name" });
  if (doc.security) issues.push(...validateSecurity(doc.security));
  const exprs: [string, string | string[] | null | undefined][] = [];
  for (const [name, a] of Object.entries(doc.actions ?? {})) {
    exprs.push([`actions.${name}.guard`, a.guard]);
    exprs.push([`actions.${name}.legitimate`, a.legitimate]);
  }
  for (const [name, inv] of Object.entries(doc.invariants ?? {})) {
    if (typeof inv === "string") exprs.push([`invariants.${name}`, inv]);
    else {
      if ((inv.always === undefined) === (inv.never === undefined)) {
        issues.push({ path: `invariants.${name}`, message: "an invariant needs exactly one of 'always' or 'never'" });
      }
      exprs.push([`invariants.${name}`, inv.always ?? inv.never]);
    }
  }
  for (const [path, value] of exprs) {
    if (value === undefined || value === null) continue;
    for (const source of Array.isArray(value) ? value : [value]) {
      const r = checkExpr(source);
      if (!r.ok) issues.push({ path, message: r.error.message });
    }
  }
  if (!doc.security && Object.keys(doc.invariants ?? {}).length === 0) {
    issues.push({ path: "invariants", message: "the model declares no invariants, so there is nothing to check" });
  }
  return issues;
}
