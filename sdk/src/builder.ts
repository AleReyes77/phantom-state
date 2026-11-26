/**
 * Fluent builders that produce PHANTOM STATE model documents from code.
 *
 * ```ts
 * const model = new SecurityModel("Reports platform")
 *   .tenants("acme", "globex")
 *   .role("viewer", ["reports:read"])
 *   .user("mallory", { roles: ["viewer"], tenant: "globex" })
 *   .resource("acme-payroll", { tenant: "acme", read: "payroll:read", sensitivity: "critical" })
 *   .service("reports-api", ["reports:read", "payroll:read"])
 *   .endpoint("get-report", { service: "reports-api", authorize: { permission: "reports:read" },
 *                             effects: [{ forward: { to: "render", identity: "service" } }] });
 * fs.writeFileSync("model.yaml", model.toYAML());
 * ```
 */

import type {
  ActionDecl,
  CheckId,
  ConstantDecl,
  EndpointSpec,
  InvariantDecl,
  LifecycleSpec,
  ModelDocument,
  ResourceSpec,
  Scope,
  SecuritySpec,
  UserSpec,
  VariableDecl,
} from "./types.js";
import { toYAML } from "./yaml.js";

abstract class Builder<T extends Builder<T>> {
  protected doc: ModelDocument;

  constructor(name: string, description?: string) {
    this.doc = { phantom: 1, name, ...(description ? { description } : {}) };
  }

  /** The model as a plain object (what the engine and the REST API accept as JSON). */
  toJSON(): ModelDocument {
    return structuredClone(this.doc);
  }

  /** The model as YAML text. */
  toYAML(): string {
    return toYAML(this.toJSON());
  }

  protected self(): T {
    return this as unknown as T;
  }
}

/** Describe a system in security terms: tenants, roles, users, services, endpoints, stores. */
export class SecurityModel extends Builder<SecurityModel> {
  private spec: SecuritySpec = { roles: {}, users: {}, resources: {} };

  constructor(name: string, description?: string) {
    super(name, description);
    this.doc.security = this.spec;
  }

  tenants(...names: string[]): this {
    this.spec.tenants = names;
    return this;
  }

  role(name: string, permissions: string[] = [], options: { inherits?: string[] } = {}): this {
    this.spec.roles[name] = { permissions, ...(options.inherits ? { inherits: options.inherits } : {}) };
    return this;
  }

  user(name: string, spec: UserSpec): this {
    this.spec.users[name] = spec;
    return this;
  }

  resource(name: string, spec: ResourceSpec): this {
    this.spec.resources[name] = spec;
    return this;
  }

  service(name: string, permissions: string[] = []): this {
    (this.spec.services ??= {})[name] = { permissions };
    return this;
  }

  store(name: string, scope: Scope): this {
    (this.spec.stores ??= {})[name] = { scope };
    return this;
  }

  endpoint(name: string, spec: EndpointSpec): this {
    (this.spec.endpoints ??= {})[name] = spec;
    return this;
  }

  lifecycle(spec: LifecycleSpec): this {
    this.spec.lifecycle = spec;
    return this;
  }

  checks(...ids: CheckId[]): this {
    this.spec.checks = ids;
    return this;
  }

  /** Hand-written invariants can be combined with the security section. */
  invariant(name: string, spec: InvariantDecl): this {
    (this.doc.invariants ??= {})[name] = spec;
    return this;
  }
}

/** Write a model in the core language: domains, variables, actions, invariants. */
export class CoreModelBuilder extends Builder<CoreModelBuilder> {
  domain(name: string, values: string[], labels?: Record<string, string>): this {
    (this.doc.domains ??= {})[name] = labels ? { values, labels } : values;
    return this;
  }

  constant(name: string, decl: ConstantDecl): this {
    (this.doc.constants ??= {})[name] = decl;
    return this;
  }

  variable(name: string, decl: VariableDecl | string): this {
    (this.doc.variables ??= {})[name] = decl;
    return this;
  }

  action(name: string, decl: ActionDecl): this {
    (this.doc.actions ??= {})[name] = decl;
    return this;
  }

  invariant(name: string, spec: InvariantDecl | string): this {
    (this.doc.invariants ??= {})[name] = spec;
    return this;
  }
}
