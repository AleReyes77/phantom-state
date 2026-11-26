# Modelling language reference

A PHANTOM STATE model is a YAML (or JSON) document. It can use the **security layer**, the **core language**, or both.

```yaml
phantom: 1                 # format version (optional)
name: My system
description: ...
security: { ... }          # high-level description (expanded into the sections below)
domains: { ... }           # core language
constants: { ... }
variables: { ... }
actions: { ... }
invariants: { ... }
```

Run `phantom expand model.yaml` to see the core-language model generated from a `security:` section.

## Security layer

### Tenants, roles, users

```yaml
security:
  tenants: [acme, globex]                     # optional; inferred from users/resources
  roles:
    viewer:   { permissions: [reports:read] }
    analyst:  { permissions: [payroll:read], inherits: [viewer] }
    customer: { permissions: ["accounts:read@own"] }   # only on resources the user owns
  users:
    alice: { roles: [analyst], tenant: acme }
```

Names may contain `-`, `:` and `.`; they are turned into identifiers (`reports:read` becomes `reports_read`) and the original spelling is kept as a label in reports.

### Resources

```yaml
  resources:
    acme-payroll:
      tenant: acme
      read: payroll:read          # required
      write: payroll:approve      # optional; without it nobody may write
      owner: alice                # or owners: [...] — used by @own permissions
      sensitivity: critical       # low | medium | high | critical (affects risk score)
      shared: false               # true: readable across tenants
```

The **intended policy** is computed from the initial role assignment: a user is entitled to read a resource when one of their roles grants its `read` permission (globally, or with `@own` and ownership) and the tenants match (or the resource is shared).

### Services and stores

```yaml
  services:
    reports-api: { permissions: [reports:read, payroll:read] }   # the service account
  stores:
    rendered-cache: { scope: global }   # global | tenant | user
```

A store is anything that keeps data between requests: a cache, a search index, an export bucket, a message log. Its *scope* is what its key is partitioned by.

### Endpoints

```yaml
  endpoints:
    get-report:
      service: reports-api
      kind: entry                 # entry (default) | internal (only reachable through a forward)
      route: GET /reports/{id}    # documentation only
      resource: true              # the endpoint acts on a resource (default)
      auth: session               # session (default for entry) | none
      authorize:
        permission: reports:read  # a permission, resource.read or resource.write
        subject: caller           # caller | identity (default for internal: whatever the request carries)
        source: live              # live (current roles) | session (roles copied at sign-in)
        object_level: true        # false: checks the permission but not ownership (BOLA/IDOR)
      tenant_check: false         # caller and resource must share a tenant
      effects:
        - disclose                # the caller receives the resource's data
        - modify                  # the resource is changed on behalf of the caller
        - forward: { to: render, identity: service }   # caller | service
        - cache: rendered-cache   # store the data
        - serve: rendered-cache   # answer from the store (requires a hit)
        - purge: rendered-cache
        - grant_role: teller      # give the caller a role
```

Each **forward** becomes an *in-flight request* variable. The downstream endpoint is an action that consumes it, so interleavings between hops (for example a role revoked while a request is in flight) are explored.

### Lifecycle and checks

```yaml
  lifecycle:
    logout: true
    revocation: true                  # an administrator may revoke any role at any time
    revocation_ends_sessions: false
  checks: [all]                       # or a subset of the ids below
```

| Invariant | Meaning |
| --- | --- |
| `no_unauthorized_disclosure` | A user knows data of a resource the intended policy does not entitle them to. |
| `no_cross_tenant_disclosure` | A user knows data of another tenant's (non-shared) resource. |
| `no_unauthorized_modification` | A resource was modified on behalf of a user without write entitlement. |
| `no_privilege_escalation` | A user holds a role that was not in the initial assignment. |
| `no_stale_authorization` | A request was authorised by session roles while the live roles no longer allowed it. |
| `no_confused_deputy` | A service authorised a request with its own account for a caller who lacks the permission. |

Only the invariants that can apply to the description are generated.

## Core language

### Domains and types

```yaml
domains:
  User: [alice, bob]
  Status: { values: [draft, pending, paid], labels: { draft: "Draft" } }
```

Types: `bool`, `int[lo..hi]` (at most 10 000 values) or a domain name.

### Constants and variables

```yaml
constants:
  approver: { type: bool, index: [Clerk], values: [cleo] }     # list form: these are true
  limit:    { type: "int[0..3]", default: 2 }
variables:
  status:  { type: Status, index: [Payment], default: draft }
  amount:  { type: "int[0..3]", index: [Payment] }
  roles:   { type: bool, index: [User, Role], init: [alice.admin] }
  owner:   { type: User, init: {} }                              # default: first value
  flag: bool                                                     # short form
```

Index keys of `init`/`values` join index values with dots: `alice.admin`. Variables may be marked `ghost: true` (history variables used only by invariants).

### Actions

```yaml
actions:
  approve:
    params: { c: Clerk, p: Payment }
    guard: status[p] == pending and (approver[c] or delegate[c])
    effect: |
      approved_by[p, c] := true
      if count(x in Clerk: approved_by[p, x]) >= 1 { status[p] := approved }
    description: "{c} approves payment {p}"
    actor: c                    # a parameter, or "environment" for steps no attacker controls
    hint: Reject approvals from the payment's creator.
    essential: false            # true: never proposed by the remediation planner
    cost: 1                     # relative cost of fixing this transition
    legitimate: approver[c]     # static: instances that are part of intended use
```

Each action is instantiated for every combination of parameter values. **Effect semantics:** every right-hand side is evaluated in the state *before* the action, then assignments are applied in order (last write wins). An assignment that would put an integer out of its range disables the action.

Statements:

```
x := expr
f[a, b] := expr                       # indices may be expressions; non-constant ones expand into cases
forall v in Domain { statements }     # or: forall v in Domain: statement
if cond { statements } else { statements }
```

`effect` may also be a list of statements or a mapping `{ "f[a]": value }`.

### Expressions

| Construct | Example |
| --- | --- |
| Literals | `true`, `false`, `3`, domain values (`pending`) |
| Indexing | `has_role[u, r]`, also `has_role[u][r]` |
| Boolean | `not a`, `a and b`, `a or b`, `a => b` (also `implies`) |
| Comparison | `==  !=  <  <=  >  >=` (not chainable) |
| Arithmetic | `+  -  *` on integers |
| Membership | `status[p] in {pending, approved}` |
| Quantifiers | `forall u in User: ...`, `exists u in User, r in Role: ...` |
| Counting | `count(x in Clerk: approved_by[p, x])` |
| Conditional | `if a then 1 else 2` |

A value name that belongs to several domains (such as `none`) is resolved from context.

### Invariants

```yaml
invariants:
  four_eyes:
    always: "forall p in Payment: forall c in Clerk: not (creator[p, c] and approved_by[p, c])"
    severity: critical            # critical | high | medium | low | info
    category: separation-of-duties
    title: "{c} both created and approved payment {p}"
    description: The creator of a payment approved it.
    recommendation: Enforce creator != approver at approval time.
  no_big_single_approval:
    never: "exists p in Payment: status[p] == paid and amount[p] > limit"
  simple: "counter <= 3"          # short form of always
```

Top-level `forall`/`and` (for `always`) and `exists`/`or` (for `never`) are split into independent **obligations**, one per binding; each is checked and reported separately (`four_eyes[p=p1, c=ana]`), and `{var}` placeholders in the title are filled with the binding.

## Safety limits

| Limit | Default |
| --- | --- |
| Model size | 1 MB |
| YAML aliases / duplicate keys | rejected |
| Expression nesting | 60 levels |
| Concrete state variables | 20 000 |
| Concrete actions | 50 000 |
