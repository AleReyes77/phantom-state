<div align="center">

# PHANTOM STATE

**Find the security states your system should never reach.**

[![CI](https://github.com/AleReyes77/phantom-state/actions/workflows/ci.yml/badge.svg)](https://github.com/AleReyes77/phantom-state/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/github/license/AleReyes77/phantom-state)](LICENSE)

A model checker for access control and service interactions. It explores every state a system of users, roles, sessions, services, caches and resources can reach, and reports the *phantom states*: reachable states that break a security invariant even though no single component reports an error.

[Español](README.es.md)

</div>

![Phantom states found in the bundled reports platform, with the attack trace of the selected one](docs/screenshots/findings.png)

## The problem

A system can have correctly authenticated users, working APIs, a healthy database, a configured firewall and services that never log an error, and still be insecure. The danger is in the **combination**:

1. A user with limited permissions calls a public API.
2. The API forwards the request to a renderer using its own, elevated service account.
3. A cache stores the rendered result keyed only by URL.

Each piece is defensible on its own. Together they let a viewer from another company read payroll data. No scanner of known vulnerabilities flags it, because nothing is individually vulnerable: the flaw is a state the system was never meant to allow.

PHANTOM STATE takes a description of the system, builds its state machine and searches it. For the scenario above it reports, in about a second:

```
PS-001  CRITICAL 9.9  mallory obtains data of acme-payroll, which belongs to another tenant
  1  mallory signs in                                              session[mallory] = active
  2  mallory calls reports-api.get-report GET /reports/{id}        inflight_get_report_render_as_service[mallory, acme_payroll] = true
  3  report-renderer.render processes the request of mallory       knows[mallory, acme_payroll] = true
     on acme-payroll with its own service account                  store_rendered_cache[acme_payroll] = true
  if 'render_via_get_report' is fixed, still reachable via:
     alice signs in → mallory signs in → alice calls get-report on acme-payroll
     → render processes alice's request → mallory calls edge-cache.cached-report on acme-payroll
```

and a remediation plan that is *verified* to cut every attack path: re-authorise at the renderer, and stop serving the shared cache without checks.

The same scan from the command line:

![phantom scan output in a terminal](docs/screenshots/cli-scan.svg)

## How it works

```mermaid
flowchart LR
    A[Model<br/>YAML or SDK] --> B[Security layer<br/>expands to a state machine]
    B --> C[Grounding<br/>concrete variables & actions]
    C --> D[Cone-of-influence<br/>slicing]
    D --> E1[Explicit BFS<br/>shortest attacks, proofs]
    D --> E2[Z3 SMT solver<br/>BMC + k-induction]
    C --> E3[Hypothesis<br/>property-based fuzzing]
    E1 & E2 & E3 --> F[Replay on the full model<br/>every trace is verified]
    F --> G[Graph analysis<br/>chokepoints, alternatives,<br/>min-cost fix plan]
    G --> H[Reports<br/>text, JSON, SARIF, HTML,<br/>Markdown, DOT, Mermaid]
```

| Stage | What it does |
| --- | --- |
| **Modelling language** | Domains, constants, state variables, parameterised actions with guards and effects, invariants (`always` / `never`) with quantifiers. Parsed by a hand-written parser: models are data, nothing is ever `eval`-ed. |
| **Security layer** | Describe tenants, roles (with inheritance and `@own` permissions), users, resources, services, stores (caches, indexes, buckets) and endpoints. It expands into the core language with six built-in invariants: unauthorised disclosure, cross-tenant disclosure, unauthorised modification, privilege escalation, stale authorisation and confused deputy. |
| **Grounding** | Expands every parameter, quantifier and index over its finite domain, folds constants and simplifies. Both engines consume this form, so they agree on semantics by construction. |
| **Slicing** | Splits each invariant into one obligation per binding and explores only the variables that can influence it. The 12-role, 30-endpoint bank example has about 10^50 states; slicing explores 63 thousand. |
| **Explicit engine** | Breadth-first search: the first violation found is the shortest attack. A slice explored to exhaustion is a *proof* that its invariants hold. |
| **Symbolic engine** | Bounded model checking with Z3, a completeness threshold (no loop-free path longer than *k*) and k-induction to prove invariants for paths of any length. |
| **Property-based engine** | Hypothesis generates random action sequences on the unsliced model and shrinks any failure to a minimal one. |
| **Graph analysis** | NetworkX dominators give the *chokepoints* every attack passes through; a counterexample-guided minimum-cost hitting set (Z3 `Optimize`) gives the smallest set of transitions to reject, re-verified on the explored graph. |

Every trace, whichever engine produced it, is replayed on the full model before it is reported. When engines disagree, the report says so.

| Model editor | Attack graph |
| --- | --- |
| ![The model editor with the summary of the state space](docs/screenshots/model.png) | ![The attack graph with chokepoints and phantom states](docs/screenshots/graph.png) |

## Quick start

### With Docker

```bash
docker compose up --build
# dashboard: http://localhost:8080   API: http://localhost:8000/api/docs
```

This starts PostgreSQL, the engine and the dashboard. Ports are bound to localhost; set `POSTGRES_PASSWORD` and `PHANTOM_API_KEY` in a `.env` file before exposing anything.

### Locally

Requires Python 3.11+ and Node 20+.

```bash
pip install -e "engine[api]"
phantom scan examples/confused-deputy-cache.yaml

npm install && npm run build      # SDK + dashboard
PHANTOM_STATIC_DIR=dashboard/dist phantom serve   # dashboard and API on http://127.0.0.1:8000
```

Without `PHANTOM_DATABASE_URL` the API stores scans in `./phantom.db` (SQLite).

## Describe a system

```yaml
phantom: 1
name: Reports platform
security:
  tenants: [acme, globex]
  roles:
    viewer:     { permissions: [reports:read] }
    hr-analyst: { permissions: [payroll:read], inherits: [viewer] }
  users:
    alice:   { roles: [hr-analyst], tenant: acme }
    mallory: { roles: [viewer],     tenant: globex }
  resources:
    acme-payroll: { tenant: acme, read: payroll:read, sensitivity: critical }
  services:
    reports-api:     { permissions: [reports:read, payroll:read] }   # over-privileged account
    report-renderer: {}
    edge-cache:      {}
  stores:
    rendered-cache: { scope: global }       # global | tenant | user
  endpoints:
    get-report:
      service: reports-api
      authorize: { permission: reports:read }
      effects: [{ forward: { to: render, identity: service } }]
    render:
      service: report-renderer
      kind: internal
      authorize: { permission: resource.read, subject: identity }
      effects: [disclose, { cache: rendered-cache }]
    cached-report:
      service: edge-cache
      effects: [{ serve: rendered-cache }]
```

Anything the security layer cannot express can be written directly in the core language — see [`examples/payment-approval-sod.yaml`](examples/payment-approval-sod.yaml) for a four-eyes approval workflow — and both can be mixed in one file. `phantom expand model.yaml` prints the core model the security layer generates.

The full reference is in [docs/modeling-language.md](docs/modeling-language.md).

## Examples

| Model | What it shows |
| --- | --- |
| [`confused-deputy-cache.yaml`](examples/confused-deputy-cache.yaml) | Confused deputy plus a URL-keyed cache: 7 phantom states, and why fixing only the deputy is not enough. |
| [`reports-platform-fixed.yaml`](examples/reports-platform-fixed.yaml) | The same platform after the fix plan: every invariant **proved**. |
| [`stale-session-revocation.yaml`](examples/stale-session-revocation.yaml) | A revoked release manager keeps deploying because services trust the roles in the session token. |
| [`fintech-platform.yaml`](examples/fintech-platform.yaml) | A bank with 12 roles, 30 endpoints, 4 services and 2 tenants: BOLA, an unchecked search index, a support escalation, a cross-bank export bucket. |
| [`payment-approval-sod.yaml`](examples/payment-approval-sod.yaml) | Separation of duties in the core language: delegation lets a clerk approve their own payment. |
| [`audit-log.jsonl`](examples/audit-log.jsonl) | A production audit log for `phantom monitor`: the real system entered a phantom state at event 5. |

## Command line

| Command | Purpose |
| --- | --- |
| `phantom scan MODEL [-f text\|json\|sarif\|markdown\|html\|dot\|mermaid] [--fail-on high]` | Explore and report. `--fail-on` makes it a CI gate. |
| `phantom validate MODEL` | Load, type-check and summarise a model: state-space size, slices, warnings. |
| `phantom expand MODEL` | Print the core-language model generated from a `security:` section. |
| `phantom graph MODEL -f dot\|mermaid\|json` | Export the attack graph. |
| `phantom monitor MODEL --log events.jsonl` | Replay a real audit log: report phantom states the system actually entered, and events the model says are impossible (model drift). |
| `phantom diff OLD NEW [--fail-on-regression]` | Compare two versions of a model: introduced, fixed and remaining phantom states. |
| `phantom serve` | Run the REST API (and the dashboard when `PHANTOM_STATIC_DIR` points to its build). |
| `phantom examples [--copy DIR]` | List or copy the bundled examples. |

Engines and budgets: `--engines explicit,symbolic,fuzz`, `--max-states`, `--max-depth`, `--bmc-depth`, `--fuzz-examples`, `--time-budget`, `--no-slicing`, `--seed`.

## In CI

```yaml
- uses: AleReyes77/phantom-state@main
  with:
    model: security/model.yaml
    fail-on: high
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: phantom-state.sarif
```

Phantom states then appear in GitHub code scanning with the attack trace as a code flow.

## REST API and SDK

The API (`/api/docs` for the interactive reference) validates models, runs scans in a worker pool, stores models, scans and findings in PostgreSQL (or SQLite) and serves every report format. See [docs/api.md](docs/api.md).

The TypeScript SDK in [`sdk/`](sdk) provides typed builders, the expression parser, validation and a client:

```ts
import { PhantomClient, SecurityModel } from "@phantom-state/sdk";

const model = new SecurityModel("Reports platform")
  .tenants("acme", "globex")
  .role("viewer", ["reports:read"])
  .user("mallory", { roles: ["viewer"], tenant: "globex" })
  /* ... */;

const client = new PhantomClient({ baseUrl: "http://localhost:8000" });
const scan = await client.scan({ source: model.toYAML() }, { engines: ["explicit", "symbolic"] }, true);
console.log(scan.report?.summary);
```

## Repository layout

```
engine/          Python engine: language, grounding, engines, analysis, reports, CLI, REST API
  phantom_state/ dsl/ model/ engines/ analysis/ report/ api/
  tests/         unit, integration and property-based tests (Hypothesis)
sdk/             TypeScript SDK (builders, parser, validation, client) with fast-check tests
dashboard/       Web dashboard (TypeScript, Vite, Cytoscape)
examples/        Example models and an audit log
db/init.sql      PostgreSQL schema
docs/            Language reference, architecture, API
action.yml       GitHub Action
```

## Testing

```bash
cd engine && pytest          # 66 tests, including random-model differential tests
npm test                     # SDK and dashboard (vitest + fast-check)
```

The property-based tests generate random models and check that BFS with and without slicing, and Z3, find exactly the same violations at the same depths, and that every counterexample replays.

## Limits

PHANTOM STATE checks the **model**, not the code: findings are as good as the description of the system. Domains are finite and kept small on purpose (a few users and resources per role are usually enough to expose an interaction bug). Liveness properties ("eventually") are out of scope; every invariant is a safety property.

## Security

Models are parsed with a YAML loader that rejects aliases and duplicate keys, expressions with a dedicated parser (no `eval`), and size, nesting and grounding limits protect the API. See [SECURITY.md](SECURITY.md) to report a vulnerability.

## License

[MIT](LICENSE)
