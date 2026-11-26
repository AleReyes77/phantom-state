# Architecture

```mermaid
flowchart TB
    subgraph Input
      Y[YAML / JSON model] --> L[loader.py<br/>safe YAML, validation]
      SDK[TypeScript SDK builders] --> Y
      L --> S[security.py<br/>security layer → core IR]
    end
    subgraph Core
      S --> P[dsl/parser.py<br/>expressions & statements]
      P --> G[grounding.py<br/>flat transition system]
      G --> SL[slicing.py<br/>obligations & cones of influence]
    end
    subgraph Engines
      SL --> X[explicit.py<br/>BFS]
      SL --> Z[symbolic.py<br/>Z3: BMC, completeness, k-induction]
      G --> F[fuzz.py<br/>Hypothesis find + shrink]
    end
    subgraph Analysis
      X & Z & F --> R[scan.py<br/>replay, merge, verdicts]
      R --> GA[analysis/graph.py<br/>dominators, alternatives, fix plan]
      R --> RK[analysis/risk.py]
    end
    subgraph Output
      GA --> REP[report/*<br/>text, JSON, SARIF, HTML, MD, DOT, Mermaid]
      REP --> CLI[cli.py]
      REP --> API[api/app.py<br/>FastAPI]
      API --> DB[(PostgreSQL / SQLite)]
      API --> UI[dashboard<br/>TypeScript + Cytoscape]
    end
```

## Pipeline

1. **Loading** (`model/loader.py`). YAML is read with a `SafeLoader` subclass that rejects aliases (billion-laughs) and duplicate keys. Names are validated as identifiers; YAML 1.1 booleans such as `yes`/`on` used as values are reported with a hint. Line numbers of every key are recorded for error messages and SARIF locations.
2. **Security layer** (`model/security.py`). Expands the `security:` section into domains (`User`, `Role`, `Perm`, `Tenant`, `Resource`, `Service`, `SessionState`), constants (`grants`, `grants_own`, `owns`, `user_tenant`, `res_tenant`, `read_perm`, `write_perm`, `intended_read`, `intended_write`, `initial_role`, `svc_grants`, `shared`), variables (`session`, `has_role`, `sess_role`, `knows`, `modified`, `store_*`, `inflight_*`, ghosts `stale_auth`, `deputy_abuse`), actions (`login`, `logout`, `revoke_role`, one per entry endpoint, one per forward hop) and the applicable invariants. It also attaches fix hints and the `legitimate` predicate to each action.
3. **Parsing** (`dsl/`). A tokenizer and recursive-descent parser for expressions and statements. Nesting is limited, and there is no `eval`.
4. **Grounding** (`model/grounding.py`). Every variable instance gets a *slot*; every action is instantiated per parameter binding; quantifiers expand into conjunctions/disjunctions; indices that are not constant expand into if-then-else chains; constants fold; boolean and arithmetic simplification removes dead code. Guards that fold to `false` remove the action instance. Integer assignments add an in-range condition to the guard.
5. **Slicing** (`engines/slicing.py`). Invariants split into obligations. For each obligation, the cone of influence is the fixed point of "slots read by the obligation, plus the guard and right-hand-side slots of every action writing a slot in the cone". Obligations whose cone is contained in another join it.
6. **Engines.**
   * *Explicit* (`engines/explicit.py`): BFS over projected states with parent pointers. Violating states are expanded too, so a slice explored to exhaustion proves all its other obligations.
   * *Symbolic* (`engines/symbolic.py`): per slice, an incremental Z3 solver unrolls the transition relation (one integer *choice* variable per step selects the action; each slot's next value is an if-then-else over the actions that write it). For each depth it checks every open obligation, then asks whether a loop-free path one step longer exists; if not, the bound is complete and open obligations are proved. Remaining ones go through k-induction with simple-path constraints, first jointly, then individually.
   * *Property-based* (`engines/fuzz.py`): `hypothesis.find` over lists of integers; each integer picks the first enabled action at or after its index. Shrinking yields minimal sequences.
7. **Merging** (`scan.py`). Every trace is replayed on the unsliced model and must end in a state violating its obligation. Findings keep the shortest trace and the list of engines that found it. Verdicts per invariant: *violated*, *proved* (exhaustive BFS, completeness threshold, k-induction or trivially true), *bounded* or *unknown*. Contradictions between engines are reported.
8. **Analysis** (`analysis/`). Dominators of a virtual sink connected to the violating states give the chokepoints. The fix plan is a minimum-cost hitting set of attack paths, refined until the explored graphs contain no path to any phantom state. Cutting an instance that is part of intended use costs four times more; a transition without a recognised weakness costs twice as much. Alternative routes assume the illegitimate instances of the last flawed rule are fixed and search again.
9. **Reporting** (`report/`). All renderers read the same JSON report.

## REST API and storage

`api/app.py` is a FastAPI application created by `create_app()`. Scans run in a thread pool (`PHANTOM_MAX_CONCURRENT_SCANS`); progress is kept in memory and results in the database. `api/db.py` maps three tables with SQLAlchemy 2.0; JSON columns become `JSONB` on PostgreSQL. `db/init.sql` documents the same schema.

## Dashboard

A Vite build of plain TypeScript modules: `store.ts` (state and the SDK client), `views/*.ts` (model editor, scan options, findings with the trace strip and fix plan, Cytoscape attack graph, history). All text is inserted with `textContent`. In Docker it is served by unprivileged nginx, which proxies `/api` to the engine and injects the API key server-side.
