# Changelog

## Unreleased

* Dashboard redesign: dark theme with translucent panels and softer colours, a side menu with icons and a top bar with the scan status.
* Phantom states page: summary banner, key figures, the attack path as a chain of steps and the values of the state at the last step.
* Attack graph: reads left to right, with a different shape per kind of state, zoom controls, chokepoints and a list of attack paths that light up their steps on the graph.
* Updated dashboard screenshots.

## 1.0.0 — 2026-11-26

First release.

* Modelling language (domains, constants, variables, actions, invariants) with a dedicated parser.
* Security layer: tenants, roles with inheritance and `@own` permissions, users, resources, services, stores, endpoints, forwards with caller or service identity, session snapshots and revocation; six built-in invariants.
* Grounding with constant folding and dynamic-index expansion; cone-of-influence slicing.
* Engines: explicit BFS, Z3 (bounded model checking, completeness threshold, k-induction), Hypothesis property-based exploration with shrinking.
* Analysis: trace replay, verdicts, risk scoring, chokepoints, alternative routes, verified minimum-cost fix plan.
* Reports: text, JSON, SARIF 2.1.0, Markdown, HTML, DOT, Mermaid.
* CLI: `scan`, `validate`, `expand`, `graph`, `monitor`, `diff`, `serve`, `examples`.
* REST API (FastAPI) with PostgreSQL/SQLite storage; TypeScript SDK; web dashboard; Docker Compose; GitHub Action.
