# Security policy

PHANTOM STATE analyses descriptions of systems; it never connects to the systems themselves.

## Reporting a vulnerability

Please open a [private security advisory](https://github.com/AleReyes77/phantom-state/security/advisories/new) instead of a public issue. Include the model or request that triggers the problem and the version (`phantom --version`). You will get an answer within a week.

## Hardening built into the tool

* Models are data: YAML is loaded with a safe loader that rejects aliases and duplicate keys, and expressions are parsed by a dedicated parser. Nothing is evaluated with `eval` or `exec`.
* Size limits on models (1 MB), expression nesting, concrete variables and actions, plus per-scan state and time budgets, keep a single request from exhausting the server.
* The API can require an API key (`PHANTOM_API_KEY`, compared in constant time), restricts CORS origins, sends security headers and a strict Content-Security-Policy for HTML reports.
* The dashboard inserts every string with `textContent`. In Docker, nginx runs unprivileged and adds the API key server-side, so it never reaches the browser.
* Containers run as non-root users and the compose file binds ports to localhost.

## Deploying beyond localhost

Set `POSTGRES_PASSWORD` and `PHANTOM_API_KEY`, put the dashboard behind your authentication proxy, and lower `PHANTOM_MAX_STATES_CAP` / `PHANTOM_TIME_BUDGET_CAP` if untrusted users can submit models.
