# REST API

Start it with `phantom serve` (or `docker compose up`). The OpenAPI reference is served at `/api/docs`.

When `PHANTOM_API_KEY` is set, every route except `/api/health` requires the header `X-API-Key`.

| Method | Path | Body / query | Returns |
| --- | --- | --- | --- |
| GET | `/api/health` | | `{status, version, database}` |
| GET | `/api/examples` | | bundled example models with their source |
| POST | `/api/validate` | `{source}` | `{ok, summary}` or `422 {ok: false, error: {message, path, line, col, hint}}` |
| POST | `/api/expand` | `{source}` | the core-language model generated from the security section |
| POST | `/api/models` | `{source, name?}` | stored model |
| GET | `/api/models` | `?limit=` | models, newest first |
| GET / DELETE | `/api/models/{id}` | | model with source / `204` |
| POST | `/api/scans` | `{model_id` or `source, options}`, `?wait=true` | `202` queued scan, or `200` with the report when `wait=true` |
| GET | `/api/scans` | `?limit=` | scans with status and summary |
| GET / DELETE | `/api/scans/{id}` | | scan with `progress` and `report` / `204` |
| GET | `/api/scans/{id}/report.{json,sarif,html,markdown,dot,mermaid}` | | the report in that format |
| GET | `/api/findings` | `?invariant=&min_risk=&limit=` | findings across scans |
| POST | `/api/monitor` | `{source, events` or `log, strict?}` | monitor result |
| POST | `/api/diff` | `{old_source, new_source, options?}` | diff |

## Scan options

```json
{
  "engines": ["explicit", "symbolic", "fuzz"],
  "max_states": 200000,
  "max_depth": null,
  "bmc_depth": 12,
  "induction_depth": 4,
  "fuzz_examples": 300,
  "fuzz_steps": 30,
  "slicing": true,
  "seed": 0,
  "time_budget": 120
}
```

`max_states` and `time_budget` are capped by `PHANTOM_MAX_STATES_CAP` and `PHANTOM_TIME_BUDGET_CAP`.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `PHANTOM_DATABASE_URL` | `sqlite:///./phantom.db` | SQLAlchemy URL, e.g. `postgresql+psycopg://user:pass@host/db` |
| `PHANTOM_API_KEY` | empty | require `X-API-Key` |
| `PHANTOM_CORS_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | allowed browser origins |
| `PHANTOM_MAX_CONCURRENT_SCANS` | `2` | worker threads |
| `PHANTOM_MAX_STATES_CAP` | `1000000` | upper bound for `max_states` |
| `PHANTOM_TIME_BUDGET_CAP` | `300` | upper bound for `time_budget` (seconds) |
| `PHANTOM_STATIC_DIR` | empty | serve the dashboard build from this folder |
| `PHANTOM_EXAMPLES_DIR` | auto | folder of example models |

## Example

```bash
curl -s -X POST 'http://localhost:8000/api/scans?wait=true' \
  -H 'Content-Type: application/json' \
  --data "$(jq -Rs '{source: ., options: {engines: ["explicit", "symbolic"]}}' examples/confused-deputy-cache.yaml)" \
  | jq '.report.summary'
```
