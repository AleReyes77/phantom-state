# Contributing

Thanks for helping. Issues and pull requests are welcome.

## Setup

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e "engine[dev]"
npm install && npm run build
```

## Before opening a pull request

```bash
cd engine
ruff check . && ruff format --check .
mypy phantom_state
pytest
cd .. && npm test
```

* New engine behaviour needs a test; changes to the engines should keep `tests/test_properties.py` (random models, all engines must agree) green.
* New security-layer features need an example model or a test model in `tests/test_security_layer.py`.
* Keep reports backward compatible: the dashboard and the SDK read the JSON report.

## Adding an invariant to the security layer

1. Add the ghost variables or constants it needs in `model/security.py` (`_emit_declarations`).
2. Record the condition in the effects of the relevant endpoint actions (`_emit_endpoint`).
3. Emit the invariant in `_emit_invariants` with a `title`, `description` and `recommendation`.
4. Add it to `ALL_CHECKS`, the SDK `CheckId` type and `docs/modeling-language.md`.
