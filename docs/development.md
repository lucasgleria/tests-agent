# Development

## Install

Core editable install:

```powershell
pip install -e .
```

Development tools:

```powershell
pip install -e .[dev]
```

Optional groups:

```powershell
pip install -e .[api]
pip install -e .[web]
pip install -e .[llm]
pip install -e .[local]
pip install -e .[vector]
pip install -e .[postgres]
```

For all optional local tooling:

```powershell
pip install -e .[dev,api,web,llm,local,vector,postgres]
```

## Quality Checks

```powershell
python -m ruff check app tests
python -m pytest
```

Current local verification:

```text
Ruff: all checks passed
pytest: 202 passed
```

## Packaging

`pyproject.toml` limits package discovery to `app*` so editable installs do not accidentally package `data`, `docs`, `knowledge_docs`, `reports`, or `tests`.

## CI

`.github/workflows/ci.yml` runs on Windows and performs:

1. Checkout.
2. Python 3.11 setup.
3. `python -m pip install -e .[dev,api,web,llm]`
4. `python -m ruff check app tests`
5. `python -m pytest`

`.github/workflows/scheduled-evaluation.yml` runs weekly and on manual dispatch. It installs the same local dependencies, runs `python -m app.interfaces.cli evaluation-bundle --output-dir reports/generated/evaluation-bundles`, and uploads the generated bundle as a workflow artifact.

## Generated Local Files

Ignored local outputs include:

- `.env`
- `*.egg-info/`
- `data/cache/`
- `data/history/*.sqlite`
- `data/logs/*.log`
- `reports/generated/evaluation-bundles/`
- generated Markdown, HTML, JSON, and PDF reports under `reports/generated/`
