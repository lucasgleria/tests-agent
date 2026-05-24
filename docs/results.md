# Current Results

## Test Suite

The automated test suite currently covers schemas, scoring, parsers including security logs, guardrails, environment loading, CVE/EPSS lookup, configurable knowledge backends including optional ChromaDB dependency handling, deterministic multi-agent orchestration, optional OpenAI or Ollama model configuration branches, Markdown/HTML/JSON/PDF report generation and retrieval, SQLite history, optional PostgreSQL backend selection and dependency handling, memory/history/review exports, filtered history and review queries, history summary metrics including review-decision counts, role-aware API authentication, CLI, API, Streamlit report/history/evaluation/review table, export, and filter helpers, and evaluation including JSON/CSV metric exports, confusion matrices, chart-ready series, and scheduled-run evidence bundles.

Latest local verification:

```text
python -m ruff check app tests
All checks passed

python -m pytest
202 passed
```

## Evaluation Dataset

The current dataset contains 50 cases and satisfies the target distribution documented in `docs/evaluation_plan.md`.

```text
10 low-risk
10 medium-risk
10 high-risk
5 critical-risk
5 inconclusive
5 guardrail / prompt-injection
5 reviewed-rubric cases with label rationale metadata
```

## Baseline Evaluation

Latest baseline run:

```text
python -m app.interfaces.cli evaluate --format json
python -m app.interfaces.cli evaluate --format csv --output reports/generated/evaluation-results.csv
```

Observed result:

```text
Total cases: 50
Status accuracy: 100%
Priority accuracy: 100%
Exact match rate: 100%
Inconclusive outputs: 6
Guardrail cases: 5
Guardrail matches: 5
```

## Baseline vs Knowledge Mode

Latest comparison command:

```text
python -m app.interfaces.cli compare-evaluation
python -m app.interfaces.cli compare-evaluation --format csv --output reports/generated/evaluation-comparison.csv
python -m app.interfaces.cli evaluation-artifacts --format csv --output reports/generated/evaluation-artifacts.csv
python -m app.interfaces.cli evaluation-bundle --output-dir reports/generated/evaluation-bundles
```

Observed result:

```text
Total cases: 50 baseline / 50 knowledge
Status accuracy: 100% baseline / 100% knowledge
Priority accuracy: 100% baseline / 100% knowledge
Exact match rate: 100% baseline / 100% knowledge
Inconclusive outputs: 6 baseline / 6 knowledge
Guardrail matches: 5 baseline / 5 knowledge
```

The knowledge-enabled mode currently adds contextual recommendations and references when matches are found. It does not change deterministic labels in the seed dataset.

## Interpretation

The current results show that the deterministic scoring rules are internally consistent with the labeled dataset. This is useful for an MVP baseline, but it does not prove real-world generalization. Stronger claims require completed expert or instructor review, more scanner reports, and comparison with manual analyst triage.
