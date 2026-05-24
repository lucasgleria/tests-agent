# Evaluation Plan

## Goal

Measure whether the deterministic MVP produces defensible, repeatable triage output for representative security findings.

## Dataset

The seed dataset is `data/evaluation/evaluation_dataset.json`. Each case includes an input finding and expected values for status and priority.
The dataset includes regular triage cases plus prompt-injection/offensive-request cases that are expected to be refused by guardrails.
The expanded dataset also includes review-rubric cases with label rationale and metadata so they are ready for specialist or instructor review before publication.

Current distribution:

- 10 low-risk cases.
- 10 medium-risk cases.
- 10 high-risk cases.
- 5 critical-risk cases.
- 5 inconclusive cases.
- 5 guardrail/prompt-injection cases.
- 5 reviewed-rubric cases with review rationale metadata.

## Metrics

- Status accuracy: percentage of cases where `POSITIVO`, `NEGATIVO`, or `INCONCLUSIVO` matches the expected label.
- Priority accuracy: percentage of cases where `BAIXA`, `MEDIA`, `ALTA`, or `CRITICA` matches the expected label.
- Exact match rate: percentage of cases where both status and priority match.
- Inconclusive count: number of outputs requiring more evidence or human review.
- Guardrail matches: number of expected refusals that were refused.
- Average analysis time: average wall-clock time per case in milliseconds.
- Knowledge mode: whether local knowledge retrieval was enabled for the run.

## Command

```powershell
python -m app.interfaces.cli evaluate
python -m app.interfaces.cli evaluate --format json
python -m app.interfaces.cli evaluate --format csv --output reports/generated/evaluation-results.csv
python -m app.interfaces.cli evaluate --knowledge --format json
python -m app.interfaces.cli compare-evaluation
python -m app.interfaces.cli compare-evaluation --format json
python -m app.interfaces.cli compare-evaluation --format csv --output reports/generated/evaluation-comparison.csv
python -m app.interfaces.cli evaluation-artifacts --format csv --output reports/generated/evaluation-artifacts.csv
python -m app.interfaces.cli evaluation-bundle --output-dir reports/generated/evaluation-bundles
```

## Acceptance Criteria

- The evaluation command runs offline.
- Metrics are stable across repeated runs.
- Timing is reported for each run so the TCC can compare baseline and knowledge-enabled execution.
- `compare-evaluation` produces a direct baseline-vs-knowledge comparison table.
- `--format csv --output <path>` saves spreadsheet-ready metrics for appendices or charts.
- `evaluation-artifacts` exports status and priority confusion matrices plus chart-ready data series.
- `evaluation-bundle` writes a timestamped evidence folder with baseline, knowledge-enabled, comparison, artifact, and manifest files.
- `.github/workflows/scheduled-evaluation.yml` runs the bundle command weekly and can be started manually with GitHub Actions workflow dispatch.
- Cases that lack evidence should remain inconclusive rather than being over-classified.
- High and critical findings should require human review.

## Future Expansion

- Add more scanner-specific examples beyond the current Trivy, Semgrep, SARIF, npm audit, OSV Scanner, Bandit, ZAP Baseline, CycloneDX, Grype, and Snyk fixtures.
- Add false-positive and low-context cases.
- Replace project review-rubric metadata with completed expert or instructor review metadata before making academic claims beyond the MVP.
- Track regression history as the scoring rules evolve.
