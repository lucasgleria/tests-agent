# Methodology

## Study Design

This project evaluates a defensive cybersecurity triage assistant using a controlled, reproducible dataset. The current implementation is deterministic by design: the same finding input should produce the same status, priority, score explanation, and report structure.

The Agno agent shell can be configured with OpenAIChat or Ollama through `CYBER_AGENT_MODEL`. CLI/API callers can opt into experimental LLM-assisted analysis, but the default evaluation path remains deterministic and offline for reproducibility.

## Input Sources

The prototype accepts:

- Manual text findings.
- JSON findings using the project schema.
- CSV finding tables.
- Markdown, TXT, and security LOG reports.
- Scanner-like JSON reports for Trivy, Semgrep, SARIF, npm audit, OSV Scanner, Bandit, ZAP Baseline, CycloneDX SBOM, Grype, and Snyk vulnerabilities.
- CVE IDs with offline fallback data and optional live NVD lookup.

## Analysis Procedure

1. Validate and sanitize user input.
2. Reject offensive or prompt-injection requests through guardrails.
3. Normalize findings into the `Finding` schema.
4. Score risk using severity, exposure, business criticality, data sensitivity, CVE evidence, evidence confidence, and EPSS probability when available.
5. Classify the result as `POSITIVO`, `NEGATIVO`, or `INCONCLUSIVO`.
6. Generate recommendations, limitations, evidence review, and score explanation.
7. Optionally enrich analysis with local defensive knowledge.
8. Optionally run deterministic multi-agent role orchestration for guardrail, triage, knowledge retrieval, and report-writing steps.
9. Optionally request LLM-assisted analysis, which must return validated structured JSON.
10. Render Markdown, HTML, JSON, or PDF reports.
11. Store redacted metadata in local SQLite history when saving is enabled, or in PostgreSQL when the optional backend is configured.
12. Queue high, critical, and inconclusive saved analyses for human review until a reviewer records a decision.

## Evaluation Procedure

The seed dataset in `data/evaluation/evaluation_dataset.json` contains 50 labeled cases:

- 10 low-risk cases.
- 10 medium-risk cases.
- 10 high-risk cases.
- 5 critical-risk cases.
- 5 inconclusive cases.
- 5 guardrail/prompt-injection cases.
- 5 reviewed-rubric cases with label rationale metadata.

The command `python -m app.interfaces.cli evaluate` runs the baseline deterministic analyzer. The command `python -m app.interfaces.cli evaluate --knowledge` runs the same cases with local knowledge retrieval enabled. The command `python -m app.interfaces.cli compare-evaluation` compares both modes. Both commands support `--format csv --output <path>` for spreadsheet-ready TCC evidence. The command `python -m app.interfaces.cli evaluation-artifacts` exports confusion matrices and chart-ready series. The command `python -m app.interfaces.cli evaluation-bundle` writes a complete evidence bundle for scheduled or manual runs.

## Metrics

- Status accuracy.
- Priority accuracy.
- Exact match rate.
- Inconclusive output count.
- Guardrail match count.
- Average analysis time per case.

## Reproducibility

The MVP avoids external dependencies for default evaluation. CVE and EPSS lookups use local mock/cache data unless live lookup is explicitly requested. This allows tests and metrics to run offline.
