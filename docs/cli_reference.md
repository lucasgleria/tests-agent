# CLI Reference

Run commands with:

```powershell
python -m app.interfaces.cli <command>
```

## Analysis

```powershell
python -m app.interfaces.cli analyze-text "Internal low severity note."
python -m app.interfaces.cli analyze-text "High confidence CVE-2024-12345 on internet-facing outdated service." --knowledge --no-save
python -m app.interfaces.cli analyze-text "High confidence CVE-2024-12345 on internet-facing outdated service." --multi-agent --no-save
python -m app.interfaces.cli analyze-text "Internal low severity note." --llm --no-save
```

```powershell
python -m app.interfaces.cli analyze-file data/samples/sample_findings.csv
python -m app.interfaces.cli analyze-file data/samples/sample_security_events.log
python -m app.interfaces.cli analyze-file data/samples/sample_trivy_report.json --no-save
python -m app.interfaces.cli analyze-file data/samples/sample_semgrep_report.json --no-save
python -m app.interfaces.cli analyze-file data/samples/sample_sarif_report.json --no-save
python -m app.interfaces.cli analyze-file data/samples/sample_npm_audit_report.json --no-save
python -m app.interfaces.cli analyze-file data/samples/sample_osv_scanner_report.json --no-save
python -m app.interfaces.cli analyze-file data/samples/sample_bandit_report.json --no-save
python -m app.interfaces.cli analyze-file data/samples/sample_zap_baseline_report.json --no-save
python -m app.interfaces.cli analyze-file data/samples/sample_cyclonedx_sbom.json --no-save
python -m app.interfaces.cli analyze-file data/samples/sample_findings.csv --llm --no-save
```

```powershell
python -m app.interfaces.cli analyze-cve CVE-2024-12345
python -m app.interfaces.cli analyze-cve CVE-2024-12345 --live --knowledge --no-save
python -m app.interfaces.cli analyze-cve CVE-2024-12345 --llm --no-save
```

Flags:

- `--knowledge`: enrich with local defensive knowledge.
- `--llm`: use experimental configured LLM-assisted analysis.
- `--multi-agent`: use deterministic role-separated multi-agent analysis. This mode is separate from `--llm`.
- `--no-save`: do not write report/history.
- `--live`: for CVE analysis, try live NVD/EPSS lookup where supported.

For LLM mode, `CYBER_AGENT_MODEL` accepts `openai:<model>` or `ollama:<model>`; install `.[llm]` for OpenAI or `.[llm,local]` for Ollama.

## Reports

```powershell
python -m app.interfaces.cli generate-report data/samples/sample_findings.csv --format markdown
python -m app.interfaces.cli generate-report data/samples/sample_findings.csv --format html
python -m app.interfaces.cli generate-report data/samples/sample_findings.csv --format json
python -m app.interfaces.cli generate-report data/samples/sample_findings.csv --format pdf
```

Generated reports are written to `reports/generated/`.

## History

```powershell
python -m app.interfaces.cli show-history
python -m app.interfaces.cli show-history --limit 20
python -m app.interfaces.cli show-history --status NEGATIVO --priority ALTA --min-risk-score 8
python -m app.interfaces.cli history-summary
python -m app.interfaces.cli history-summary --format json
python -m app.interfaces.cli export-history --format json
python -m app.interfaces.cli export-history --format csv --status INCONCLUSIVO --min-risk-score 8 --output reports/generated/history-export.csv
python -m app.interfaces.cli show-analysis <analysis_id>
python -m app.interfaces.cli prune-history --days 90
```

History is stored in SQLite at `data/history/analysis_history.sqlite` by default.
To use PostgreSQL instead, install `pip install -e .[postgres]`, set `CYBERSEC_AGENT_HISTORY_BACKEND=postgres`, and set `CYBERSEC_AGENT_DATABASE_URL`.
`history-summary` reports total analyses, total reviews, pending reviews, max risk score, average risk score, counts by status and priority, and counts by review decision.
`export-history` emits redacted history records as JSON or CSV. Without `--output`, the export is printed to stdout. With `--output`, the file is written locally for audit evidence, spreadsheets, or TCC appendix material.
`show-history` and `export-history` accept `--status`, `--priority`, and `--min-risk-score` filters. Valid statuses are `POSITIVO`, `NEGATIVO`, and `INCONCLUSIVO`. Valid priorities are `BAIXA`, `MEDIA`, `ALTA`, and `CRITICA`. The minimum risk score filter accepts values from `0` to `20`.

## Human Review

```powershell
python -m app.interfaces.cli review-queue
python -m app.interfaces.cli submit-review <analysis_id> --reviewer analyst --decision approved --notes "Validated in lab"
python -m app.interfaces.cli show-reviews
python -m app.interfaces.cli show-reviews --analysis-id <analysis_id>
python -m app.interfaces.cli show-reviews --decision approved
python -m app.interfaces.cli export-reviews --format json
python -m app.interfaces.cli export-reviews --format csv --decision needs-changes --output reports/generated/review-export.csv
```

Valid review decisions are `approved`, `rejected`, and `needs-changes`.
`show-reviews` and `export-reviews` emit redacted review records. Use `--analysis-id` to filter decisions for one analysis only, and `--decision` to filter by `approved`, `rejected`, or `needs-changes`.

## Evaluation

```powershell
python -m app.interfaces.cli evaluate
python -m app.interfaces.cli evaluate --format json
python -m app.interfaces.cli evaluate --format csv --output reports/generated/evaluation-results.csv
python -m app.interfaces.cli evaluate --knowledge --format json
python -m app.interfaces.cli compare-evaluation
python -m app.interfaces.cli compare-evaluation --format json
python -m app.interfaces.cli compare-evaluation --format csv --output reports/generated/evaluation-comparison.csv
python -m app.interfaces.cli evaluation-artifacts --format json
python -m app.interfaces.cli evaluation-artifacts --format csv --output reports/generated/evaluation-artifacts.csv
python -m app.interfaces.cli evaluation-bundle --output-dir reports/generated/evaluation-bundles
python -m app.interfaces.cli evaluation-bundle --bundle-id tcc-demo-run
```

The evaluation dataset has 50 cases and reports status accuracy, priority accuracy, exact match rate, inconclusive count, guardrail matches, and average analysis time. `evaluate` and `compare-evaluation` support `markdown`, `json`, and `csv`; use `--output` to write the rendered metrics to a file. `evaluation-artifacts` exports status/priority confusion matrices plus chart-ready category, status, priority, and duration series. `evaluation-bundle` creates a timestamped evidence folder containing baseline, knowledge-enabled, comparison, artifact, and manifest files for scheduled or manual runs.

## Knowledge Index

```powershell
python -m app.interfaces.cli refresh-knowledge-index
python -m app.interfaces.cli search-knowledge "CVE EPSS probability"
python -m app.interfaces.cli search-knowledge "CVE EPSS probability" --backend simple
python -m app.interfaces.cli analyze-text "High confidence CVE-2024-12345" --knowledge --knowledge-backend vector
python -m app.interfaces.cli analyze-text "High confidence CVE-2024-12345" --knowledge --knowledge-backend chroma
```

The default index path is `data/cache/knowledge_index.json`.
Knowledge-enabled analysis defaults to `CYBER_KNOWLEDGE_BACKEND` when set, otherwise `simple`.
Valid backends are `simple`, `vector`, and `chroma`. The `chroma` backend requires `pip install -e .[vector]`.
