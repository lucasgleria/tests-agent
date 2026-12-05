# CyberSec Analyst Agent

Defensive cybersecurity triage assistant for vulnerability findings, scanner reports, CVEs, local knowledge lookup, human review, and Markdown/HTML/JSON/PDF reporting.

The project is designed for a TCC/academic demonstration and local defensive workflows. It does not exploit vulnerabilities, generate payloads, bypass authentication, or automate attacks.

## Current Status

Implemented capabilities:

- Deterministic defensive analysis with explainable risk scoring.
- CLI, FastAPI, and Streamlit interfaces.
- Text, JSON, CSV, Markdown, TXT, LOG, CVE, and scanner-style inputs.
- Scanner parsers for Trivy, Semgrep, SARIF, npm audit, OSV Scanner, Bandit, ZAP Baseline, CycloneDX SBOM, Grype, and Snyk.
- Local knowledge search with `simple`, local `vector`, and optional `chroma` backends.
- Markdown, HTML, JSON, and dependency-free PDF report generation.
- SQLite history by default, optional PostgreSQL history/review storage.
- Human review queue and review exports.
- Role-aware local API tokens, rate limiting, upload limits, and redacted API logs.
- Deterministic multi-agent mode with guardrail, triage, knowledge retrieval, and report-writing roles.
- Optional OpenAI or Ollama LLM-assisted analysis.
- 50-case evaluation dataset, metrics, chart artifacts, and scheduled evaluation bundles.
- GitHub Actions CI and scheduled evaluation workflow.

The current implementation checklist is kept in [checklist.md](checklist.md).

## Quick Start

```powershell
pip install -e .[dev,api,web,llm]
python -m ruff check app tests
python -m pytest
python -m app.interfaces.cli analyze-file data/samples/sample_findings.csv --no-save
python -m app.interfaces.cli evaluate
python -m app.interfaces.cli evaluation-bundle --output-dir reports/generated/evaluation-bundles
```

Optional dependency groups:

```powershell
pip install -e .[api]
pip install -e .[web]
pip install -e .[llm]
pip install -e .[local]
pip install -e .[vector]
pip install -e .[postgres]
```

## Common Commands

Analyze data:

```powershell
python -m app.interfaces.cli analyze-text "High confidence CVE on an internet-facing outdated service" --knowledge --no-save
python -m app.interfaces.cli analyze-text "High confidence CVE on an internet-facing outdated service" --multi-agent --no-save
python -m app.interfaces.cli analyze-file data/samples/sample_trivy_report.json --no-save
python -m app.interfaces.cli analyze-cve CVE-2024-12345 --knowledge --no-save
```

Generate reports:

```powershell
python -m app.interfaces.cli generate-report data/samples/sample_findings.csv --format markdown
python -m app.interfaces.cli generate-report data/samples/sample_findings.csv --format pdf
```

Run evaluation:

```powershell
python -m app.interfaces.cli evaluate --format json
python -m app.interfaces.cli compare-evaluation
python -m app.interfaces.cli evaluation-artifacts --format csv --output reports/generated/evaluation-artifacts.csv
python -m app.interfaces.cli evaluation-bundle --output-dir reports/generated/evaluation-bundles
```

Run interfaces:

```powershell
$env:CYBERSEC_AGENT_API_TOKEN="change-me"
uvicorn app.interfaces.api:create_app --factory --reload
streamlit run app/interfaces/web.py
```

## Documentation

Start with [docs/README.md](docs/README.md). It maps each document to its purpose and avoids repeating the same content across files.

Primary references:

- [docs/cli_reference.md](docs/cli_reference.md): complete CLI command reference.
- [docs/api.md](docs/api.md): FastAPI endpoint reference.
- [docs/guia_de_uso.md](docs/guia_de_uso.md): complete Portuguese operator guide for all implemented features.
- [docs/architecture.md](docs/architecture.md): implemented module layout and runtime flow.
- [docs/evaluation_plan.md](docs/evaluation_plan.md): evaluation dataset, metrics, and evidence outputs.
- [docs/results.md](docs/results.md): latest local verification and evaluation results.
- [docs/development.md](docs/development.md): setup, quality checks, packaging, and CI.
- [docs/tcc_notes.md](docs/tcc_notes.md): presentation-focused TCC notes.

Root Markdown files are intentionally short:

- [PLAN.md](PLAN.md): historical project plan and current completion snapshot.
- [Guide.md](Guide.md): compact development log.
- [study-file.md](study-file.md): Portuguese study index.
- [checklist.md](checklist.md): implementation checklist and roadmap.

## Repository Hygiene

Generated reports, local history, local caches, `.env`, build metadata, and temporary audit folders are ignored by `.gitignore`. Keep reusable sample inputs under `data/samples/` and generated evidence under `reports/generated/`.

Do not commit real secrets, production scan exports, private customer data, or local database files.

---

<div align="center">

<a href="https://buymeacoffee.com/lucasleria"><img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=600&size=20&pause=1200&color=F59E0B&center=true&vCenter=true&width=420&lines=Enjoyed+this+project%3F;Buy+me+a+coffee+%E2%98%95" alt="Enjoyed this project? Buy me a coffee"></a>

<a href="https://buymeacoffee.com/lucasleria" target="_blank"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me a Coffee" height="50"></a>

</div>
