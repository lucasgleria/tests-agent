# Architecture

## Purpose

CyberSec Analyst Agent is a defensive vulnerability triage prototype. It accepts user-provided findings, scanner-like reports, security logs, or CVE IDs and returns structured analysis, priority, recommendations, limitations, and saved reports.

## Runtime Flow

```text
CLI / API / Streamlit UI
  -> input parsing and validation
  -> guardrail scope check and secret redaction
  -> deterministic analyzer
  -> optional deterministic multi-agent role orchestration
  -> optional local knowledge lookup
  -> report renderer
  -> SQLite or optional PostgreSQL history and review records
```

## Main Components

- `app/interfaces/cli.py`: command-line entry point for text, files, CVEs, reports, history/review display, summary, export, retention, and evaluation.
- `app/interfaces/api.py`: local FastAPI service with role-aware token authentication, rate limiting, logs, analysis, review, report/review retrieval and export, history summary metrics, and knowledge-search JSON payloads.
- `app/interfaces/web.py`: Streamlit demo interface for text, file, CVE, history, evaluation, knowledge search, file report-format selection, review submission, registered-review table with decision filter, history summary metrics and visualizations, evaluation metrics/comparison exports, status/priority/minimum-score history filters, report downloads, JSON/CSV history and review export downloads, local knowledge toggles, deterministic multi-agent toggles, and LLM-mode toggles.
- `app/agents/cyber_agent.py`: Agno-compatible agent shell, optional OpenAIChat or Ollama model configuration, deterministic MVP analysis path, and deterministic multi-agent role orchestration.
- `app/tools/risk_scoring.py`: transparent priority scoring and status selection.
- `app/tools/report_parser.py`: JSON, CSV, Markdown, TXT, and LOG ingestion, including normalized security-log events plus Trivy, Semgrep, SARIF, npm audit, OSV Scanner, Bandit, ZAP Baseline, CycloneDX, Grype, and Snyk examples.
- `app/tools/report_generator.py`: Markdown, HTML, JSON, and PDF report rendering. Consolidated Markdown uses `app/templates/consolidated_report.md.j2`.
- `app/tools/cve_lookup.py` and `app/tools/epss_lookup.py`: offline-first CVE/EPSS enrichment with optional live lookup.
- `app/knowledge/`: local defensive knowledge loading and keyword/vector search helpers.
- `app/knowledge/backends.py`: backend selector for simple keyword search, the local term-vector index, or optional ChromaDB, configurable through `CYBER_KNOWLEDGE_BACKEND` or explicit CLI/API/Web options.
- `app/knowledge/chroma_store.py`: optional ChromaDB-backed local collection using deterministic offline hash embeddings for demos when `.[vector]` is installed.
- `refresh-knowledge-index`, `search-knowledge`, API knowledge endpoints, and the Streamlit Knowledge tab: interfaces for building and inspecting local knowledge backends.
- `app/services/memory_service.py`: SQLite history, review records, lookup by ID, retention cleanup, JSON/CSV history and review export, history summary metrics, secret-minimized summaries, and backend selection.
- `app/services/postgres_memory_service.py`: optional PostgreSQL implementation for the same history/review workflow when `.[postgres]` is installed and `CYBERSEC_AGENT_DATABASE_URL` is configured.
- Human review records are stored alongside analysis history; high, critical, and inconclusive analyses remain pending until reviewed through CLI, API, or Streamlit.
- `app/services/evaluation_service.py`: deterministic dataset evaluation for TCC metrics.
- `.github/workflows/ci.yml`: Windows CI workflow that installs optional groups, runs Ruff, and runs pytest.

## Data Storage

The MVP stores analysis history in SQLite at `data/history/analysis_history.sqlite` by default. Set `CYBERSEC_AGENT_HISTORY_BACKEND=postgres` and `CYBERSEC_AGENT_DATABASE_URL` to use PostgreSQL instead. Generated reports are written under `reports/generated/`.

The database stores summary metadata only: analysis ID, timestamp, command, redacted input summary, status, priority, score, report path, model identifier, and agent version.

History and review exports reuse redacted summary fields and are available as JSON or CSV for audit evidence, spreadsheets, and TCC result appendices through CLI, API, and the Streamlit History tab.
History summary metrics aggregate local analysis and review records into total analyses, total reviews, pending reviews, score statistics, counts by status and priority, and counts by review decision.
History listing and export can be filtered by status, priority, and minimum risk score for focused audit views in CLI, API, and Streamlit.
Review listing and export can be filtered by decision for focused approval, rejection, and follow-up audit views.

## API Responses

Analysis endpoints return rendered Markdown plus structured JSON:

- `/analyze/text`: normalized finding, analysis object, and Markdown.
- `/analyze/file`: normalized findings, analysis objects, total count, and Markdown.
- `/analyze/cve`: CVE metadata, normalized finding, analysis object, and Markdown.

Each analysis endpoint can also accept deterministic multi-agent mode (`--multi-agent` in CLI or `use_multi_agent` in API). LLM mode (`--llm` in CLI or `use_llm` in API) remains opt-in and requires `CYBER_AGENT_MODEL`; OpenAI selections also require `OPENAI_API_KEY`. Multi-agent mode and LLM mode are separate.

## Dependency Groups

`pyproject.toml` defines optional groups:

```text
dev: pytest, ruff
api: fastapi, uvicorn, python-multipart
web: streamlit
llm: openai
local: ollama
vector: chromadb
postgres: psycopg
```

## Security Boundaries

This project does not run scanners, exploit targets, generate payloads, or perform active network testing. It analyzes supplied evidence and can optionally call CVE/EPSS lookup code when explicitly requested.

API endpoints except `/health` require a local API token through `X-API-Key` or `Authorization: Bearer ...`.
The legacy `CYBERSEC_AGENT_API_TOKEN` behaves as an admin token. `CYBERSEC_AGENT_API_TOKENS` can define multiple `viewer`, `analyst`, or `admin` tokens with optional expiration timestamps.
