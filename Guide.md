# Development Log

This file is a compact historical log. It is not the source of truth for current usage or architecture.

Use these current references instead:

- [README.md](README.md): project overview.
- [docs/README.md](docs/README.md): documentation map.
- [checklist.md](checklist.md): current implementation checklist.
- [docs/results.md](docs/results.md): latest verification results.

## 2026-05-22 Foundation

Implemented the first deterministic defensive analyzer:

- Project package structure under `app/`.
- `Finding`, `AnalysisResult`, and report-related schemas.
- Rule-based risk scoring.
- Defensive guardrails and secret redaction.
- CLI text analysis.
- Markdown report rendering.
- Initial sample data and tests.

## 2026-05-22 Input And Enrichment Expansion

Added structured input and enrichment support:

- JSON, CSV, Markdown, TXT, and LOG parsing.
- Consolidated multi-finding reports.
- CVE lookup with local fallback and optional live lookup.
- EPSS lookup with local fallback and optional live lookup.
- Local knowledge documents under `knowledge_docs/`.
- Knowledge search and index refresh commands.

## 2026-05-23 Interfaces And Persistence

Expanded the MVP into a local application:

- FastAPI payload helpers and app factory.
- Streamlit demonstration UI.
- Markdown, HTML, JSON, and PDF report generation.
- SQLite history storage.
- History retention cleanup.
- Human review queue and review records.
- History and review exports.
- API authentication, rate limiting, upload limits, and redacted API logs.

## 2026-05-23 Evaluation And TCC Evidence

Added reproducible evaluation support:

- 50-case deterministic evaluation dataset.
- Baseline and knowledge-enabled evaluation modes.
- JSON/CSV/Markdown evaluation exports.
- Baseline-vs-knowledge comparison.
- Confusion matrices and chart-ready artifacts.
- Scheduled evaluation bundle command and GitHub Actions workflow.
- Review-rubric cases ready for external specialist or instructor review.

## 2026-05-24 Hardening And Optional Backends

Completed several optional and operational features:

- Role-aware API tokens with optional expiration.
- Saved report download endpoint.
- Additional scanner parsers for Grype and Snyk.
- Configurable knowledge backends: `simple`, `vector`, and optional `chroma`.
- Optional ChromaDB knowledge backend.
- Optional PostgreSQL history/review backend.
- Optional OpenAI or Ollama LLM-assisted analysis mode.
- Deterministic defensive multi-agent mode.
- Documentation consolidation for GitHub readiness.

## Current Source Of Truth

Current feature details are intentionally not duplicated here. Use:

- [docs/cli_reference.md](docs/cli_reference.md) for commands.
- [docs/api.md](docs/api.md) for API endpoints.
- [docs/architecture.md](docs/architecture.md) for module layout.
- [docs/evaluation_plan.md](docs/evaluation_plan.md) for evaluation.
- [docs/guia_de_uso.md](docs/guia_de_uso.md) for the complete Portuguese operator guide.
