# TCC Notes

## Research Problem

Security reports are often long, technical, and difficult for beginners to prioritize. This prototype studies whether an AI-assisted defensive agent can make vulnerability triage more explainable and repeatable.

## Prototype Scope

The implemented MVP focuses on:

- Receiving text, JSON, CSV, Markdown, TXT, LOG, and CVE IDs.
- Normalizing security logs and scanner-style JSON from Trivy, Semgrep, SARIF, npm audit, OSV Scanner, Bandit, ZAP Baseline, CycloneDX SBOM, Grype, and Snyk vulnerability reports.
- Classifying findings as positive, negative, or inconclusive.
- Producing priority, score, impact, evidence review, recommendations, limitations, and references.
- Saving report history locally.
- Maintaining a local human review queue and review decision records for high, critical, and inconclusive analyses.
- Exporting redacted history and human-review records as JSON or CSV for audit evidence and appendices.
- Summarizing local history with total analyses, review counts, pending reviews, score statistics, and status/priority distributions.
- Filtering local history and exports by status, priority, and minimum risk score for focused audit evidence.
- Exposing local knowledge search through CLI, API, and Streamlit.
- Supporting configurable local knowledge backends, including simple search, local term-vector search, and optional ChromaDB.
- Providing CLI, API, and Streamlit interfaces.
- Supporting role-aware local API tokens with optional expiration metadata.
- Supporting SQLite history by default and optional PostgreSQL history storage.
- Exposing experimental LLM-assisted analysis through CLI, API, and Streamlit while preserving deterministic defaults.
- Evaluating deterministic output against a 50-case seed dataset.
- Including review-rubric cases with label rationale metadata ready for external specialist or instructor review.
- Comparing baseline and knowledge-enabled evaluation modes.
- Exporting evaluation and comparison metrics as JSON or CSV evidence files.
- Exporting status/priority confusion matrices and chart-ready evaluation series.
- Creating scheduled-run evaluation evidence bundles locally and through GitHub Actions.
- Running Ruff and pytest locally and in GitHub Actions CI.

## Defensive Framing

The project is intentionally assistive. It does not exploit vulnerabilities, create payloads, bypass authentication, automate attacks, or scan unauthorized assets.

## Current Technical Choice

The MVP uses deterministic scoring for transparency and repeatability. The Agno agent shell can optionally attach OpenAIChat or Ollama through `CYBER_AGENT_MODEL`, while the default evaluation path remains offline and deterministic.

## Suggested Presentation Flow

1. Explain the triage problem and target users.
2. Show the architecture and defensive guardrails.
3. Demonstrate `analyze-text`, `analyze-file`, and `analyze-cve`.
4. Show report generation, history retrieval, and human review submission.
5. Run the evaluation command and explain the metrics.
6. Compare baseline and knowledge-enabled evaluation.
7. Show the knowledge search interface and explain how retrieved references are used.
8. Discuss ethics, limitations, deterministic multi-agent mode, and future RAG/dataset improvements.

## Supporting Documents

- `docs/methodology.md`: study design and reproducible evaluation procedure.
- `docs/results.md`: current test and evaluation outputs.
- `docs/ethics_and_limitations.md`: defensive framing, privacy notes, and residual risk.
- `docs/api.md`: local FastAPI endpoints and response shapes.
- `docs/cli_reference.md`: command-line reference.
- `docs/scanner_formats.md`: supported scanner-style inputs.
- `docs/development.md`: install, lint, test, and CI workflow.
- `docs/model_configuration.md`: deterministic and optional OpenAI or Ollama configuration.

## Limitations

- The scoring model is rule-based and intentionally conservative.
- Live CVE/EPSS enrichment is optional and environment-dependent.
- The local knowledge base is small.
- The web interface is designed for demonstration, not enterprise deployment.
- Human review is still required for operational decisions.

## Current Roadmap Checklist

High-priority next steps:

- [x] Larger dataset with review-rubric cases ready for specialist or instructor review.

Medium-priority next steps:

- [x] Additional scanner formats such as Grype or Snyk.
- [x] Optional ChromaDB vector backend.
- [x] Configurable knowledge backend: simple local search, local vector store, or ChromaDB.
- [x] Streamlit evaluation dashboard with metrics and history visualizations.
- [x] API route for direct saved-report file download.

Future or low-priority next steps:

- [x] Stronger authentication with roles and token expiration metadata.
- [x] Optional PostgreSQL storage.
- [x] Optional local model provider support with Ollama.
- [x] Deterministic multi-agent architecture for clearer role separation.
- [x] Scheduled evaluation workflow and local evaluation bundle command.
