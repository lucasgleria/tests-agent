# Documentation Index

This directory is the canonical documentation set. Root Markdown files are short navigation or historical files to avoid repeating the same operational content.

## Start Here

- [../README.md](../README.md): project overview and quick start.
- [../checklist.md](../checklist.md): implemented features and closed roadmap checklist.
- [guia_de_uso.md](guia_de_uso.md): complete Portuguese operator guide covering every current implementation and how to use it.

## User And Operator Docs

- [cli_reference.md](cli_reference.md): CLI commands, flags, and output options.
- [api.md](api.md): FastAPI auth, roles, endpoints, and response shapes.
- [scanner_formats.md](scanner_formats.md): supported file and scanner report formats.
- [model_configuration.md](model_configuration.md): deterministic mode, OpenAI mode, and Ollama mode.

## Technical Docs

- [architecture.md](architecture.md): implemented module layout and data flow.
- [development.md](development.md): setup, quality checks, packaging, CI, and generated files.
- [threat_model.md](threat_model.md): local prototype assets, risks, controls, and residual risks.
- [ethics_and_limitations.md](ethics_and_limitations.md): defensive scope, privacy, limitations, and misuse risks.

## TCC And Evaluation Docs

- [methodology.md](methodology.md): study design and analysis procedure.
- [evaluation_plan.md](evaluation_plan.md): dataset, metrics, commands, and acceptance criteria.
- [results.md](results.md): latest local verification and evaluation results.
- [tcc_notes.md](tcc_notes.md): presentation-focused notes.

## Root Markdown Roles

- [../PLAN.md](../PLAN.md): historical plan and current completion snapshot.
- [../Guide.md](../Guide.md): compact development log.
- [../study-file.md](../study-file.md): Portuguese study index.

## Maintenance Rule

Keep one source of truth per topic:

- Add command details only to `cli_reference.md`.
- Add endpoint details only to `api.md`.
- Add broad setup and repository hygiene only to `development.md`.
- Add complete Portuguese step-by-step usage instructions only to `guia_de_uso.md`.
- Add current implementation status only to `checklist.md`.
- Add verification numbers only to `results.md` and the short quality-check note in `development.md`.
