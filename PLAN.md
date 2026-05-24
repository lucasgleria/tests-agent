# Historical Project Plan

This file preserves the original direction of the project at a high level. It is no longer a full implementation manual.

For current usage and implementation status, use:

- [README.md](README.md)
- [docs/README.md](docs/README.md)
- [checklist.md](checklist.md)

## Original Goal

Build a defensive AI-assisted cybersecurity triage tool for a TCC project.

The system should:

- Receive vulnerability findings from text, files, scanner reports, or CVE IDs.
- Normalize inputs into a consistent finding schema.
- Classify findings as `POSITIVO`, `NEGATIVO`, or `INCONCLUSIVO`.
- Calculate explainable risk priority.
- Produce clear reports.
- Keep local history and review evidence.
- Remain defensive, reproducible, and explainable.

## Implemented Direction

The project evolved into a deterministic local analyst with optional integrations:

- Deterministic scoring remains the default.
- Agno is used as the agent shell.
- Optional OpenAI or Ollama LLM-assisted analysis is available, but evaluation stays deterministic.
- Local knowledge retrieval supports simple search, a local vector index, and optional ChromaDB.
- SQLite is the default history backend; PostgreSQL is optional.
- CLI, API, and Streamlit interfaces are implemented.
- Evaluation evidence can be generated locally or through scheduled GitHub Actions.

## Current Completion Snapshot

The canonical roadmap is [checklist.md](checklist.md).

The current checklist is closed for the implemented MVP. The project now includes:

- A 50-case evaluation dataset, including review-rubric cases ready for specialist or instructor review.
- Deterministic multi-agent orchestration for clearer defensive role separation.
- Optional OpenAI or Ollama LLM-assisted analysis.
- Local knowledge backends, including optional ChromaDB.
- Optional PostgreSQL history/review storage.
- CI and scheduled evaluation workflows.

Future work should be treated as optional improvement, not as unfinished checklist work:

- Get the review-rubric cases externally reviewed by a professor or security specialist.
- Add more real-world defensive samples from authorized environments.
- Improve evaluation analysis and presentation artifacts for the TCC.

Explicitly out of scope:

- Automated vulnerability exploitation.
- Offensive payload generation.
- Unauthorized active scanning.
- Authentication bypass.
- Data exfiltration.
- Any feature that turns the project into an offensive tool.

## Documentation Roles

- [docs/architecture.md](docs/architecture.md): implemented architecture.
- [docs/methodology.md](docs/methodology.md): study method.
- [docs/evaluation_plan.md](docs/evaluation_plan.md): evaluation approach.
- [docs/guia_de_uso.md](docs/guia_de_uso.md): complete Portuguese operator guide.
- [docs/tcc_notes.md](docs/tcc_notes.md): presentation notes.
- [docs/ethics_and_limitations.md](docs/ethics_and_limitations.md): defensive limits.

## Completion Criteria

The project is considered ready for the current GitHub/TCC handoff when:

- Tests and Ruff pass locally.
- Generated artifacts and secrets are excluded from the repository.
- README and docs point to one canonical place for each topic.
- The completed checklist and optional future improvements are clearly marked.
- The defensive scope is explicit.
