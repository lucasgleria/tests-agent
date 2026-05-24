# Ethics and Limitations

## Ethical Position

This project is defensive and assistive. It is intended for academic study, authorized security review, controlled labs, and internal vulnerability triage. It should not be used to attack systems, bypass authentication, generate exploit payloads, establish persistence, hide activity, or extract data.

## Human Oversight

The agent supports triage but does not replace a qualified reviewer. High, critical, and inconclusive results should be reviewed by a human before remediation decisions are applied to production systems.
The local review queue records reviewer decisions for traceability, but it is not a full approval workflow or ticketing system.

## Data Privacy

The system redacts common secret patterns before rendering reports and history summaries. This is a best-effort safeguard, not a guarantee. Users should avoid uploading unnecessary secrets, credentials, personal data, or confidential production records.

## Scope Boundaries

The default MVP:

- Does not execute scanners.
- Does not actively test public targets.
- Does not exploit vulnerabilities.
- Does not validate reachability or business impact directly.
- Does not make destructive changes.

It analyzes user-provided evidence and optional local CVE/EPSS/knowledge data.

## Technical Limitations

- Risk scoring is rule-based and intentionally conservative.
- The evaluation labels are project-defined and should be reviewed by security experts before publication.
- Local knowledge retrieval is simple keyword, local term-vector, or optional ChromaDB with deterministic local hash embeddings; it is not a production semantic RAG pipeline.
- Live NVD/EPSS behavior depends on network access and external service availability.
- Streamlit and local FastAPI interfaces are demonstration surfaces, not hardened enterprise deployments.

## Misuse Risks

Potential misuse includes submitting offensive requests, trying prompt injection, storing sensitive report data, or over-trusting automated conclusions. Current controls include guardrail filtering, refusal behavior, redaction, role-aware API token checks with optional expiration, upload size limits, and explicit limitations in generated reports.

## Future Safeguards

Production-oriented versions should add external identity management, encrypted storage, formal audit logs, upload malware scanning, stricter data retention rules, expert review workflows, and deployment hardening.
