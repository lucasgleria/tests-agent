# Threat Model

## Scope

This threat model covers the local prototype application, including CLI use, the local FastAPI service, the Streamlit demo UI, generated reports, SQLite history, and optional PostgreSQL history storage.

## Assets

- User-provided vulnerability findings and report files.
- Generated Markdown, HTML, JSON, and PDF reports.
- SQLite analysis history and optional PostgreSQL analysis history.
- Local API token.
- Optional model-provider credentials such as `OPENAI_API_KEY`.
- Optional model selection through `CYBER_AGENT_MODEL`.
- Optional database credentials through `CYBERSEC_AGENT_DATABASE_URL`.

## Trust Assumptions

- Users provide findings from authorized systems or lab environments.
- The app runs locally or in a controlled academic environment.
- Generated reports are reviewed by a human before operational remediation decisions.

## Key Risks

- Sensitive tokens or passwords could appear in uploaded findings.
- A local API token could be reused outside the intended environment.
- Role-aware tokens with optional expiration reduce the blast radius of read-only or analyst API usage, but do not replace production identity management.
- Live CVE lookups can leak queried CVE IDs to external providers.
- Optional OpenAI-backed Agno configuration can send prompts and finding context to an external model provider if enabled; Ollama can also be used locally when configured.
- Users may over-trust deterministic output without validating evidence.
- Uploaded files could be malformed or too large for demonstration use.

## Existing Controls

- Guardrails reject requests for exploitation, persistence, evasion, credential theft, malware, and similar offensive activity.
- Common secrets are redacted before report and history rendering.
- The API requires role-aware local tokens and applies fixed-window rate limiting.
- The file upload endpoint rejects reports above 1 MB.
- API logs use redacted summaries and avoid storing full input payloads.
- The analyzer returns limitations and human-review flags for inconclusive or high-risk cases.
- File parsing supports constrained structured formats used by the prototype.
- Deterministic analysis remains the default; OpenAIChat or Ollama is only attached when `CYBER_AGENT_MODEL` is configured.

## Residual Risk

This MVP is suitable for controlled demonstrations, not production incident-response automation. Production use would need centralized identity, per-user authorization, encrypted storage, stricter upload limits, centralized audit logging, dependency scanning, and a formal secure deployment design.
