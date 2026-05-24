# API Reference

## Running Locally

```powershell
$env:CYBERSEC_AGENT_API_TOKEN="change-me"
uvicorn app.interfaces.api:create_app --factory --reload
```

The API loads `.env` automatically. All endpoints except `/health` require either:

```text
X-API-Key: <token>
Authorization: Bearer <token>
```

If `CYBERSEC_AGENT_API_TOKEN` is not set, the local development token is `local-dev-token`.

For stronger local auth, set `CYBERSEC_AGENT_API_TOKENS` instead:

```json
[
  {"token": "viewer-token", "role": "viewer"},
  {"token": "analyst-token", "role": "analyst"},
  {"token": "admin-token", "role": "admin", "expires_at": "2026-12-31T23:59:59Z"}
]
```

Roles are hierarchical: `admin` can access everything, `analyst` can run analyses and submit reviews, and `viewer` can read reports, reviews, and knowledge search results.
`expires_at` is optional and must be an ISO-8601 datetime when present.

Endpoint role requirements:

- `viewer`: `GET /reports`, `GET /reports/export`, `GET /reports/summary`, `GET /reports/{analysis_id}`, `GET /reports/{analysis_id}/download`, `GET /reviews/queue`, `GET /reviews`, `GET /reviews/export`, `GET /knowledge/search`.
- `analyst`: all viewer endpoints plus `POST /analyze/text`, `POST /analyze/file`, `POST /analyze/cve`, `POST /reports/generate`, `POST /reviews`.
- `admin`: all endpoints, including `POST /knowledge/refresh`.

Deterministic multi-agent analysis can be requested with `use_multi_agent=true` on analysis endpoints. Experimental LLM-assisted analysis can be requested with `use_llm=true`; this requires `CYBER_AGENT_MODEL`, and OpenAI selections also require `OPENAI_API_KEY`. Multi-agent mode and LLM mode are separate.
Knowledge-enabled analysis can use `knowledge_backend="simple"`, `knowledge_backend="vector"`, or `knowledge_backend="chroma"`. If omitted, the service uses `CYBER_KNOWLEDGE_BACKEND`, defaulting to `simple`. The `chroma` backend requires installing `.[vector]`.

## Security Controls

- Token authentication for all analysis/report endpoints.
- Optional role-aware tokens with expiration metadata.
- Fixed-window local rate limiting.
- 1 MB upload limit for `/analyze/file`.
- Redacted API event logs at `data/logs/api_events.log`.

## Endpoints

### `GET /health`

Returns service health without authentication.

```json
{
  "status": "ok",
  "service": "cybersec-analyst-agent"
}
```

### `POST /analyze/text`

Request:

```json
{
  "text": "High confidence CVE-2024-12345 on internet-facing outdated service.",
  "use_knowledge": false,
  "use_llm": false,
  "use_multi_agent": false,
  "knowledge_backend": "simple",
  "save": false
}
```

Response includes:

- `finding`: normalized finding object.
- `analysis`: structured analysis object.
- `markdown`: rendered Markdown report.

### `POST /analyze/file`

Multipart form upload:

```text
file=<json/csv/md/txt report>
use_knowledge=false
use_llm=false
use_multi_agent=false
knowledge_backend=simple
save=false
```

Response includes:

- `total_findings`
- `findings`
- `analyses`
- `markdown`

Supported uploads include the project finding schema plus Trivy, Semgrep, SARIF, npm audit, OSV Scanner, Bandit, ZAP Baseline, CycloneDX, Grype, and Snyk JSON samples.

### `POST /reports/generate`

Generates a report directly from an uploaded finding/scanner file. This endpoint is useful when an API client wants a Markdown, HTML, JSON, or PDF report in one request.

Multipart form upload:

```text
file=<json/csv/md/txt/log/scanner report>
format=markdown|html|json|pdf
use_knowledge=false
use_llm=false
use_multi_agent=false
knowledge_backend=simple
save=true
```

Text formats return report content in `report` with `content_encoding: "utf-8"`. PDF returns `report_base64` with `content_encoding: "base64"`.

Response includes:

- `format`
- `mime_type`
- `content_encoding`
- `report`
- `report_base64`
- `report_path`: saved path when `save=true`; empty when `save=false`.
- `total_findings`
- `findings`
- `analyses`

### `POST /analyze/cve`

Request:

```json
{
  "cve_id": "CVE-2024-12345",
  "live": false,
  "use_knowledge": false,
  "use_llm": false,
  "use_multi_agent": false,
  "knowledge_backend": "simple",
  "save": false
}
```

Response includes:

- `cve`: CVE metadata.
- `finding`: normalized CVE finding.
- `analysis`: structured analysis object.
- `markdown`: rendered Markdown report.

### `GET /reports`

Returns saved analysis history metadata. Supports `limit`.
Also supports optional `status`, `priority`, and `min_risk_score` filters.

Each report entry includes:

- `analysis_id`
- `created_at`
- `status`
- `priority`
- `risk_score`
- `report_path`
- `report_format`
- `mime_type`
- `model_used`
- `agent_version`

Valid `status` values are `POSITIVO`, `NEGATIVO`, and `INCONCLUSIVO`.
Valid `priority` values are `BAIXA`, `MEDIA`, `ALTA`, and `CRITICA`.
Valid `min_risk_score` values are integers from `0` to `20`.

### `GET /reports/export`

Returns redacted saved analysis history as text content for audit evidence or external analysis.

Query parameters:

- `format`: `json` or `csv`, default `json`.
- `limit`: maximum records, default `100`.
- `status`: optional status filter.
- `priority`: optional priority filter.
- `min_risk_score`: optional minimum risk score filter from `0` to `20`.

Response:

```json
{
  "format": "csv",
  "mime_type": "text/csv",
  "content_encoding": "utf-8",
  "total_records": 1,
  "content": "analysis_id,created_at,..."
}
```

### `GET /reports/summary`

Returns local history metrics for dashboards and TCC evidence.

Response:

```json
{
  "summary": {
    "total_analyses": 10,
    "total_reviews": 3,
    "pending_reviews": 2,
    "max_risk_score": 10,
    "average_risk_score": 6.4,
    "by_status": {
      "NEGATIVO": 7,
      "POSITIVO": 3
    },
    "by_priority": {
      "ALTA": 4,
      "BAIXA": 3
    },
    "by_review_decision": {
      "approved": 2,
      "needs-changes": 1
    }
  }
}
```

### `GET /reports/{analysis_id}`

Returns a saved analysis record and the report content if the report file is still present.

Text reports (`.md`, `.html`, `.json`, `.txt`) are returned in `report` with `content_encoding: "utf-8"`.
Binary reports such as PDF are returned in `report_base64` with `content_encoding: "base64"`.
The response also includes `report_format` and `mime_type` so clients can download or render the file correctly.

### `GET /reports/{analysis_id}/download`

Streams the saved report file directly with `Content-Disposition` and the stored report filename.
This endpoint is useful for browser or script downloads when clients do not want the inline JSON/base64 wrapper from `GET /reports/{analysis_id}`.

Only files under `reports/generated/` are served.

### `GET /reviews/queue`

Returns saved analyses pending human review. High, critical, and inconclusive analyses remain queued until reviewed.

### `POST /reviews`

Request:

```json
{
  "analysis_id": "analysis-...",
  "reviewer": "analyst",
  "decision": "approved",
  "notes": "Validated in lab"
}
```

Valid decisions are `approved`, `rejected`, and `needs-changes`.

### `GET /reviews`

Returns recorded human review decisions. Supports `analysis_id`, `decision`, and `limit`.

Valid `decision` values are `approved`, `rejected`, and `needs-changes`.

### `GET /reviews/export`

Returns redacted human review decisions as JSON or CSV text content.

Query parameters:

- `format`: `json` or `csv`, default `json`.
- `analysis_id`: optional filter for one analysis.
- `decision`: optional decision filter.
- `limit`: maximum records, default `100`.

Response:

```json
{
  "format": "json",
  "mime_type": "application/json",
  "content_encoding": "utf-8",
  "total_records": 1,
  "content": "{ \"reviews\": [] }"
}
```

### `POST /knowledge/refresh`

Refreshes the local knowledge index from Markdown files.

Query parameters:

- `knowledge_dir`: defaults to `knowledge_docs`.
- `index_path`: defaults to `data/cache/knowledge_index.json`.

Response:

```json
{
  "index_path": "data/cache/knowledge_index.json",
  "total_documents": 6
}
```

### `GET /knowledge/search`

Searches the local knowledge base using the selected backend. If the vector backend is selected and the saved index is missing, the API builds a transient in-memory index from `knowledge_docs/`.

Query parameters:

- `query`: search text.
- `limit`: maximum matches, default `3`.
- `backend`: `simple`, `vector`, or `chroma`, default `vector`.

Response includes:

- `query`
- `backend`: selected backend
- `source`: `simple-search`, `saved-index`, `transient-index`, or `chroma`
- `matches`: source path, title, and snippet for each match.
