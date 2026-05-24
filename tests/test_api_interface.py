from pathlib import Path

from app.interfaces.api import (
    MAX_UPLOAD_BYTES,
    CVEAnalysisRequest,
    TextAnalysisRequest,
    analyze_cve_payload,
    analyze_file_payload,
    analyze_text_payload,
    create_app,
    generate_report_payload,
    health_payload,
    history_summary_payload,
    refresh_knowledge_payload,
    search_knowledge_payload,
)
from app.services.api_security import expected_api_token
from app.services.memory_service import MemoryService


def test_health_payload() -> None:
    assert health_payload()["status"] == "ok"


def test_analyze_text_payload_no_save() -> None:
    payload = analyze_text_payload(
        TextAnalysisRequest(
            text="High confidence CVE-2024-12345 on internet-facing outdated service.",
            save=False,
        )
    )

    assert payload["analysis"]["status"] == "NEGATIVO"
    assert "# Security Analysis Report" in payload["markdown"]


def test_analyze_text_payload_multi_agent_no_save() -> None:
    payload = analyze_text_payload(
        TextAnalysisRequest(
            text="High confidence CVE-2024-12345 on internet-facing outdated service.",
            save=False,
            use_multi_agent=True,
        )
    )

    assert payload["analysis"]["status"] == "NEGATIVO"
    assert any("Guardrail Agent" in item for item in payload["analysis"]["score_explanation"])
    assert "Multi-agent workflow" in payload["analysis"]["references"][-1]


def test_analyze_text_payload_llm_requires_configuration(monkeypatch) -> None:
    from app.agents.cyber_agent import LLMAnalysisError

    monkeypatch.delenv("CYBER_AGENT_MODEL", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    try:
        analyze_text_payload(TextAnalysisRequest(text="Internal low severity note.", save=False, use_llm=True))
    except LLMAnalysisError as exc:
        assert "CYBER_AGENT_MODEL" in str(exc)
    else:
        raise AssertionError("Expected LLMAnalysisError")


def test_analyze_file_payload_no_save() -> None:
    payload = analyze_file_payload("data/samples/sample_findings.csv", save=False)

    assert payload["total_findings"] == 2
    assert len(payload["analyses"]) == 2
    assert payload["analyses"][0]["status"] == "NEGATIVO"
    assert "## 3. Findings Table" in payload["markdown"]


def test_generate_report_payload_returns_pdf_base64() -> None:
    payload = generate_report_payload("data/samples/sample_findings.csv", output_format="pdf", save=False)

    assert payload["format"] == "pdf"
    assert payload["mime_type"] == "application/pdf"
    assert payload["content_encoding"] == "base64"
    assert payload["report"] == ""
    assert payload["report_base64"].startswith("JVBERi0xLjQ")
    assert payload["report_path"] == ""
    assert payload["total_findings"] == 2


def test_analyze_cve_payload_no_save() -> None:
    payload = analyze_cve_payload(CVEAnalysisRequest(cve_id="CVE-2024-12345", save=False))

    assert payload["cve_id"] == "CVE-2024-12345"
    assert payload["cve"]["source"] == "offline-mock"
    assert payload["finding"]["id"] == "CVE-2024-12345"
    assert payload["analysis"]["status"] == "NEGATIVO"
    assert "EPSS source: offline-mock" in payload["markdown"]


def test_fastapi_text_endpoint_accepts_authorized_body() -> None:
    from fastapi.testclient import TestClient

    client = TestClient(create_app())
    response = client.post(
        "/analyze/text",
        headers={"X-API-Key": expected_api_token()},
        json={"text": "Internal low severity note.", "save": False},
    )

    assert response.status_code == 200
    assert response.json()["analysis"]["status"] == "POSITIVO"


def test_fastapi_text_endpoint_rejects_unconfigured_llm(monkeypatch) -> None:
    from fastapi.testclient import TestClient

    monkeypatch.delenv("CYBER_AGENT_MODEL", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    client = TestClient(create_app())
    response = client.post(
        "/analyze/text",
        headers={"X-API-Key": expected_api_token()},
        json={"text": "Internal low severity note.", "save": False, "use_llm": True},
    )

    assert response.status_code == 400
    assert "CYBER_AGENT_MODEL" in response.json()["detail"]


def test_fastapi_text_endpoint_requires_api_key() -> None:
    from fastapi.testclient import TestClient

    client = TestClient(create_app())
    response = client.post(
        "/analyze/text",
        json={"text": "Internal low severity note.", "save": False},
    )

    assert response.status_code == 401


def test_fastapi_text_endpoint_accepts_bearer_token() -> None:
    from fastapi.testclient import TestClient

    client = TestClient(create_app())
    response = client.post(
        "/analyze/text",
        headers={"Authorization": f"Bearer {expected_api_token()}"},
        json={"text": "Internal low severity note.", "save": False},
    )

    assert response.status_code == 200


def test_fastapi_role_tokens_allow_viewer_reads_but_block_analysis(monkeypatch) -> None:
    from fastapi.testclient import TestClient

    monkeypatch.setenv(
        "CYBERSEC_AGENT_API_TOKENS",
        '[{"token":"viewer-token","role":"viewer"},{"token":"analyst-token","role":"analyst"}]',
    )
    client = TestClient(create_app())

    read_response = client.get("/reports", headers={"X-API-Key": "viewer-token"})
    write_response = client.post(
        "/analyze/text",
        headers={"X-API-Key": "viewer-token"},
        json={"text": "Internal low severity note.", "save": False},
    )
    analyst_response = client.post(
        "/analyze/text",
        headers={"X-API-Key": "analyst-token"},
        json={"text": "Internal low severity note.", "save": False},
    )

    assert read_response.status_code == 200
    assert write_response.status_code == 401
    assert "cannot access" in write_response.json()["detail"]
    assert analyst_response.status_code == 200


def test_fastapi_knowledge_refresh_requires_admin_role(monkeypatch) -> None:
    from fastapi.testclient import TestClient

    monkeypatch.setenv(
        "CYBERSEC_AGENT_API_TOKENS",
        '[{"token":"analyst-token","role":"analyst"},{"token":"admin-token","role":"admin"}]',
    )
    client = TestClient(create_app())

    analyst_response = client.post("/knowledge/refresh", headers={"X-API-Key": "analyst-token"})
    admin_response = client.post("/knowledge/refresh", headers={"X-API-Key": "admin-token"})

    assert analyst_response.status_code == 401
    assert "cannot access" in analyst_response.json()["detail"]
    assert admin_response.status_code == 200
    assert admin_response.json()["total_documents"] > 0


def test_fastapi_cve_endpoint_returns_structured_analysis() -> None:
    from fastapi.testclient import TestClient

    client = TestClient(create_app())
    response = client.post(
        "/analyze/cve",
        headers={"X-API-Key": expected_api_token()},
        json={"cve_id": "CVE-2024-12345", "save": False},
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["cve"]["cve_id"] == "CVE-2024-12345"
    assert payload["analysis"]["status"] == "NEGATIVO"


def test_fastapi_file_endpoint_returns_structured_analyses() -> None:
    from fastapi.testclient import TestClient

    client = TestClient(create_app())
    response = client.post(
        "/analyze/file",
        headers={"X-API-Key": expected_api_token()},
        files={"file": ("findings.csv", Path("data/samples/sample_findings.csv").read_bytes(), "text/csv")},
        data={"save": "false"},
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["total_findings"] == 2
    assert len(payload["analyses"]) == 2


def test_fastapi_generate_report_endpoint_returns_json_report() -> None:
    from fastapi.testclient import TestClient

    client = TestClient(create_app())
    response = client.post(
        "/reports/generate",
        headers={"X-API-Key": expected_api_token()},
        files={"file": ("findings.csv", Path("data/samples/sample_findings.csv").read_bytes(), "text/csv")},
        data={"format": "json", "save": "false"},
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["format"] == "json"
    assert payload["mime_type"] == "application/json"
    assert payload["content_encoding"] == "utf-8"
    assert payload["report_path"] == ""
    assert '"findings"' in payload["report"]
    assert payload["total_findings"] == 2


def test_fastapi_file_endpoint_rejects_large_upload() -> None:
    from fastapi.testclient import TestClient

    client = TestClient(create_app())
    response = client.post(
        "/analyze/file",
        headers={"X-API-Key": expected_api_token()},
        files={"file": ("large.txt", b"a" * (MAX_UPLOAD_BYTES + 1), "text/plain")},
    )

    assert response.status_code == 413
    assert "1 MB limit" in response.json()["detail"]


def test_report_payload_reads_text_report() -> None:
    from app.interfaces.api import get_report_payload

    db_path = Path("data/history/test_api_text_report.sqlite")
    report_path = Path("reports/generated/test-api-report.md")
    if db_path.exists():
        db_path.unlink()
    if report_path.exists():
        report_path.unlink()

    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text("# API Report\n", encoding="utf-8")
    saved = MemoryService(db_path).save_analysis(
        command="generate-report",
        input_summary="Text report",
        status="POSITIVO",
        priority="BAIXA",
        risk_score=1,
        report_path=report_path,
    )

    payload = get_report_payload(saved.analysis_id, memory=MemoryService(db_path))

    assert payload["report"] == "# API Report\n"
    assert payload["report_base64"] == ""
    assert payload["content_encoding"] == "utf-8"
    assert payload["mime_type"] == "text/markdown"

    db_path.unlink()
    report_path.unlink()


def test_report_download_metadata_returns_safe_report_file() -> None:
    from app.interfaces.api import get_report_download_metadata

    db_path = Path("data/history/test_api_download_report.sqlite")
    report_path = Path("reports/generated/test-api-download.md")
    if db_path.exists():
        db_path.unlink()
    if report_path.exists():
        report_path.unlink()

    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text("# Downloadable API Report\n", encoding="utf-8")
    saved = MemoryService(db_path).save_analysis(
        command="generate-report",
        input_summary="Download report",
        status="POSITIVO",
        priority="BAIXA",
        risk_score=1,
        report_path=report_path,
    )

    metadata = get_report_download_metadata(saved.analysis_id, memory=MemoryService(db_path))

    assert metadata["path"] == report_path.resolve()
    assert metadata["file_name"] == "test-api-download.md"
    assert metadata["mime_type"] == "text/markdown"

    db_path.unlink()
    report_path.unlink()


def test_report_download_metadata_rejects_path_outside_generated_reports() -> None:
    from app.interfaces.api import get_report_download_metadata

    db_path = Path("data/history/test_api_download_outside.sqlite")
    if db_path.exists():
        db_path.unlink()

    saved = MemoryService(db_path).save_analysis(
        command="generate-report",
        input_summary="Unsafe report",
        status="POSITIVO",
        priority="BAIXA",
        risk_score=1,
        report_path="README.md",
    )

    try:
        get_report_download_metadata(saved.analysis_id, memory=MemoryService(db_path))
    except PermissionError as exc:
        assert "reports/generated" in str(exc)
    else:
        raise AssertionError("Expected PermissionError")

    db_path.unlink()


def test_export_reports_payload_returns_csv() -> None:
    from app.interfaces.api import export_reports_payload

    db_path = Path("data/history/test_api_export_report.sqlite")
    if db_path.exists():
        db_path.unlink()

    service = MemoryService(db_path)
    service.save_analysis(
        command="analyze-text",
        input_summary="Export token=abcdefghi",
        status="NEGATIVO",
        priority="ALTA",
        risk_score=8,
        report_path="reports/generated/export.md",
    )

    payload = export_reports_payload(limit=10, output_format="csv", memory=service)

    assert payload["format"] == "csv"
    assert payload["mime_type"] == "text/csv"
    assert payload["total_records"] == 1
    assert "analyze-text" in payload["content"]
    assert "abcdefghi" not in payload["content"]

    db_path.unlink()


def test_report_payloads_filter_history_by_status_and_priority() -> None:
    from app.interfaces.api import export_reports_payload, list_reports_payload

    db_path = Path("data/history/test_api_filtered_reports.sqlite")
    if db_path.exists():
        db_path.unlink()

    service = MemoryService(db_path)
    high = service.save_analysis(
        command="analyze-text",
        input_summary="Filtered high issue",
        status="NEGATIVO",
        priority="ALTA",
        risk_score=8,
        report_path="reports/generated/filtered-high.md",
    )
    service.save_analysis(
        command="analyze-text",
        input_summary="Filtered low issue",
        status="POSITIVO",
        priority="BAIXA",
        risk_score=1,
        report_path="reports/generated/filtered-low.md",
    )

    listed = list_reports_payload(status="NEGATIVO", priority="ALTA", min_risk_score=8, memory=service)
    exported = export_reports_payload(
        output_format="json",
        status="NEGATIVO",
        priority="ALTA",
        min_risk_score=8,
        memory=service,
    )

    assert [item["analysis_id"] for item in listed["reports"]] == [high.analysis_id]
    assert high.analysis_id in exported["content"]
    assert "filtered-low" not in exported["content"]

    db_path.unlink()


def test_history_summary_payload_returns_metrics() -> None:
    db_path = Path("data/history/test_api_history_summary.sqlite")
    if db_path.exists():
        db_path.unlink()

    service = MemoryService(db_path)
    service.save_analysis(
        command="analyze-text",
        input_summary="High severity issue",
        status="NEGATIVO",
        priority="ALTA",
        risk_score=8,
        report_path="reports/generated/api-summary.md",
    )

    payload = history_summary_payload(memory=service)

    assert payload["summary"]["total_analyses"] == 1
    assert payload["summary"]["pending_reviews"] == 1
    assert payload["summary"]["by_status"] == {"NEGATIVO": 1}

    db_path.unlink()


def test_report_payload_reads_pdf_report_as_base64() -> None:
    from app.interfaces.api import get_report_payload

    db_path = Path("data/history/test_api_pdf_report.sqlite")
    report_path = Path("reports/generated/test-api-report.pdf")
    if db_path.exists():
        db_path.unlink()
    if report_path.exists():
        report_path.unlink()

    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_bytes(b"%PDF-1.4\n%%EOF\n")
    saved = MemoryService(db_path).save_analysis(
        command="generate-report",
        input_summary="PDF report",
        status="POSITIVO",
        priority="BAIXA",
        risk_score=1,
        report_path=report_path,
    )

    payload = get_report_payload(saved.analysis_id, memory=MemoryService(db_path))

    assert payload["report"] == ""
    assert payload["report_base64"] == "JVBERi0xLjQKJSVFT0YK"
    assert payload["content_encoding"] == "base64"
    assert payload["mime_type"] == "application/pdf"

    db_path.unlink()
    report_path.unlink()


def test_review_payloads_round_trip() -> None:
    service = MemoryService()
    saved = service.save_analysis(
        command="analyze-text",
        input_summary="High severity issue",
        status="NEGATIVO",
        priority="ALTA",
        risk_score=9,
        report_path="reports/generated/api-review.md",
    )

    from app.interfaces.api import list_review_queue_payload, list_reviews_payload, submit_review_payload

    queue = list_review_queue_payload(limit=100)
    assert any(item["analysis_id"] == saved.analysis_id for item in queue["pending_reviews"])

    submitted = submit_review_payload(saved.analysis_id, reviewer="api-analyst", decision="approved", notes="ok")
    assert submitted["review"]["decision"] == "approved"

    reviews = list_reviews_payload(analysis_id=saved.analysis_id)
    assert reviews["reviews"][0]["analysis_id"] == saved.analysis_id


def test_export_reviews_payload_returns_json() -> None:
    from app.interfaces.api import export_reviews_payload

    db_path = Path("data/history/test_api_review_export.sqlite")
    if db_path.exists():
        db_path.unlink()

    service = MemoryService(db_path)
    saved = service.save_analysis(
        command="analyze-text",
        input_summary="High severity issue",
        status="NEGATIVO",
        priority="ALTA",
        risk_score=9,
        report_path="reports/generated/api-review-export.md",
    )
    service.save_review(
        analysis_id=saved.analysis_id,
        reviewer="api-analyst",
        decision="approved",
        notes="Reviewed token=abcdefghi",
    )

    payload = export_reviews_payload(
        analysis_id=saved.analysis_id,
        output_format="json",
        memory=service,
    )

    assert payload["format"] == "json"
    assert payload["mime_type"] == "application/json"
    assert payload["total_records"] == 1
    assert '"reviews": [' in payload["content"]
    assert "api-analyst" in payload["content"]
    assert "abcdefghi" not in payload["content"]

    db_path.unlink()


def test_review_payloads_filter_by_decision() -> None:
    from app.interfaces.api import export_reviews_payload, list_reviews_payload

    db_path = Path("data/history/test_api_review_decision_filter.sqlite")
    if db_path.exists():
        db_path.unlink()

    service = MemoryService(db_path)
    approved_analysis = service.save_analysis(
        command="analyze-text",
        input_summary="Approved issue",
        status="NEGATIVO",
        priority="ALTA",
        risk_score=9,
        report_path="reports/generated/api-approved.md",
    )
    rejected_analysis = service.save_analysis(
        command="analyze-text",
        input_summary="Rejected issue",
        status="NEGATIVO",
        priority="ALTA",
        risk_score=8,
        report_path="reports/generated/api-rejected.md",
    )
    approved = service.save_review(approved_analysis.analysis_id, reviewer="api-analyst", decision="approved")
    service.save_review(rejected_analysis.analysis_id, reviewer="api-analyst", decision="rejected")

    listed = list_reviews_payload(decision="approved", memory=service)
    exported = export_reviews_payload(output_format="json", decision="approved", memory=service)

    assert [item["review_id"] for item in listed["reviews"]] == [approved.review_id]
    assert approved.review_id in exported["content"]
    assert "api-rejected" not in exported["content"]

    db_path.unlink()


def test_knowledge_payloads_refresh_and_search() -> None:
    index_path = Path("data/cache/test_api_knowledge_index.json")
    if index_path.exists():
        index_path.unlink()

    refreshed = refresh_knowledge_payload(index_path=str(index_path))
    search = search_knowledge_payload("CVE EPSS probability", index_path=str(index_path))

    assert refreshed["total_documents"] > 0
    assert search["source"] == "saved-index"
    assert search["matches"]
    assert any("cve-epss.md" in match["source"] for match in search["matches"])

    index_path.unlink()


def test_fastapi_knowledge_search_endpoint() -> None:
    from fastapi.testclient import TestClient

    client = TestClient(create_app())
    response = client.get(
        "/knowledge/search",
        headers={"X-API-Key": expected_api_token()},
        params={"query": "CVE EPSS probability"},
    )

    assert response.status_code == 200
    assert response.json()["matches"]


def test_fastapi_knowledge_search_rejects_invalid_backend() -> None:
    from fastapi.testclient import TestClient

    client = TestClient(create_app())
    response = client.get(
        "/knowledge/search",
        headers={"X-API-Key": expected_api_token()},
        params={"query": "CVE EPSS probability", "backend": "remote"},
    )

    assert response.status_code == 400
    assert "Knowledge backend" in response.json()["detail"]


def test_fastapi_reports_export_endpoint() -> None:
    from fastapi.testclient import TestClient

    client = TestClient(create_app())
    response = client.get(
        "/reports/export",
        headers={"X-API-Key": expected_api_token()},
        params={"format": "json", "limit": 1},
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["format"] == "json"
    assert payload["content_encoding"] == "utf-8"
    assert '"history":' in payload["content"]


def test_fastapi_reports_rejects_invalid_filter() -> None:
    from fastapi.testclient import TestClient

    client = TestClient(create_app())
    response = client.get(
        "/reports",
        headers={"X-API-Key": expected_api_token()},
        params={"status": "BAD"},
    )

    assert response.status_code == 400
    assert "History status filter" in response.json()["detail"]


def test_fastapi_reports_summary_endpoint() -> None:
    from fastapi.testclient import TestClient

    client = TestClient(create_app())
    response = client.get(
        "/reports/summary",
        headers={"X-API-Key": expected_api_token()},
    )

    assert response.status_code == 200
    assert "total_analyses" in response.json()["summary"]


def test_fastapi_report_download_endpoint_streams_saved_file() -> None:
    from fastapi.testclient import TestClient

    report_path = Path("reports/generated/test-api-endpoint-download.md")
    if report_path.exists():
        report_path.unlink()

    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_bytes(b"# Endpoint Download\n")
    saved = MemoryService().save_analysis(
        command="generate-report",
        input_summary="Endpoint download report",
        status="POSITIVO",
        priority="BAIXA",
        risk_score=1,
        report_path=report_path,
    )

    client = TestClient(create_app())
    response = client.get(
        f"/reports/{saved.analysis_id}/download",
        headers={"X-API-Key": expected_api_token()},
    )

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/markdown")
    assert "test-api-endpoint-download.md" in response.headers["content-disposition"]
    assert response.content == b"# Endpoint Download\n"

    report_path.unlink()


def test_fastapi_reviews_export_endpoint() -> None:
    from fastapi.testclient import TestClient

    client = TestClient(create_app())
    response = client.get(
        "/reviews/export",
        headers={"X-API-Key": expected_api_token()},
        params={"format": "csv", "limit": 1},
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["format"] == "csv"
    assert payload["content_encoding"] == "utf-8"
    assert payload["content"].startswith("review_id,analysis_id,created_at")


def test_fastapi_reviews_rejects_invalid_decision_filter() -> None:
    from fastapi.testclient import TestClient

    client = TestClient(create_app())
    response = client.get(
        "/reviews",
        headers={"X-API-Key": expected_api_token()},
        params={"decision": "bad"},
    )

    assert response.status_code == 400
    assert "Review decision" in response.json()["detail"]
