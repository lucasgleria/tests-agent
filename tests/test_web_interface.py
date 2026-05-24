from pathlib import Path

import pytest

from app.interfaces.web import (
    MAX_WEB_UPLOAD_BYTES,
    _filter_value,
    analyze_findings_for_web,
    llm_caption,
    load_evaluation_comparison_download,
    load_evaluation_export_download,
    load_history_export_download,
    load_report_download,
    load_review_export_download,
    render_dashboard_html,
    render_evaluation_comparison_html,
    render_evaluation_dashboard_html,
    render_history_summary_html,
    render_history_visualization_html,
    render_knowledge_results_html,
    render_result_html,
    render_review_queue_html,
    render_reviews_html,
    submit_review_decision,
    validate_upload_size,
)
from app.schemas.finding import Finding
from app.services.memory_service import MemoryService


def test_render_dashboard_html() -> None:
    html = render_dashboard_html(history_limit=1)

    assert "CyberSec Analyst Agent" in html
    assert "<table>" in html


def test_filter_value_maps_any_to_none() -> None:
    assert _filter_value("Any") is None
    assert _filter_value(None) is None
    assert _filter_value("NEGATIVO") == "NEGATIVO"


def test_render_dashboard_html_accepts_history_filters() -> None:
    db_path = Path("data/history/test_web_filtered_dashboard.sqlite")
    if db_path.exists():
        db_path.unlink()

    service = MemoryService(db_path)
    service.save_analysis(
        command="analyze-text",
        input_summary="Filtered high issue",
        status="NEGATIVO",
        priority="ALTA",
        risk_score=8,
        report_path="reports/generated/web-filtered-high.md",
    )
    service.save_analysis(
        command="analyze-text",
        input_summary="Filtered low issue",
        status="POSITIVO",
        priority="BAIXA",
        risk_score=1,
        report_path="reports/generated/web-filtered-low.md",
    )

    html = render_dashboard_html(status="NEGATIVO", priority="ALTA", min_risk_score=8, memory=service)

    assert "NEGATIVO" in html
    assert "POSITIVO" not in html

    db_path.unlink()


def test_render_history_summary_html() -> None:
    db_path = Path("data/history/test_web_summary.sqlite")
    if db_path.exists():
        db_path.unlink()

    service = MemoryService(db_path)
    service.save_analysis(
        command="analyze-text",
        input_summary="High severity issue",
        status="NEGATIVO",
        priority="ALTA",
        risk_score=8,
        report_path="reports/generated/web-summary.md",
    )

    html = render_history_summary_html(memory=service)

    assert "History Summary" in html
    assert "Total analyses: 1" in html
    assert "Pending reviews: 1" in html
    assert "NEGATIVO: 1" in html
    assert "By Review Decision" in html

    db_path.unlink()


def test_render_history_visualization_html() -> None:
    db_path = Path("data/history/test_web_history_visualization.sqlite")
    if db_path.exists():
        db_path.unlink()

    service = MemoryService(db_path)
    service.save_analysis(
        command="analyze-text",
        input_summary="High severity issue",
        status="NEGATIVO",
        priority="ALTA",
        risk_score=8,
        report_path="reports/generated/web-visual-high.md",
    )
    service.save_analysis(
        command="analyze-text",
        input_summary="Low severity issue",
        status="POSITIVO",
        priority="BAIXA",
        risk_score=1,
        report_path="reports/generated/web-visual-low.md",
    )

    html = render_history_visualization_html(memory=service)

    assert "History Visualizations" in html
    assert "NEGATIVO" in html
    assert "POSITIVO" in html
    assert "50%" in html

    db_path.unlink()


def test_render_review_queue_html() -> None:
    db_path = Path("data/history/test_web_review_queue.sqlite")
    if db_path.exists():
        db_path.unlink()

    service = MemoryService(db_path)
    service.save_analysis(
        command="analyze-text",
        input_summary="High severity issue",
        status="NEGATIVO",
        priority="ALTA",
        risk_score=9,
        report_path="reports/generated/review.md",
    )

    html = render_review_queue_html(memory=service)

    assert "Human Review Queue" in html
    assert "NEGATIVO" in html

    db_path.unlink()


def test_render_reviews_html_filters_by_decision() -> None:
    db_path = Path("data/history/test_web_reviews_table.sqlite")
    if db_path.exists():
        db_path.unlink()

    service = MemoryService(db_path)
    approved_analysis = service.save_analysis(
        command="analyze-text",
        input_summary="Approved issue",
        status="NEGATIVO",
        priority="ALTA",
        risk_score=9,
        report_path="reports/generated/web-review-approved.md",
    )
    rejected_analysis = service.save_analysis(
        command="analyze-text",
        input_summary="Rejected issue",
        status="NEGATIVO",
        priority="ALTA",
        risk_score=8,
        report_path="reports/generated/web-review-rejected.md",
    )
    service.save_review(approved_analysis.analysis_id, reviewer="web-analyst", decision="approved", notes="ok")
    service.save_review(rejected_analysis.analysis_id, reviewer="web-analyst", decision="rejected", notes="no")

    html = render_reviews_html(decision="approved", memory=service)

    assert "Human Review Records" in html
    assert "approved" in html
    assert "rejected" not in html

    db_path.unlink()


def test_render_reviews_html_empty() -> None:
    db_path = Path("data/history/test_web_reviews_table_empty.sqlite")
    if db_path.exists():
        db_path.unlink()

    html = render_reviews_html(memory=MemoryService(db_path))

    assert "No review records found." in html

    db_path.unlink()


def test_render_result_html_escapes_markdown() -> None:
    html = render_result_html("# Result <script>")

    assert "&lt;script&gt;" in html
    assert "<pre>" in html


def test_render_knowledge_results_html() -> None:
    html = render_knowledge_results_html("CVE EPSS probability")

    assert "Knowledge Search" in html
    assert "cve-epss.md" in html


def test_render_evaluation_dashboard_html() -> None:
    html = render_evaluation_dashboard_html(use_knowledge=False)

    assert "Evaluation Metrics" in html
    assert "Total cases: 50" in html
    assert "Status accuracy" in html
    assert "Cases by Category" in html


def test_render_evaluation_comparison_html() -> None:
    html = render_evaluation_comparison_html()

    assert "Evaluation Comparison" in html
    assert "Baseline" in html
    assert "Knowledge" in html
    assert "Exact match rate" in html


def test_load_evaluation_export_download_reads_json_and_csv() -> None:
    json_name, json_content, json_mime = load_evaluation_export_download("json", use_knowledge=False)
    csv_name, csv_content, csv_mime = load_evaluation_export_download("csv", use_knowledge=True)

    assert json_name == "evaluation-baseline.json"
    assert json_mime == "application/json"
    assert '"total_cases": 50' in json_content
    assert csv_name == "evaluation-knowledge.csv"
    assert csv_mime == "text/csv"
    assert csv_content.startswith("case_id,category")


def test_load_evaluation_comparison_download_reads_json_and_csv() -> None:
    json_name, json_content, json_mime = load_evaluation_comparison_download("json")
    csv_name, csv_content, csv_mime = load_evaluation_comparison_download("csv")

    assert json_name == "evaluation-comparison.json"
    assert json_mime == "application/json"
    assert '"baseline": {' in json_content
    assert csv_name == "evaluation-comparison.csv"
    assert csv_mime == "text/csv"
    assert csv_content.startswith("metric,baseline,knowledge")


def test_evaluation_downloads_reject_invalid_format() -> None:
    with pytest.raises(ValueError, match="Evaluation export format"):
        load_evaluation_export_download("xlsx")
    with pytest.raises(ValueError, match="Evaluation comparison export format"):
        load_evaluation_comparison_download("xlsx")


def test_llm_caption_describes_mode() -> None:
    assert "Deterministic" in llm_caption(False)
    assert "OPENAI_API_KEY" in llm_caption(True)


def test_validate_upload_size_rejects_large_file() -> None:
    validate_upload_size(MAX_WEB_UPLOAD_BYTES)
    with pytest.raises(ValueError, match="1 MB limit"):
        validate_upload_size(MAX_WEB_UPLOAD_BYTES + 1)


def test_analyze_findings_for_web_saves_pdf_report(monkeypatch) -> None:
    report_path = Path("reports/generated/test-web-format.pdf")
    if report_path.exists():
        report_path.unlink()

    def fake_save_binary_report(content: bytes, suffix: str):
        assert suffix == "pdf"
        assert content.startswith(b"%PDF")
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_bytes(content)
        return report_path

    monkeypatch.setattr("app.interfaces.web.save_binary_report", fake_save_binary_report)
    monkeypatch.setattr("app.interfaces.web._record_history", lambda *args, **kwargs: None)
    finding = Finding.from_text("High confidence CVE-2024-12345 on restricted service.")

    markdown = analyze_findings_for_web([finding], save=True, report_format="pdf")

    assert "Saved pdf report:" in markdown
    assert report_path.exists()

    report_path.unlink()


def test_analyze_findings_for_web_rejects_invalid_format() -> None:
    finding = Finding.from_text("Internal low severity note.")

    with pytest.raises(ValueError, match="Report format"):
        analyze_findings_for_web([finding], save=True, report_format="docx")


def test_load_report_download_reads_saved_report() -> None:
    db_path = Path("data/history/test_web_download.sqlite")
    report_path = Path("reports/generated/test-web-download.md")
    if db_path.exists():
        db_path.unlink()
    if report_path.exists():
        report_path.unlink()

    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text("# Saved Report\n", encoding="utf-8")
    service = MemoryService(db_path)
    record = service.save_analysis(
        command="analyze-text",
        input_summary="Download note",
        status="POSITIVO",
        priority="BAIXA",
        risk_score=1,
        report_path=report_path,
    )

    file_name, content, mime_type = load_report_download(record.analysis_id, memory=service)

    assert file_name == "test-web-download.md"
    assert content == "# Saved Report\n"
    assert mime_type == "text/markdown"

    db_path.unlink()
    report_path.unlink()


def test_load_history_export_download_reads_json_and_csv() -> None:
    db_path = Path("data/history/test_web_history_export.sqlite")
    if db_path.exists():
        db_path.unlink()

    service = MemoryService(db_path)
    service.save_analysis(
        command="analyze-text",
        input_summary="Export token=abcdefghi",
        status="NEGATIVO",
        priority="ALTA",
        risk_score=8,
        report_path="reports/generated/web-export.md",
    )

    json_name, json_content, json_mime = load_history_export_download("json", memory=service)
    csv_name, csv_content, csv_mime = load_history_export_download("csv", memory=service)

    assert json_name == "history-export.json"
    assert json_mime == "application/json"
    assert '"history": [' in json_content
    assert csv_name == "history-export.csv"
    assert csv_mime == "text/csv"
    assert csv_content.startswith("analysis_id,created_at,command")
    assert "abcdefghi" not in json_content
    assert "abcdefghi" not in csv_content

    db_path.unlink()


def test_load_history_export_download_applies_filters() -> None:
    db_path = Path("data/history/test_web_filtered_history_export.sqlite")
    if db_path.exists():
        db_path.unlink()

    service = MemoryService(db_path)
    high = service.save_analysis(
        command="analyze-text",
        input_summary="Filtered high issue",
        status="NEGATIVO",
        priority="ALTA",
        risk_score=8,
        report_path="reports/generated/web-export-high.md",
    )
    service.save_analysis(
        command="analyze-text",
        input_summary="Filtered low issue",
        status="POSITIVO",
        priority="BAIXA",
        risk_score=1,
        report_path="reports/generated/web-export-low.md",
    )

    _, content, _ = load_history_export_download(
        "json",
        status="NEGATIVO",
        priority="ALTA",
        min_risk_score=8,
        memory=service,
    )

    assert high.analysis_id in content
    assert "web-export-low" not in content

    db_path.unlink()


def test_load_history_export_download_rejects_invalid_format() -> None:
    with pytest.raises(ValueError, match="History export format"):
        load_history_export_download("xlsx", memory=MemoryService("data/history/test_web_bad_export.sqlite"))

    Path("data/history/test_web_bad_export.sqlite").unlink()


def test_load_review_export_download_reads_json_and_csv() -> None:
    db_path = Path("data/history/test_web_review_export.sqlite")
    if db_path.exists():
        db_path.unlink()

    service = MemoryService(db_path)
    saved = service.save_analysis(
        command="analyze-text",
        input_summary="High severity issue",
        status="NEGATIVO",
        priority="ALTA",
        risk_score=9,
        report_path="reports/generated/web-review-export.md",
    )
    service.save_review(
        analysis_id=saved.analysis_id,
        reviewer="web-analyst",
        decision="approved",
        notes="Reviewed token=abcdefghi",
    )

    json_name, json_content, json_mime = load_review_export_download("json", memory=service)
    csv_name, csv_content, csv_mime = load_review_export_download("csv", memory=service)

    assert json_name == "review-export.json"
    assert json_mime == "application/json"
    assert '"reviews": [' in json_content
    assert csv_name == "review-export.csv"
    assert csv_mime == "text/csv"
    assert csv_content.startswith("review_id,analysis_id,created_at")
    assert "web-analyst" in json_content
    assert "abcdefghi" not in json_content
    assert "abcdefghi" not in csv_content

    db_path.unlink()


def test_load_review_export_download_applies_decision_filter() -> None:
    db_path = Path("data/history/test_web_review_decision_export.sqlite")
    if db_path.exists():
        db_path.unlink()

    service = MemoryService(db_path)
    approved_analysis = service.save_analysis(
        command="analyze-text",
        input_summary="Approved issue",
        status="NEGATIVO",
        priority="ALTA",
        risk_score=9,
        report_path="reports/generated/web-approved.md",
    )
    rejected_analysis = service.save_analysis(
        command="analyze-text",
        input_summary="Rejected issue",
        status="NEGATIVO",
        priority="ALTA",
        risk_score=8,
        report_path="reports/generated/web-rejected.md",
    )
    approved = service.save_review(approved_analysis.analysis_id, reviewer="web-analyst", decision="approved")
    service.save_review(rejected_analysis.analysis_id, reviewer="web-analyst", decision="rejected")

    _, content, _ = load_review_export_download("json", decision="approved", memory=service)

    assert approved.review_id in content
    assert "web-rejected" not in content

    db_path.unlink()


def test_load_review_export_download_rejects_invalid_format() -> None:
    with pytest.raises(ValueError, match="Review export format"):
        load_review_export_download("xlsx", memory=MemoryService("data/history/test_web_bad_review_export.sqlite"))

    Path("data/history/test_web_bad_review_export.sqlite").unlink()


def test_load_report_download_reads_pdf_report() -> None:
    db_path = Path("data/history/test_web_pdf_download.sqlite")
    report_path = Path("reports/generated/test-web-download.pdf")
    if db_path.exists():
        db_path.unlink()
    if report_path.exists():
        report_path.unlink()

    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_bytes(b"%PDF-1.4\n%%EOF\n")
    service = MemoryService(db_path)
    record = service.save_analysis(
        command="generate-report",
        input_summary="PDF report",
        status="POSITIVO",
        priority="BAIXA",
        risk_score=1,
        report_path=report_path,
    )

    file_name, content, mime_type = load_report_download(record.analysis_id, memory=service)

    assert file_name == "test-web-download.pdf"
    assert content == b"%PDF-1.4\n%%EOF\n"
    assert mime_type == "application/pdf"

    db_path.unlink()
    report_path.unlink()


def test_load_report_download_rejects_missing_report() -> None:
    db_path = Path("data/history/test_web_missing_download.sqlite")
    if db_path.exists():
        db_path.unlink()

    service = MemoryService(db_path)
    record = service.save_analysis(
        command="analyze-text",
        input_summary="Missing report note",
        status="POSITIVO",
        priority="BAIXA",
        risk_score=1,
        report_path="reports/generated/does-not-exist.md",
    )

    with pytest.raises(ValueError, match="Report file not found"):
        load_report_download(record.analysis_id, memory=service)

    db_path.unlink()


def test_submit_review_decision_records_review_and_clears_queue() -> None:
    db_path = Path("data/history/test_web_submit_review.sqlite")
    if db_path.exists():
        db_path.unlink()

    service = MemoryService(db_path)
    saved = service.save_analysis(
        command="analyze-text",
        input_summary="Critical exposed service",
        status="NEGATIVO",
        priority="CRITICA",
        risk_score=10,
        report_path="reports/generated/web-review.md",
    )

    message = submit_review_decision(
        analysis_id=saved.analysis_id,
        reviewer="web-analyst",
        decision="approved",
        notes="Validated during review",
        memory=service,
    )

    reviews = service.list_reviews(analysis_id=saved.analysis_id)
    assert "Recorded review" in message
    assert reviews[0].reviewer == "web-analyst"
    assert reviews[0].decision == "approved"
    assert service.list_pending_reviews() == []

    db_path.unlink()


def test_submit_review_decision_requires_reviewer() -> None:
    service = MemoryService("data/history/test_web_submit_review_required.sqlite")

    with pytest.raises(ValueError, match="Reviewer is required"):
        submit_review_decision("analysis-1", reviewer=" ", decision="approved", memory=service)

    Path("data/history/test_web_submit_review_required.sqlite").unlink()
