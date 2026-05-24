from app.agents.cyber_agent import CybersecurityAnalystAgent
from app.schemas.finding import Finding
from app.tools.report_generator import (
    TEMPLATE_DIR,
    render_consolidated_report_html,
    render_consolidated_report_markdown,
    render_consolidated_report_pdf,
    render_report_json,
)


def test_render_consolidated_report_markdown() -> None:
    findings = [
        Finding.from_text("High confidence CVE-2024-12345 on internet-facing outdated service."),
        Finding.from_text("Optional low severity hardening note on internal panel."),
    ]
    agent = CybersecurityAnalystAgent()
    results = [agent.analyze(finding) for finding in findings]

    markdown = render_consolidated_report_markdown(findings, results)

    assert "# Security Analysis Report" in markdown
    assert "## 3. Findings Table" in markdown
    assert "Total findings: 2" in markdown
    assert "Agent version: 0.1.0" in markdown
    assert "| Finding ID | Status | Priority | Risk Score |" in markdown


def test_consolidated_markdown_template_exists() -> None:
    assert (TEMPLATE_DIR / "consolidated_report.md.j2").exists()


def test_render_report_json() -> None:
    finding = Finding.from_text("High confidence CVE-2024-12345 on internet-facing outdated service.")
    result = CybersecurityAnalystAgent().analyze(finding)

    payload = render_report_json([finding], [result])

    assert '"total_findings": 1' in payload
    assert '"source_findings"' in payload


def test_render_consolidated_report_html() -> None:
    finding = Finding.from_text("Optional low severity hardening note on internal panel.")
    result = CybersecurityAnalystAgent().analyze(finding)

    html = render_consolidated_report_html([finding], [result])

    assert "<!doctype html>" in html
    assert "<table>" in html
    assert "Security Analysis Report" in html


def test_render_consolidated_report_pdf() -> None:
    finding = Finding.from_text("High confidence CVE-2024-12345 on internet-facing outdated service.")
    result = CybersecurityAnalystAgent().analyze(finding)

    pdf = render_consolidated_report_pdf([finding], [result])

    assert pdf.startswith(b"%PDF-1.4")
    assert b"%%EOF" in pdf
