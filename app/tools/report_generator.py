from __future__ import annotations

import html
import json
from datetime import UTC, datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from app.agents.guardrails import redact_secrets
from app.schemas.analysis import AnalysisResult
from app.schemas.finding import Finding
from app.schemas.report import Report

TEMPLATE_DIR = Path(__file__).resolve().parents[1] / "templates"
AGENT_VERSION = "0.1.0"


def render_analysis_markdown(finding: Finding, result: AnalysisResult) -> str:
    recommendations = "\n".join(f"- {redact_secrets(item)}" for item in result.recommendations)
    limitations = "\n".join(f"- {redact_secrets(item)}" for item in result.limitations)
    explanation = "\n".join(f"- {redact_secrets(item)}" for item in result.score_explanation)
    references = "\n".join(f"- {redact_secrets(item)}" for item in result.references) or "- No external references used in MVP mode."

    return f"""# Security Analysis Report

Generated at: {datetime.now(UTC).isoformat()}

## Executive Summary

**Status:** {result.status}
**Priority:** {result.risk_level}
**Risk Score:** {result.risk_score}

{result.summary}

## Scope

- Finding ID: {redact_secrets(finding.id)}
- Title: {redact_secrets(finding.title)}
- Source: {redact_secrets(finding.source)}
- Affected asset: {redact_secrets(finding.affected_asset)}

## Technical Analysis

### Evidence Reviewed

{redact_secrets(result.evidence_review)}

### Impact

{redact_secrets(result.impact)}

### Score Explanation

{explanation}

## Recommendations

{recommendations}

## Limitations

{limitations}

## References

{references}
"""


def render_consolidated_report_markdown(
    findings: list[Finding],
    results: list[AnalysisResult],
    project_name: str = "CyberSec Analyst Agent",
) -> str:
    report = Report.from_results(results, project_name=project_name)
    findings_by_id = {finding.id: finding for finding in findings}
    details = [_render_finding_detail(findings_by_id.get(result.finding_id), result) for result in results]
    return _render_template(
        "consolidated_report.md.j2",
        {
            "agent_version": AGENT_VERSION,
            "report": report,
            "results": results,
            "details": details,
        },
    )


def _render_finding_detail(finding: Finding | None, result: AnalysisResult) -> str:
    title = redact_secrets(finding.title if finding else result.finding_id)
    evidence = redact_secrets(result.evidence_review)
    recommendations = "\n".join(f"- {redact_secrets(item)}" for item in result.recommendations)
    limitations = "\n".join(f"- {redact_secrets(item)}" for item in result.limitations)
    explanation = "\n".join(f"- {redact_secrets(item)}" for item in result.score_explanation)

    return f"""### {title}

- Finding ID: {result.finding_id}
- Status: {result.status}
- Priority: {result.risk_level}
- Risk score: {result.risk_score}

Summary:

{result.summary}

Evidence:

{evidence}

Impact:

{result.impact}

Score explanation:

{explanation}

Recommendations:

{recommendations}

Limitations:

{limitations}
"""


def save_report(markdown: str, output_dir: Path | str = "reports/generated") -> Path:
    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True)
    report_path = directory / f"analysis-{datetime.now(UTC).strftime('%Y%m%d%H%M%S')}.md"
    report_path.write_text(markdown, encoding="utf-8")
    return report_path


def render_report_json(findings: list[Finding], results: list[AnalysisResult], project_name: str = "CyberSec Analyst Agent") -> str:
    report = Report.from_results(results, project_name=project_name)
    payload = report.to_dict()
    payload["source_findings"] = [finding.to_dict() for finding in findings]
    return json.dumps(payload, indent=2, ensure_ascii=False)


def render_consolidated_report_html(
    findings: list[Finding],
    results: list[AnalysisResult],
    project_name: str = "CyberSec Analyst Agent",
) -> str:
    report = Report.from_results(results, project_name=project_name)
    rows = "\n".join(
        "<tr>"
        f"<td>{html.escape(result.finding_id)}</td>"
        f"<td>{html.escape(result.status)}</td>"
        f"<td>{html.escape(result.risk_level)}</td>"
        f"<td>{result.risk_score}</td>"
        "</tr>"
        for result in results
    )
    details = "\n".join(_render_html_detail(finding, result) for finding, result in zip(findings, results, strict=False))
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>{html.escape(project_name)} Security Report</title>
  <style>
    body {{ font-family: Arial, sans-serif; line-height: 1.5; margin: 2rem; color: #17202a; }}
    table {{ border-collapse: collapse; width: 100%; margin: 1rem 0; }}
    th, td {{ border: 1px solid #d5d8dc; padding: 0.5rem; text-align: left; }}
    th {{ background: #f4f6f7; }}
    section {{ margin-top: 1.5rem; }}
    code {{ background: #f4f6f7; padding: 0.1rem 0.25rem; }}
  </style>
</head>
<body>
  <h1>Security Analysis Report</h1>
  <p><strong>Generated at:</strong> {html.escape(report.generated_at)}</p>
  <p><strong>Project:</strong> {html.escape(report.project_name)}</p>
  <section>
    <h2>Executive Summary</h2>
    <p>{html.escape(report.executive_summary)}</p>
  </section>
  <section>
    <h2>Overall Result</h2>
    <ul>
      <li>Total findings: {report.total_findings}</li>
      <li>Positive findings: {report.positive_count}</li>
      <li>Negative findings: {report.negative_count}</li>
      <li>Inconclusive findings: {report.inconclusive_count}</li>
      <li>Critical priority: {report.critical_count}</li>
      <li>High priority: {report.high_count}</li>
      <li>Medium priority: {report.medium_count}</li>
      <li>Low priority: {report.low_count}</li>
    </ul>
  </section>
  <section>
    <h2>Findings</h2>
    <table>
      <thead><tr><th>Finding ID</th><th>Status</th><th>Priority</th><th>Risk Score</th></tr></thead>
      <tbody>{rows}</tbody>
    </table>
  </section>
  {details}
</body>
</html>
"""


def render_consolidated_report_pdf(
    findings: list[Finding],
    results: list[AnalysisResult],
    project_name: str = "CyberSec Analyst Agent",
) -> bytes:
    markdown = render_consolidated_report_markdown(findings, results, project_name=project_name)
    return render_pdf_from_text(markdown, title=f"{project_name} Security Report")


def render_pdf_from_text(text: str, title: str = "Security Analysis Report") -> bytes:
    lines = _wrapped_pdf_lines(text)
    pages = [lines[index : index + 58] for index in range(0, len(lines), 58)] or [["Security Analysis Report"]]
    objects: list[bytes] = []
    page_refs: list[int] = []
    font_ref = 3 + (len(pages) * 2)

    for page_index, page_lines in enumerate(pages):
        page_ref = 3 + (page_index * 2)
        content_ref = page_ref + 1
        page_refs.append(page_ref)
        stream = _pdf_page_stream(page_lines)
        objects.append(
            (
                f"{page_ref} 0 obj\n"
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                f"/Resources << /Font << /F1 {font_ref} 0 R >> >> /Contents {content_ref} 0 R >>\n"
                "endobj\n"
            ).encode("ascii")
        )
        objects.append(
            (
                f"{content_ref} 0 obj\n"
                f"<< /Length {len(stream)} >>\n"
                "stream\n"
            ).encode("ascii")
            + stream
            + b"\nendstream\nendobj\n"
        )

    header = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"
    catalog = b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
    kids = " ".join(f"{page_ref} 0 R" for page_ref in page_refs)
    pages_object = f"2 0 obj\n<< /Type /Pages /Kids [{kids}] /Count {len(page_refs)} >>\nendobj\n".encode("ascii")
    font_object = f"{font_ref} 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n".encode("ascii")
    all_objects = [catalog, pages_object, *objects, font_object]

    output = bytearray(header)
    offsets = [0]
    for item in all_objects:
        offsets.append(len(output))
        output.extend(item)

    xref_start = len(output)
    output.extend(f"xref\n0 {len(all_objects) + 1}\n".encode("ascii"))
    output.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        output.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    output.extend(
        (
            "trailer\n"
            f"<< /Size {len(all_objects) + 1} /Root 1 0 R /Info << /Title ({_pdf_escape(title)}) >> >>\n"
            "startxref\n"
            f"{xref_start}\n"
            "%%EOF\n"
        ).encode("ascii")
    )
    return bytes(output)


def _render_html_detail(finding: Finding, result: AnalysisResult) -> str:
    recommendations = "".join(f"<li>{html.escape(redact_secrets(item))}</li>" for item in result.recommendations)
    limitations = "".join(f"<li>{html.escape(redact_secrets(item))}</li>" for item in result.limitations)
    return f"""<section>
  <h2>{html.escape(redact_secrets(finding.title))}</h2>
  <p><strong>Status:</strong> {html.escape(result.status)}</p>
  <p><strong>Priority:</strong> {html.escape(result.risk_level)}</p>
  <p><strong>Risk score:</strong> {result.risk_score}</p>
  <p>{html.escape(redact_secrets(result.summary))}</p>
  <h3>Impact</h3>
  <p>{html.escape(redact_secrets(result.impact))}</p>
  <h3>Recommendations</h3>
  <ul>{recommendations}</ul>
  <h3>Limitations</h3>
  <ul>{limitations}</ul>
</section>"""


def save_text_report(content: str, suffix: str, output_dir: Path | str = "reports/generated") -> Path:
    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True)
    safe_suffix = suffix.lstrip(".")
    report_path = directory / f"analysis-{datetime.now(UTC).strftime('%Y%m%d%H%M%S')}.{safe_suffix}"
    report_path.write_text(content, encoding="utf-8")
    return report_path


def save_binary_report(content: bytes, suffix: str, output_dir: Path | str = "reports/generated") -> Path:
    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True)
    safe_suffix = suffix.lstrip(".")
    report_path = directory / f"analysis-{datetime.now(UTC).strftime('%Y%m%d%H%M%S')}.{safe_suffix}"
    report_path.write_bytes(content)
    return report_path


def _render_template(template_name: str, context: dict[str, object]) -> str:
    environment = Environment(
        loader=FileSystemLoader(TEMPLATE_DIR),
        autoescape=select_autoescape(enabled_extensions=()),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    template = environment.get_template(template_name)
    return template.render(**context)


def _wrapped_pdf_lines(text: str, width: int = 92) -> list[str]:
    lines: list[str] = []
    for raw_line in text.splitlines():
        line = " ".join(raw_line.replace("\t", " ").split())
        if not line:
            lines.append("")
            continue
        while len(line) > width:
            split_at = line.rfind(" ", 0, width)
            if split_at < 1:
                split_at = width
            lines.append(line[:split_at].strip())
            line = line[split_at:].strip()
        lines.append(line)
    return lines


def _pdf_page_stream(lines: list[str]) -> bytes:
    commands = ["BT", "/F1 10 Tf", "50 760 Td", "12 TL"]
    for line in lines:
        commands.append(f"({_pdf_escape(line)}) Tj")
        commands.append("T*")
    commands.append("ET")
    return "\n".join(commands).encode("latin-1", errors="replace")


def _pdf_escape(value: str) -> str:
    safe = "".join(character if character >= " " else " " for character in value)
    return safe.encode("latin-1", errors="replace").decode("latin-1").replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
