from __future__ import annotations

import html
from pathlib import Path
from tempfile import NamedTemporaryFile

from app.agents.cyber_agent import CybersecurityAnalystAgent, LLMAnalysisError
from app.interfaces.cli import _model_used, _record_history, analyze_cve_id, analyze_finding
from app.knowledge.backends import search_configured_knowledge
from app.knowledge.vector_store import DEFAULT_INDEX_PATH, refresh_index
from app.schemas.finding import Finding
from app.services.env_loader import load_project_env
from app.services.evaluation_service import (
    compare_evaluation_modes,
    render_evaluation_comparison_csv,
    render_evaluation_comparison_json,
    render_evaluation_csv,
    render_evaluation_json,
    run_evaluation,
)
from app.services.memory_service import (
    MemoryService,
    create_memory_service,
    history_summary_to_dict,
    render_history_csv,
    render_history_json,
    render_reviews_csv,
    render_reviews_json,
)
from app.tools.report_generator import (
    render_analysis_markdown,
    render_consolidated_report_html,
    render_consolidated_report_markdown,
    render_consolidated_report_pdf,
    render_report_json,
    save_binary_report,
    save_report,
    save_text_report,
)
from app.tools.report_parser import parse_report_file

MAX_WEB_UPLOAD_BYTES = 1_000_000
WEB_REPORT_FORMATS = ("markdown", "html", "json", "pdf")


WEB_HISTORY_STATUS_FILTERS = ("Any", "POSITIVO", "NEGATIVO", "INCONCLUSIVO")
WEB_HISTORY_PRIORITY_FILTERS = ("Any", "BAIXA", "MEDIA", "ALTA", "CRITICA")
WEB_REVIEW_DECISION_FILTERS = ("Any", "approved", "rejected", "needs-changes")


def _filter_value(value: str | None) -> str | None:
    if value is None or value == "Any":
        return None
    return value


def render_dashboard_html(
    history_limit: int = 5,
    status: str | None = None,
    priority: str | None = None,
    min_risk_score: int | None = None,
    memory: MemoryService | None = None,
) -> str:
    service = memory or create_memory_service()
    records = service.list_history(
        limit=history_limit,
        status=status,
        priority=priority,
        min_risk_score=min_risk_score,
    )
    rows = "\n".join(
        "<tr>"
        f"<td>{html.escape(record.created_at)}</td>"
        f"<td>{html.escape(record.command)}</td>"
        f"<td>{html.escape(record.status)}</td>"
        f"<td>{html.escape(record.priority)}</td>"
        f"<td>{record.risk_score}</td>"
        "</tr>"
        for record in records
    )
    return f"""<section>
  <h1>CyberSec Analyst Agent</h1>
  <table>
    <thead><tr><th>Created</th><th>Command</th><th>Status</th><th>Priority</th><th>Score</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
</section>"""


def render_history_summary_html(memory: MemoryService | None = None) -> str:
    service = memory or create_memory_service()
    summary = history_summary_to_dict(service.summarize_history())
    status_rows = "".join(
        f"<li>{html.escape(status)}: {count}</li>"
        for status, count in dict(summary["by_status"]).items()
    )
    priority_rows = "".join(
        f"<li>{html.escape(priority)}: {count}</li>"
        for priority, count in dict(summary["by_priority"]).items()
    )
    review_rows = "".join(
        f"<li>{html.escape(decision)}: {count}</li>"
        for decision, count in dict(summary["by_review_decision"]).items()
    )
    return f"""<section>
  <h2>History Summary</h2>
  <p>Total analyses: {summary["total_analyses"]}</p>
  <p>Total reviews: {summary["total_reviews"]}</p>
  <p>Pending reviews: {summary["pending_reviews"]}</p>
  <p>Max risk score: {summary["max_risk_score"]}</p>
  <p>Average risk score: {summary["average_risk_score"]}</p>
  <h3>By Status</h3>
  <ul>{status_rows or "<li>none: 0</li>"}</ul>
  <h3>By Priority</h3>
  <ul>{priority_rows or "<li>none: 0</li>"}</ul>
  <h3>By Review Decision</h3>
  <ul>{review_rows or "<li>none: 0</li>"}</ul>
</section>"""


def render_history_visualization_html(memory: MemoryService | None = None) -> str:
    service = memory or create_memory_service()
    summary = history_summary_to_dict(service.summarize_history())
    status_rows = _bar_rows(dict(summary["by_status"]))
    priority_rows = _bar_rows(dict(summary["by_priority"]))
    review_rows = _bar_rows(dict(summary["by_review_decision"]))
    return f"""<section>
  <h2>History Visualizations</h2>
  <h3>Status</h3>
  <table>
    <thead><tr><th>Label</th><th>Count</th><th>Share</th></tr></thead>
    <tbody>{status_rows}</tbody>
  </table>
  <h3>Priority</h3>
  <table>
    <thead><tr><th>Label</th><th>Count</th><th>Share</th></tr></thead>
    <tbody>{priority_rows}</tbody>
  </table>
  <h3>Review Decisions</h3>
  <table>
    <thead><tr><th>Label</th><th>Count</th><th>Share</th></tr></thead>
    <tbody>{review_rows}</tbody>
  </table>
</section>"""


def render_review_queue_html(history_limit: int = 5, memory: MemoryService | None = None) -> str:
    service = memory or create_memory_service()
    records = service.list_pending_reviews(limit=history_limit)
    if not records:
        return "<section><h2>Human Review Queue</h2><p>No analyses are pending human review.</p></section>"

    rows = "\n".join(
        "<tr>"
        f"<td>{html.escape(record.created_at)}</td>"
        f"<td>{html.escape(record.analysis_id)}</td>"
        f"<td>{html.escape(record.status)}</td>"
        f"<td>{html.escape(record.priority)}</td>"
        f"<td>{record.risk_score}</td>"
        "</tr>"
        for record in records
    )
    return f"""<section>
  <h2>Human Review Queue</h2>
  <table>
    <thead><tr><th>Created</th><th>Analysis ID</th><th>Status</th><th>Priority</th><th>Score</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
</section>"""


def render_reviews_html(
    limit: int = 10,
    decision: str | None = None,
    memory: MemoryService | None = None,
) -> str:
    service = memory or create_memory_service()
    records = service.list_reviews(limit=limit, decision=decision)
    if not records:
        return "<section><h2>Human Review Records</h2><p>No review records found.</p></section>"

    rows = "\n".join(
        "<tr>"
        f"<td>{html.escape(record.created_at)}</td>"
        f"<td>{html.escape(record.analysis_id)}</td>"
        f"<td>{html.escape(record.reviewer)}</td>"
        f"<td>{html.escape(record.decision)}</td>"
        f"<td>{html.escape(record.notes)}</td>"
        "</tr>"
        for record in records
    )
    return f"""<section>
  <h2>Human Review Records</h2>
  <table>
    <thead><tr><th>Created</th><th>Analysis ID</th><th>Reviewer</th><th>Decision</th><th>Notes</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
</section>"""


def render_evaluation_dashboard_html(use_knowledge: bool = False) -> str:
    summary = run_evaluation(use_knowledge=use_knowledge)
    category_rows = _bar_rows(_counts_by_category(summary))
    return f"""<section>
  <h2>Evaluation Metrics</h2>
  <p>Knowledge mode: {"enabled" if summary.used_knowledge else "disabled"}</p>
  <p>Total cases: {summary.total_cases}</p>
  <p>Status accuracy: {summary.status_accuracy:.2%}</p>
  <p>Priority accuracy: {summary.priority_accuracy:.2%}</p>
  <p>Exact match rate: {summary.exact_match_rate:.2%}</p>
  <p>Inconclusive outputs: {summary.inconclusive_cases}</p>
  <p>Guardrail matches: {summary.guardrail_matches}/{summary.guardrail_cases}</p>
  <p>Average analysis time: {summary.average_duration_ms:.2f} ms</p>
  <h3>Cases by Category</h3>
  <table>
    <thead><tr><th>Label</th><th>Count</th><th>Share</th></tr></thead>
    <tbody>{category_rows}</tbody>
  </table>
</section>"""


def render_evaluation_comparison_html() -> str:
    baseline, knowledge = compare_evaluation_modes()
    rows = "\n".join(
        "<tr>"
        f"<td>{html.escape(label)}</td>"
        f"<td>{baseline_value}</td>"
        f"<td>{knowledge_value}</td>"
        "</tr>"
        for label, baseline_value, knowledge_value in (
            ("Total cases", baseline.total_cases, knowledge.total_cases),
            ("Status accuracy", f"{baseline.status_accuracy:.2%}", f"{knowledge.status_accuracy:.2%}"),
            ("Priority accuracy", f"{baseline.priority_accuracy:.2%}", f"{knowledge.priority_accuracy:.2%}"),
            ("Exact match rate", f"{baseline.exact_match_rate:.2%}", f"{knowledge.exact_match_rate:.2%}"),
            ("Inconclusive outputs", baseline.inconclusive_cases, knowledge.inconclusive_cases),
            ("Guardrail matches", baseline.guardrail_matches, knowledge.guardrail_matches),
            ("Average analysis time", f"{baseline.average_duration_ms:.2f} ms", f"{knowledge.average_duration_ms:.2f} ms"),
        )
    )
    return f"""<section>
  <h2>Evaluation Comparison</h2>
  <table>
    <thead><tr><th>Metric</th><th>Baseline</th><th>Knowledge</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
</section>"""


def load_evaluation_export_download(
    output_format: str = "json",
    use_knowledge: bool = False,
) -> tuple[str, str, str]:
    summary = run_evaluation(use_knowledge=use_knowledge)
    suffix = "knowledge" if use_knowledge else "baseline"
    if output_format == "json":
        return f"evaluation-{suffix}.json", render_evaluation_json(summary), "application/json"
    if output_format == "csv":
        return f"evaluation-{suffix}.csv", render_evaluation_csv(summary), "text/csv"
    raise ValueError("Evaluation export format must be one of: json, csv.")


def load_evaluation_comparison_download(output_format: str = "json") -> tuple[str, str, str]:
    baseline, knowledge = compare_evaluation_modes()
    if output_format == "json":
        return "evaluation-comparison.json", render_evaluation_comparison_json(baseline, knowledge), "application/json"
    if output_format == "csv":
        return "evaluation-comparison.csv", render_evaluation_comparison_csv(baseline, knowledge), "text/csv"
    raise ValueError("Evaluation comparison export format must be one of: json, csv.")


def render_knowledge_results_html(
    query: str,
    limit: int = 3,
    index_path: Path | str = DEFAULT_INDEX_PATH,
    backend: str = "vector",
) -> str:
    matches = search_configured_knowledge(query, backend=backend, index_path=index_path, limit=limit)
    if not matches:
        return "<section><h2>Knowledge Search</h2><p>No knowledge matches found.</p></section>"

    rows = "\n".join(
        "<tr>"
        f"<td>{html.escape(match.source)}</td>"
        f"<td>{html.escape(match.title)}</td>"
        f"<td>{html.escape(match.snippet)}</td>"
        "</tr>"
        for match in matches
    )
    return f"""<section>
  <h2>Knowledge Search</h2>
  <p>Backend: {html.escape(backend)}</p>
  <table>
    <thead><tr><th>Source</th><th>Title</th><th>Snippet</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
</section>"""


def render_result_html(markdown: str) -> str:
    escaped = html.escape(markdown)
    return f"<article><pre>{escaped}</pre></article>"


def analyze_findings_for_web(
    findings: list[Finding],
    save: bool,
    report_format: str = "markdown",
    use_knowledge: bool = False,
    use_llm: bool = False,
    use_multi_agent: bool = False,
    knowledge_backend: str | None = None,
) -> str:
    if report_format not in WEB_REPORT_FORMATS:
        raise ValueError("Report format must be one of: markdown, html, json, pdf.")
    if not findings:
        raise ValueError("No findings were found to analyze.")

    agent = CybersecurityAnalystAgent()
    results = [
        agent.analyze(
            finding,
            use_knowledge=use_knowledge,
            use_llm=use_llm,
            use_multi_agent=use_multi_agent,
            knowledge_backend=knowledge_backend,
        )
        for finding in findings
    ]
    markdown = (
        render_analysis_markdown(findings[0], results[0])
        if len(findings) == 1
        else render_consolidated_report_markdown(findings, results)
    )

    if save:
        if report_format == "markdown":
            report_path = save_report(markdown)
        elif report_format == "html":
            report_path = save_text_report(render_consolidated_report_html(findings, results), "html")
        elif report_format == "json":
            report_path = save_text_report(render_report_json(findings, results), "json")
        else:
            report_path = save_binary_report(render_consolidated_report_pdf(findings, results), "pdf")
        _record_history(
            "analyze-file",
            f"{len(findings)} finding(s)",
            results,
            report_path,
            model_used=_model_used(use_llm, use_multi_agent),
        )
        markdown += f"\n\nSaved {report_format} report: {report_path}\n"
    return markdown


def load_report_download(analysis_id: str, memory: MemoryService | None = None) -> tuple[str, str | bytes, str]:
    service = memory or create_memory_service()
    record = service.get_analysis(analysis_id)
    if not record:
        raise ValueError(f"Analysis not found: {analysis_id}")

    report_path = Path(record.report_path)
    if not report_path.exists():
        raise ValueError(f"Report file not found: {record.report_path}")
    if report_path.suffix.lower() == ".pdf":
        return report_path.name, report_path.read_bytes(), "application/pdf"
    if report_path.suffix.lower() == ".html":
        return report_path.name, report_path.read_text(encoding="utf-8"), "text/html"
    if report_path.suffix.lower() == ".json":
        return report_path.name, report_path.read_text(encoding="utf-8"), "application/json"
    return report_path.name, report_path.read_text(encoding="utf-8"), "text/markdown"


def load_history_export_download(
    output_format: str = "json",
    limit: int = 100,
    status: str | None = None,
    priority: str | None = None,
    min_risk_score: int | None = None,
    memory: MemoryService | None = None,
) -> tuple[str, str, str]:
    service = memory or create_memory_service()
    records = service.list_history(
        limit=limit,
        status=status,
        priority=priority,
        min_risk_score=min_risk_score,
    )
    if output_format == "json":
        return "history-export.json", render_history_json(records), "application/json"
    if output_format == "csv":
        return "history-export.csv", render_history_csv(records), "text/csv"
    raise ValueError("History export format must be one of: json, csv.")


def load_review_export_download(
    output_format: str = "json",
    limit: int = 100,
    decision: str | None = None,
    memory: MemoryService | None = None,
) -> tuple[str, str, str]:
    service = memory or create_memory_service()
    records = service.list_reviews(limit=limit, decision=decision)
    if output_format == "json":
        return "review-export.json", render_reviews_json(records), "application/json"
    if output_format == "csv":
        return "review-export.csv", render_reviews_csv(records), "text/csv"
    raise ValueError("Review export format must be one of: json, csv.")


def submit_review_decision(
    analysis_id: str,
    reviewer: str,
    decision: str,
    notes: str = "",
    memory: MemoryService | None = None,
) -> str:
    reviewer_name = reviewer.strip()
    if not reviewer_name:
        raise ValueError("Reviewer is required.")

    service = memory or create_memory_service()
    record = service.save_review(
        analysis_id=analysis_id,
        reviewer=reviewer_name,
        decision=decision,
        notes=notes,
    )
    return f"Recorded review {record.review_id} for {record.analysis_id}."


def llm_caption(use_llm: bool) -> str:
    if not use_llm:
        return "Deterministic analysis mode is active."
    return "Experimental LLM mode requires CYBER_AGENT_MODEL; OpenAI selections also require OPENAI_API_KEY."


def validate_upload_size(size: int, limit: int = MAX_WEB_UPLOAD_BYTES) -> None:
    if size > limit:
        raise ValueError("Uploaded report exceeds the 1 MB limit.")


def _bar_rows(counts: dict[str, int]) -> str:
    if not counts:
        return "<tr><td>none</td><td>0</td><td>0%</td></tr>"
    total = sum(counts.values()) or 1
    rows = []
    for label, count in sorted(counts.items()):
        width = round((count / total) * 100)
        rows.append(
            "<tr>"
            f"<td>{html.escape(label)}</td>"
            f"<td>{count}</td>"
            f"<td><div style=\"background:#d8e6f3;height:0.8rem;width:{width}%;min-width:0.4rem\"></div> {width}%</td>"
            "</tr>"
        )
    return "\n".join(rows)


def _counts_by_category(summary) -> dict[str, int]:
    counts: dict[str, int] = {}
    for result in summary.results:
        counts[result.category] = counts.get(result.category, 0) + 1
    return counts


def run_streamlit() -> None:
    load_project_env()
    try:
        import streamlit as st
    except ImportError as exc:
        raise RuntimeError("Web UI requires installing streamlit.") from exc

    st.set_page_config(page_title="CyberSec Analyst Agent", layout="wide")
    st.title("CyberSec Analyst Agent")

    tab_text, tab_file, tab_cve, tab_history, tab_evaluation, tab_knowledge = st.tabs(
        ["Text", "File", "CVE", "History", "Evaluation", "Knowledge"]
    )

    with tab_text:
        text = st.text_area("Finding text", height=180)
        use_knowledge = st.checkbox("Use local knowledge", key="text_knowledge")
        text_knowledge_backend = st.selectbox("Knowledge backend", options=["simple", "vector", "chroma"], key="text_knowledge_backend")
        use_llm = st.checkbox("Use experimental LLM analysis", key="text_llm")
        st.caption(llm_caption(use_llm))
        text_multi_agent = st.checkbox("Use deterministic multi-agent mode", key="text_multi_agent")
        save = st.checkbox("Save report", value=True, key="text_save")
        if st.button("Analyze text") and text.strip():
            finding = Finding.from_text(text)
            try:
                st.markdown(
                    analyze_finding(
                        finding,
                        save=save,
                        use_knowledge=use_knowledge,
                        use_llm=use_llm,
                        use_multi_agent=text_multi_agent,
                        knowledge_backend=text_knowledge_backend,
                    )
                )
            except (ValueError, LLMAnalysisError) as exc:
                st.error(str(exc))

    with tab_file:
        uploaded = st.file_uploader("Finding report", type=["json", "csv", "md", "markdown", "txt", "log"])
        st.caption(
            "Supports generic finding/log files plus Trivy, Semgrep, SARIF, npm audit, OSV Scanner, "
            "Bandit, ZAP Baseline, and CycloneDX JSON."
        )
        file_knowledge = st.checkbox("Use local knowledge", key="file_knowledge")
        file_knowledge_backend = st.selectbox("Knowledge backend", options=["simple", "vector", "chroma"], key="file_knowledge_backend")
        file_llm = st.checkbox("Use experimental LLM analysis", key="file_llm")
        st.caption(llm_caption(file_llm))
        file_multi_agent = st.checkbox("Use deterministic multi-agent mode", key="file_multi_agent")
        file_save = st.checkbox("Save report", value=True, key="file_save")
        file_report_format = st.selectbox("Report format", options=WEB_REPORT_FORMATS)
        if st.button("Analyze file") and uploaded is not None:
            suffix = Path(uploaded.name).suffix or ".txt"
            content = uploaded.read()
            try:
                validate_upload_size(len(content))
                with NamedTemporaryFile(delete=False, suffix=suffix) as temporary:
                    temporary.write(content)
                    temporary_path = Path(temporary.name)
                try:
                    st.markdown(
                        analyze_findings_for_web(
                            parse_report_file(temporary_path),
                            save=file_save,
                            report_format=file_report_format,
                            use_knowledge=file_knowledge,
                            use_llm=file_llm,
                            use_multi_agent=file_multi_agent,
                            knowledge_backend=file_knowledge_backend,
                        )
                    )
                finally:
                    temporary_path.unlink(missing_ok=True)
            except (ValueError, LLMAnalysisError) as exc:
                st.error(str(exc))
            finally:
                uploaded.seek(0)

    with tab_cve:
        cve_id = st.text_input("CVE ID", placeholder="CVE-2024-12345")
        live = st.checkbox("Use live lookup when available")
        cve_knowledge = st.checkbox("Use local knowledge", key="cve_knowledge")
        cve_knowledge_backend = st.selectbox("Knowledge backend", options=["simple", "vector", "chroma"], key="cve_knowledge_backend")
        cve_llm = st.checkbox("Use experimental LLM analysis", key="cve_llm")
        st.caption(llm_caption(cve_llm))
        cve_multi_agent = st.checkbox("Use deterministic multi-agent mode", key="cve_multi_agent")
        cve_save = st.checkbox("Save report", value=True, key="cve_save")
        if st.button("Analyze CVE") and cve_id.strip():
            try:
                st.markdown(
                    analyze_cve_id(
                        cve_id,
                        live=live,
                        save=cve_save,
                        use_knowledge=cve_knowledge,
                        use_llm=cve_llm,
                        use_multi_agent=cve_multi_agent,
                        knowledge_backend=cve_knowledge_backend,
                    )
                )
            except (ValueError, LLMAnalysisError) as exc:
                st.error(str(exc))

    with tab_history:
        memory = create_memory_service()
        st.markdown(render_history_summary_html(memory=memory), unsafe_allow_html=True)
        st.markdown(render_history_visualization_html(memory=memory), unsafe_allow_html=True)
        history_status_filter = _filter_value(st.selectbox("History status filter", options=WEB_HISTORY_STATUS_FILTERS))
        history_priority_filter = _filter_value(st.selectbox("History priority filter", options=WEB_HISTORY_PRIORITY_FILTERS))
        history_min_risk_score = st.number_input(
            "Minimum risk score",
            min_value=0,
            max_value=20,
            value=0,
            step=1,
        )
        history_min_risk_score_filter = int(history_min_risk_score) if history_min_risk_score > 0 else None
        try:
            st.markdown(
                render_dashboard_html(
                    status=history_status_filter,
                    priority=history_priority_filter,
                    min_risk_score=history_min_risk_score_filter,
                    memory=memory,
                ),
                unsafe_allow_html=True,
            )
        except ValueError as exc:
            st.warning(str(exc))

        pending_reviews = memory.list_pending_reviews(limit=20)
        if pending_reviews:
            st.subheader("Submit human review")
            selected_review_id = st.selectbox(
                "Pending analysis",
                options=[record.analysis_id for record in pending_reviews],
                format_func=lambda value: next(
                    (
                        f"{record.created_at} - {record.status}/{record.priority} - {record.input_summary}"
                        for record in pending_reviews
                        if record.analysis_id == value
                    ),
                    value,
                ),
            )
            reviewer = st.text_input("Reviewer", key="reviewer")
            decision = st.selectbox("Decision", options=["approved", "rejected", "needs-changes"])
            notes = st.text_area("Review notes", key="review_notes")
            if st.button("Submit review"):
                try:
                    st.success(
                        submit_review_decision(
                            analysis_id=selected_review_id,
                            reviewer=reviewer,
                            decision=decision,
                            notes=notes,
                            memory=memory,
                        )
                    )
                    pending_reviews = memory.list_pending_reviews(limit=20)
                except ValueError as exc:
                    st.error(str(exc))

        st.markdown(render_review_queue_html(memory=memory), unsafe_allow_html=True)
        review_decision_filter = _filter_value(
            st.selectbox("Review decision filter", options=WEB_REVIEW_DECISION_FILTERS)
        )
        try:
            st.markdown(render_reviews_html(decision=review_decision_filter, memory=memory), unsafe_allow_html=True)
        except ValueError as exc:
            st.warning(str(exc))

        try:
            records = memory.list_history(
                limit=20,
                status=history_status_filter,
                priority=history_priority_filter,
                min_risk_score=history_min_risk_score_filter,
            )
        except ValueError as exc:
            st.warning(str(exc))
            records = []
        if records:
            history_export_format = st.selectbox("History export format", options=["json", "csv"])
            try:
                export_file_name, export_content, export_mime_type = load_history_export_download(
                    output_format=history_export_format,
                    limit=100,
                    status=history_status_filter,
                    priority=history_priority_filter,
                    min_risk_score=history_min_risk_score_filter,
                    memory=memory,
                )
                st.download_button(
                    "Download history export",
                    data=export_content,
                    file_name=export_file_name,
                    mime=export_mime_type,
                )
            except ValueError as exc:
                st.warning(str(exc))

            review_export_format = st.selectbox("Review export format", options=["json", "csv"])
            try:
                review_file_name, review_content, review_mime_type = load_review_export_download(
                    output_format=review_export_format,
                    limit=100,
                    decision=review_decision_filter,
                    memory=memory,
                )
                st.download_button(
                    "Download review export",
                    data=review_content,
                    file_name=review_file_name,
                    mime=review_mime_type,
                )
            except ValueError as exc:
                st.warning(str(exc))

            selected_id = st.selectbox(
                "Saved report",
                options=[record.analysis_id for record in records],
                format_func=lambda value: next(
                    (
                        f"{record.created_at} - {record.command} - {record.status}/{record.priority}"
                        for record in records
                        if record.analysis_id == value
                    ),
                    value,
                ),
            )
            try:
                file_name, content, mime_type = load_report_download(selected_id)
                st.download_button("Download report", data=content, file_name=file_name, mime=mime_type)
            except ValueError as exc:
                st.warning(str(exc))

    with tab_evaluation:
        evaluation_knowledge = st.checkbox("Use local knowledge during evaluation", key="evaluation_knowledge")
        if st.button("Run evaluation"):
            st.markdown(render_evaluation_dashboard_html(use_knowledge=evaluation_knowledge), unsafe_allow_html=True)
        if st.button("Compare baseline vs knowledge"):
            st.markdown(render_evaluation_comparison_html(), unsafe_allow_html=True)

        evaluation_export_format = st.selectbox("Evaluation export format", options=["json", "csv"])
        try:
            evaluation_name, evaluation_content, evaluation_mime = load_evaluation_export_download(
                output_format=evaluation_export_format,
                use_knowledge=evaluation_knowledge,
            )
            st.download_button(
                "Download evaluation export",
                data=evaluation_content,
                file_name=evaluation_name,
                mime=evaluation_mime,
            )
        except ValueError as exc:
            st.warning(str(exc))

        comparison_export_format = st.selectbox("Evaluation comparison export format", options=["json", "csv"])
        try:
            comparison_name, comparison_content, comparison_mime = load_evaluation_comparison_download(
                output_format=comparison_export_format,
            )
            st.download_button(
                "Download evaluation comparison",
                data=comparison_content,
                file_name=comparison_name,
                mime=comparison_mime,
            )
        except ValueError as exc:
            st.warning(str(exc))

    with tab_knowledge:
        knowledge_query = st.text_input("Knowledge search query", placeholder="CVE EPSS probability")
        knowledge_backend = st.selectbox("Search backend", options=["simple", "vector", "chroma"], key="search_knowledge_backend")
        if st.button("Refresh knowledge index"):
            try:
                refreshed_path = refresh_index()
                st.success(f"Knowledge index refreshed: {refreshed_path}")
            except OSError as exc:
                st.error(str(exc))
        if st.button("Search knowledge") and knowledge_query.strip():
            st.markdown(
                render_knowledge_results_html(knowledge_query, backend=knowledge_backend),
                unsafe_allow_html=True,
            )


if __name__ == "__main__":
    run_streamlit()
