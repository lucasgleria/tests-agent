from __future__ import annotations

import argparse
import sys
from pathlib import Path

from app.agents.cyber_agent import CybersecurityAnalystAgent, LLMAnalysisError, configured_model_spec
from app.knowledge.backends import search_configured_knowledge
from app.knowledge.vector_store import DEFAULT_INDEX_PATH, refresh_index
from app.schemas.analysis import AnalysisResult
from app.schemas.finding import Finding, ValidationError
from app.services.evaluation_service import (
    DEFAULT_EVALUATION_DATASET,
    compare_evaluation_modes,
    load_evaluation_cases,
    render_evaluation_artifacts_csv,
    render_evaluation_artifacts_json,
    render_evaluation_comparison_csv,
    render_evaluation_comparison_json,
    render_evaluation_comparison_markdown,
    render_evaluation_csv,
    render_evaluation_json,
    render_evaluation_markdown,
    run_evaluation,
    write_evaluation_bundle,
)
from app.services.memory_service import (
    create_memory_service,
    render_history_csv,
    render_history_json,
    render_history_markdown,
    render_history_summary_json,
    render_history_summary_markdown,
    render_reviews_csv,
    render_reviews_json,
    render_reviews_markdown,
)
from app.tools.cve_lookup import CVELookupError, cve_to_finding, lookup_cve
from app.tools.epss_lookup import EPSSLookupError, lookup_epss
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


def analyze_finding(
    finding: Finding,
    save: bool,
    use_knowledge: bool = False,
    use_llm: bool = False,
    use_multi_agent: bool = False,
    knowledge_backend: str | None = None,
) -> str:
    agent = CybersecurityAnalystAgent()
    result = agent.analyze(
        finding,
        use_knowledge=use_knowledge,
        use_llm=use_llm,
        use_multi_agent=use_multi_agent,
        knowledge_backend=knowledge_backend,
    )
    markdown = render_analysis_markdown(finding, result)
    if save:
        report_path = save_report(markdown)
        _record_history("analyze-text", finding.title, [result], report_path, model_used=_model_used(use_llm, use_multi_agent))
        markdown += f"\n\nSaved report: {report_path}\n"
    return markdown


def analyze_findings(
    findings: list[Finding],
    save: bool,
    use_knowledge: bool = False,
    use_llm: bool = False,
    use_multi_agent: bool = False,
    knowledge_backend: str | None = None,
) -> str:
    if not findings:
        raise ValidationError("No findings were found to analyze.")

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
    if len(findings) == 1:
        markdown = render_analysis_markdown(findings[0], results[0])
    else:
        markdown = render_consolidated_report_markdown(findings, results)

    if save:
        report_path = save_report(markdown)
        _record_history("analyze-file", f"{len(findings)} finding(s)", results, report_path, model_used=_model_used(use_llm, use_multi_agent))
        markdown += f"\n\nSaved report: {report_path}\n"
    return markdown


def analyze_cve_id(
    cve_id: str,
    live: bool,
    save: bool,
    use_knowledge: bool = False,
    use_llm: bool = False,
    use_multi_agent: bool = False,
    knowledge_backend: str | None = None,
) -> str:
    cve = lookup_cve(cve_id, offline=not live)
    finding = cve_to_finding(cve)
    epss = lookup_epss(cve.cve_id, offline=not live)
    finding.epss_score = epss.score
    agent = CybersecurityAnalystAgent()
    result = agent.analyze(
        finding,
        use_knowledge=use_knowledge,
        use_llm=use_llm,
        use_multi_agent=use_multi_agent,
        knowledge_backend=knowledge_backend,
    )
    result.references.extend(cve.references)
    if epss.score is None:
        result.limitations.append("EPSS probability was unavailable for this CVE in the selected lookup mode.")
    else:
        result.references.append(f"EPSS source: {epss.source}; score={epss.score:.4f}; percentile={epss.percentile}.")
    markdown = render_analysis_markdown(finding, result)
    if save:
        report_path = save_report(markdown)
        _record_history("analyze-cve", cve.cve_id, [result], report_path, model_used=_model_used(use_llm, use_multi_agent))
        markdown += f"\n\nSaved report: {report_path}\n"
    return markdown


def show_history(
    limit: int,
    status: str | None = None,
    priority: str | None = None,
    min_risk_score: int | None = None,
) -> str:
    records = create_memory_service().list_history(
        limit=limit,
        status=status,
        priority=priority,
        min_risk_score=min_risk_score,
    )
    return render_history_markdown(records)


def show_history_summary(output_format: str = "markdown") -> str:
    summary = create_memory_service().summarize_history()
    if output_format == "json":
        return render_history_summary_json(summary)
    if output_format == "markdown":
        return render_history_summary_markdown(summary)
    raise ValueError("History summary format must be one of: markdown, json.")


def export_history(
    limit: int,
    output_format: str,
    output_path: str | None = None,
    status: str | None = None,
    priority: str | None = None,
    min_risk_score: int | None = None,
) -> str:
    records = create_memory_service().list_history(
        limit=limit,
        status=status,
        priority=priority,
        min_risk_score=min_risk_score,
    )
    if output_format == "json":
        content = render_history_json(records)
    elif output_format == "csv":
        content = render_history_csv(records)
    else:
        raise ValueError("History export format must be one of: json, csv.")

    if output_path:
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return f"Exported {len(records)} history record(s) to {path}\n"
    return content


def show_analysis(analysis_id: str) -> str:
    record = create_memory_service().get_analysis(analysis_id)
    if not record:
        raise ValueError(f"Analysis not found: {analysis_id}")
    return render_history_markdown([record])


def show_review_queue(limit: int) -> str:
    records = create_memory_service().list_pending_reviews(limit=limit)
    if not records:
        return "No analyses are pending human review."
    return render_history_markdown(records)


def submit_review(analysis_id: str, reviewer: str, decision: str, notes: str = "") -> str:
    record = create_memory_service().save_review(
        analysis_id=analysis_id,
        reviewer=reviewer,
        decision=decision,
        notes=notes,
    )
    return render_reviews_markdown([record])


def show_reviews(analysis_id: str | None, limit: int, decision: str | None = None) -> str:
    records = create_memory_service().list_reviews(analysis_id=analysis_id, limit=limit, decision=decision)
    return render_reviews_markdown(records)


def export_reviews(
    analysis_id: str | None,
    limit: int,
    output_format: str,
    output_path: str | None = None,
    decision: str | None = None,
) -> str:
    records = create_memory_service().list_reviews(analysis_id=analysis_id, limit=limit, decision=decision)
    if output_format == "json":
        content = render_reviews_json(records)
    elif output_format == "csv":
        content = render_reviews_csv(records)
    else:
        raise ValueError("Review export format must be one of: json, csv.")

    if output_path:
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return f"Exported {len(records)} review record(s) to {path}\n"
    return content


def _write_output_or_return(content: str, output_path: str | None, label: str) -> str:
    if not output_path:
        return content
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return f"Exported {label} to {path}\n"


def generate_report_from_file(
    path: str,
    output_format: str,
    use_knowledge: bool = False,
    use_llm: bool = False,
    use_multi_agent: bool = False,
    knowledge_backend: str | None = None,
) -> str:
    findings = parse_report_file(Path(path))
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

    if output_format == "markdown":
        content = render_consolidated_report_markdown(findings, results)
        report_path = save_report(content)
    elif output_format == "html":
        content = render_consolidated_report_html(findings, results)
        report_path = save_text_report(content, "html")
    elif output_format == "json":
        content = render_report_json(findings, results)
        report_path = save_text_report(content, "json")
    elif output_format == "pdf":
        content = render_consolidated_report_pdf(findings, results)
        report_path = save_binary_report(content, "pdf")
    else:
        raise ValueError("Report format must be one of: markdown, html, json, pdf.")

    _record_history(
        "generate-report",
        f"{len(findings)} finding(s) from {path}",
        results,
        report_path,
        model_used=_model_used(use_llm, use_multi_agent),
    )
    return f"Generated {output_format} report: {report_path}\n"


def evaluate_dataset(
    path: str,
    output_format: str = "markdown",
    use_knowledge: bool = False,
    output_path: str | None = None,
) -> str:
    summary = run_evaluation(load_evaluation_cases(Path(path)), use_knowledge=use_knowledge)
    if output_format == "json":
        content = render_evaluation_json(summary)
    elif output_format == "csv":
        content = render_evaluation_csv(summary)
    elif output_format == "markdown":
        content = render_evaluation_markdown(summary)
    else:
        raise ValueError("Evaluation format must be one of: markdown, json, csv.")
    return _write_output_or_return(content, output_path, "evaluation")


def compare_evaluation_dataset(path: str, output_format: str = "markdown", output_path: str | None = None) -> str:
    baseline, knowledge = compare_evaluation_modes(load_evaluation_cases(Path(path)))
    if output_format == "json":
        content = render_evaluation_comparison_json(baseline, knowledge)
    elif output_format == "csv":
        content = render_evaluation_comparison_csv(baseline, knowledge)
    elif output_format == "markdown":
        content = render_evaluation_comparison_markdown(baseline, knowledge)
    else:
        raise ValueError("Evaluation comparison format must be one of: markdown, json, csv.")
    return _write_output_or_return(content, output_path, "evaluation comparison")


def export_evaluation_artifacts(
    path: str,
    output_format: str = "json",
    use_knowledge: bool = False,
    output_path: str | None = None,
) -> str:
    summary = run_evaluation(load_evaluation_cases(Path(path)), use_knowledge=use_knowledge)
    if output_format == "json":
        content = render_evaluation_artifacts_json(summary)
    elif output_format == "csv":
        content = render_evaluation_artifacts_csv(summary)
    else:
        raise ValueError("Evaluation artifacts format must be one of: json, csv.")
    return _write_output_or_return(content, output_path, "evaluation artifacts")


def create_evaluation_bundle(
    path: str,
    output_dir: str = "reports/generated/evaluation-bundles",
    bundle_id: str | None = None,
) -> str:
    manifest = write_evaluation_bundle(dataset_path=Path(path), output_dir=Path(output_dir), bundle_id=bundle_id)
    files = "\n".join(f"- {name}: {relative_path}" for name, relative_path in dict(manifest["files"]).items())
    return f"Created evaluation bundle: {manifest['output_dir']}\nManifest: {manifest['manifest_path']}\n{files}\n"


def refresh_knowledge_index(knowledge_dir: str = "knowledge_docs", index_path: str = str(DEFAULT_INDEX_PATH)) -> str:
    path = refresh_index(knowledge_dir=knowledge_dir, path=index_path)
    return f"Knowledge index refreshed: {path}\n"


def search_knowledge_index(
    query: str,
    index_path: str = str(DEFAULT_INDEX_PATH),
    limit: int = 3,
    backend: str | None = "vector",
) -> str:
    matches = search_configured_knowledge(query, backend=backend, index_path=index_path, limit=limit)
    if not matches:
        return "No knowledge matches found."

    rows = "\n".join(
        f"- {match.source} - {match.title}: {match.snippet[:180]}"
        for match in matches
    )
    return f"# Knowledge Search Results\n\n{rows}\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Defensive cybersecurity finding analyzer.")
    subparsers = parser.add_subparsers(dest="command", required=True)

    text_parser = subparsers.add_parser("analyze-text", help="Analyze a finding from text.")
    text_parser.add_argument("text", help="Finding text to analyze.")
    text_parser.add_argument("--knowledge", action="store_true", help="Use local defensive knowledge base context.")
    text_parser.add_argument(
        "--knowledge-backend",
        choices=("simple", "vector", "chroma"),
        default=None,
        help="Knowledge backend for --knowledge. Defaults to CYBER_KNOWLEDGE_BACKEND or simple.",
    )
    text_parser.add_argument("--llm", action="store_true", help="Use optional configured LLM analysis mode.")
    text_parser.add_argument("--multi-agent", action="store_true", help="Use deterministic role-separated multi-agent mode.")
    text_parser.add_argument("--no-save", action="store_true", help="Do not save Markdown report.")

    file_parser = subparsers.add_parser("analyze-file", help="Analyze JSON, CSV, Markdown, or TXT finding files.")
    file_parser.add_argument("path", help="Path to a supported finding file.")
    file_parser.add_argument("--knowledge", action="store_true", help="Use local defensive knowledge base context.")
    file_parser.add_argument(
        "--knowledge-backend",
        choices=("simple", "vector", "chroma"),
        default=None,
        help="Knowledge backend for --knowledge. Defaults to CYBER_KNOWLEDGE_BACKEND or simple.",
    )
    file_parser.add_argument("--llm", action="store_true", help="Use optional configured LLM analysis mode.")
    file_parser.add_argument("--multi-agent", action="store_true", help="Use deterministic role-separated multi-agent mode.")
    file_parser.add_argument("--no-save", action="store_true", help="Do not save Markdown report.")

    cve_parser = subparsers.add_parser("analyze-cve", help="Analyze a CVE ID with local fallback data.")
    cve_parser.add_argument("cve_id", help="CVE ID, for example CVE-2024-12345.")
    cve_parser.add_argument(
        "--live",
        action="store_true",
        help="Try live NVD lookup if the CVE is not available in local cache or mock data.",
    )
    cve_parser.add_argument("--knowledge", action="store_true", help="Use local defensive knowledge base context.")
    cve_parser.add_argument(
        "--knowledge-backend",
        choices=("simple", "vector", "chroma"),
        default=None,
        help="Knowledge backend for --knowledge. Defaults to CYBER_KNOWLEDGE_BACKEND or simple.",
    )
    cve_parser.add_argument("--llm", action="store_true", help="Use optional configured LLM analysis mode.")
    cve_parser.add_argument("--multi-agent", action="store_true", help="Use deterministic role-separated multi-agent mode.")
    cve_parser.add_argument("--no-save", action="store_true", help="Do not save Markdown report.")

    history_parser = subparsers.add_parser("show-history", help="Show saved local analysis history.")
    history_parser.add_argument("--limit", type=int, default=10, help="Maximum number of history rows to show.")
    history_parser.add_argument("--status", default=None, help="Optional status filter: POSITIVO, NEGATIVO, or INCONCLUSIVO.")
    history_parser.add_argument("--priority", default=None, help="Optional priority filter: BAIXA, MEDIA, ALTA, or CRITICA.")
    history_parser.add_argument("--min-risk-score", type=int, default=None, help="Optional minimum risk score filter from 0 to 20.")

    history_summary_parser = subparsers.add_parser("history-summary", help="Show local analysis history metrics.")
    history_summary_parser.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Summary output format.",
    )

    export_history_parser = subparsers.add_parser("export-history", help="Export saved local analysis history.")
    export_history_parser.add_argument("--limit", type=int, default=100, help="Maximum number of history rows to export.")
    export_history_parser.add_argument(
        "--format",
        choices=("json", "csv"),
        default="json",
        help="History export format.",
    )
    export_history_parser.add_argument("--output", default=None, help="Optional path to write the export file.")
    export_history_parser.add_argument("--status", default=None, help="Optional status filter.")
    export_history_parser.add_argument("--priority", default=None, help="Optional priority filter.")
    export_history_parser.add_argument("--min-risk-score", type=int, default=None, help="Optional minimum risk score filter from 0 to 20.")

    analysis_parser = subparsers.add_parser("show-analysis", help="Show one saved analysis history record.")
    analysis_parser.add_argument("analysis_id", help="Analysis ID returned by the history database.")

    review_queue_parser = subparsers.add_parser("review-queue", help="Show analyses pending human review.")
    review_queue_parser.add_argument("--limit", type=int, default=20, help="Maximum number of pending analyses.")

    submit_review_parser = subparsers.add_parser("submit-review", help="Record a human review decision.")
    submit_review_parser.add_argument("analysis_id", help="Analysis ID to review.")
    submit_review_parser.add_argument("--reviewer", required=True, help="Reviewer name or identifier.")
    submit_review_parser.add_argument(
        "--decision",
        required=True,
        choices=("approved", "rejected", "needs-changes"),
        help="Review decision.",
    )
    submit_review_parser.add_argument("--notes", default="", help="Review notes.")

    reviews_parser = subparsers.add_parser("show-reviews", help="Show recorded human reviews.")
    reviews_parser.add_argument("--analysis-id", default=None, help="Filter reviews by analysis ID.")
    reviews_parser.add_argument("--decision", default=None, help="Optional decision filter: approved, rejected, or needs-changes.")
    reviews_parser.add_argument("--limit", type=int, default=20, help="Maximum number of reviews.")

    export_reviews_parser = subparsers.add_parser("export-reviews", help="Export recorded human reviews.")
    export_reviews_parser.add_argument("--analysis-id", default=None, help="Filter reviews by analysis ID.")
    export_reviews_parser.add_argument("--decision", default=None, help="Optional decision filter.")
    export_reviews_parser.add_argument("--limit", type=int, default=100, help="Maximum number of reviews to export.")
    export_reviews_parser.add_argument(
        "--format",
        choices=("json", "csv"),
        default="json",
        help="Review export format.",
    )
    export_reviews_parser.add_argument("--output", default=None, help="Optional path to write the export file.")

    report_parser = subparsers.add_parser("generate-report", help="Generate a saved report from a finding file.")
    report_parser.add_argument("path", help="Path to a supported finding file.")
    report_parser.add_argument(
        "--format",
        choices=("markdown", "html", "json", "pdf"),
        default="markdown",
        help="Report output format.",
    )
    report_parser.add_argument("--knowledge", action="store_true", help="Use local defensive knowledge base context.")
    report_parser.add_argument(
        "--knowledge-backend",
        choices=("simple", "vector", "chroma"),
        default=None,
        help="Knowledge backend for --knowledge. Defaults to CYBER_KNOWLEDGE_BACKEND or simple.",
    )
    report_parser.add_argument("--llm", action="store_true", help="Use optional configured LLM analysis mode.")
    report_parser.add_argument("--multi-agent", action="store_true", help="Use deterministic role-separated multi-agent mode.")

    retention_parser = subparsers.add_parser("prune-history", help="Delete local history older than a retention period.")
    retention_parser.add_argument("--days", type=int, default=90, help="Retention period in days.")

    eval_parser = subparsers.add_parser("evaluate", help="Run the local TCC evaluation dataset.")
    eval_parser.add_argument("--dataset", default=str(DEFAULT_EVALUATION_DATASET), help="Path to evaluation dataset JSON.")
    eval_parser.add_argument("--knowledge", action="store_true", help="Use local defensive knowledge during evaluation.")
    eval_parser.add_argument(
        "--format",
        choices=("markdown", "json", "csv"),
        default="markdown",
        help="Evaluation output format.",
    )
    eval_parser.add_argument("--output", default=None, help="Optional path to write the evaluation output.")

    compare_parser = subparsers.add_parser(
        "compare-evaluation",
        help="Compare baseline evaluation with knowledge-enabled evaluation.",
    )
    compare_parser.add_argument(
        "--dataset",
        default=str(DEFAULT_EVALUATION_DATASET),
        help="Path to evaluation dataset JSON.",
    )
    compare_parser.add_argument(
        "--format",
        choices=("markdown", "json", "csv"),
        default="markdown",
        help="Comparison output format.",
    )
    compare_parser.add_argument("--output", default=None, help="Optional path to write the comparison output.")

    artifacts_parser = subparsers.add_parser(
        "evaluation-artifacts",
        help="Export confusion matrices and chart-ready evaluation data.",
    )
    artifacts_parser.add_argument(
        "--dataset",
        default=str(DEFAULT_EVALUATION_DATASET),
        help="Path to evaluation dataset JSON.",
    )
    artifacts_parser.add_argument("--knowledge", action="store_true", help="Use local defensive knowledge during evaluation.")
    artifacts_parser.add_argument(
        "--format",
        choices=("json", "csv"),
        default="json",
        help="Artifacts output format.",
    )
    artifacts_parser.add_argument("--output", default=None, help="Optional path to write the artifacts output.")

    bundle_parser = subparsers.add_parser(
        "evaluation-bundle",
        help="Create a timestamped evaluation evidence bundle for scheduled runs.",
    )
    bundle_parser.add_argument(
        "--dataset",
        default=str(DEFAULT_EVALUATION_DATASET),
        help="Path to evaluation dataset JSON.",
    )
    bundle_parser.add_argument(
        "--output-dir",
        default="reports/generated/evaluation-bundles",
        help="Directory where the bundle folder will be created.",
    )
    bundle_parser.add_argument(
        "--bundle-id",
        default=None,
        help="Optional bundle folder name. Defaults to a UTC timestamp.",
    )

    index_parser = subparsers.add_parser("refresh-knowledge-index", help="Build the local knowledge search index.")
    index_parser.add_argument("--knowledge-dir", default="knowledge_docs", help="Directory containing Markdown knowledge files.")
    index_parser.add_argument("--index-path", default=str(DEFAULT_INDEX_PATH), help="Output path for the index JSON.")

    search_parser = subparsers.add_parser("search-knowledge", help="Search the local knowledge index.")
    search_parser.add_argument("query", help="Search query.")
    search_parser.add_argument(
        "--backend",
        choices=("simple", "vector", "chroma"),
        default="vector",
        help="Knowledge backend to search.",
    )
    search_parser.add_argument("--index-path", default=str(DEFAULT_INDEX_PATH), help="Path to the index JSON.")
    search_parser.add_argument("--limit", type=int, default=3, help="Maximum number of matches.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "analyze-text":
            finding = Finding.from_text(args.text)
            output = analyze_finding(
                finding,
                save=not args.no_save,
                use_knowledge=args.knowledge,
                use_llm=args.llm,
                use_multi_agent=args.multi_agent,
                knowledge_backend=args.knowledge_backend,
            )
        elif args.command == "analyze-file":
            findings = parse_report_file(Path(args.path))
            output = analyze_findings(
                findings,
                save=not args.no_save,
                use_knowledge=args.knowledge,
                use_llm=args.llm,
                use_multi_agent=args.multi_agent,
                knowledge_backend=args.knowledge_backend,
            )
        elif args.command == "analyze-cve":
            output = analyze_cve_id(
                args.cve_id,
                live=args.live,
                save=not args.no_save,
                use_knowledge=args.knowledge,
                use_llm=args.llm,
                use_multi_agent=args.multi_agent,
                knowledge_backend=args.knowledge_backend,
            )
        elif args.command == "show-history":
            output = show_history(
                limit=args.limit,
                status=args.status,
                priority=args.priority,
                min_risk_score=args.min_risk_score,
            )
        elif args.command == "history-summary":
            output = show_history_summary(output_format=args.format)
        elif args.command == "export-history":
            output = export_history(
                limit=args.limit,
                output_format=args.format,
                output_path=args.output,
                status=args.status,
                priority=args.priority,
                min_risk_score=args.min_risk_score,
            )
        elif args.command == "show-analysis":
            output = show_analysis(args.analysis_id)
        elif args.command == "review-queue":
            output = show_review_queue(limit=args.limit)
        elif args.command == "submit-review":
            output = submit_review(
                analysis_id=args.analysis_id,
                reviewer=args.reviewer,
                decision=args.decision,
                notes=args.notes,
            )
        elif args.command == "show-reviews":
            output = show_reviews(analysis_id=args.analysis_id, limit=args.limit, decision=args.decision)
        elif args.command == "export-reviews":
            output = export_reviews(
                analysis_id=args.analysis_id,
                limit=args.limit,
                output_format=args.format,
                output_path=args.output,
                decision=args.decision,
            )
        elif args.command == "generate-report":
            output = generate_report_from_file(
                args.path,
                output_format=args.format,
                use_knowledge=args.knowledge,
                use_llm=args.llm,
                use_multi_agent=args.multi_agent,
                knowledge_backend=args.knowledge_backend,
            )
        elif args.command == "prune-history":
            deleted = create_memory_service().purge_older_than(args.days)
            output = f"Deleted {deleted} history record(s) older than {args.days} day(s)."
        elif args.command == "evaluate":
            output = evaluate_dataset(
                args.dataset,
                output_format=args.format,
                use_knowledge=args.knowledge,
                output_path=args.output,
            )
        elif args.command == "compare-evaluation":
            output = compare_evaluation_dataset(args.dataset, output_format=args.format, output_path=args.output)
        elif args.command == "evaluation-artifacts":
            output = export_evaluation_artifacts(
                args.dataset,
                output_format=args.format,
                use_knowledge=args.knowledge,
                output_path=args.output,
            )
        elif args.command == "evaluation-bundle":
            output = create_evaluation_bundle(
                args.dataset,
                output_dir=args.output_dir,
                bundle_id=args.bundle_id,
            )
        elif args.command == "refresh-knowledge-index":
            output = refresh_knowledge_index(knowledge_dir=args.knowledge_dir, index_path=args.index_path)
        elif args.command == "search-knowledge":
            output = search_knowledge_index(
                args.query,
                index_path=args.index_path,
                limit=args.limit,
                backend=args.backend,
            )
        else:
            parser.error("Unknown command.")
            return 2
    except (ValidationError, ValueError, CVELookupError, EPSSLookupError, LLMAnalysisError, OSError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(output)
    return 0


def _record_history(
    command: str,
    input_summary: str,
    results: list[AnalysisResult],
    report_path: Path,
    model_used: str = "deterministic-mvp",
) -> None:
    status = _overall_status(results)
    priority = _highest_priority(results)
    risk_score = max((result.risk_score for result in results), default=0)
    create_memory_service().save_analysis(
        command=command,
        input_summary=input_summary,
        status=status,
        priority=priority,
        risk_score=risk_score,
        report_path=report_path,
        model_used=model_used,
    )


def _overall_status(results: list[AnalysisResult]) -> str:
    statuses = {result.status for result in results}
    if "NEGATIVO" in statuses:
        return "NEGATIVO"
    if "INCONCLUSIVO" in statuses:
        return "INCONCLUSIVO"
    return "POSITIVO"


def _highest_priority(results: list[AnalysisResult]) -> str:
    order = {"BAIXA": 0, "MEDIA": 1, "ALTA": 2, "CRITICA": 3}
    return max((result.risk_level for result in results), key=lambda level: order.get(level, -1), default="BAIXA")


def _model_used(use_llm: bool, use_multi_agent: bool = False) -> str:
    if use_multi_agent:
        return "deterministic-multi-agent"
    if not use_llm:
        return "deterministic-mvp"
    provider, model_id = configured_model_spec()
    return f"{provider}:{model_id}" if provider and model_id else "llm-unconfigured"


if __name__ == "__main__":
    raise SystemExit(main())
