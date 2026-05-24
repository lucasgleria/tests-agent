import base64
from dataclasses import dataclass
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Annotated, Any

from app.agents.cyber_agent import CybersecurityAnalystAgent, LLMAnalysisError
from app.interfaces.cli import _model_used, _record_history
from app.knowledge.backends import search_configured_knowledge
from app.knowledge.vector_store import DEFAULT_INDEX_PATH, load_index, refresh_index
from app.schemas.finding import Finding
from app.services.api_security import (
    APIAuthError,
    FixedWindowRateLimiter,
    authenticate_api_token,
    token_from_authorization_header,
    write_api_log,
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
from app.tools.cve_lookup import cve_to_finding, lookup_cve
from app.tools.epss_lookup import lookup_epss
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

MAX_UPLOAD_BYTES = 1_000_000


@dataclass(frozen=True, slots=True)
class TextAnalysisRequest:
    text: str
    use_knowledge: bool = False
    use_llm: bool = False
    use_multi_agent: bool = False
    knowledge_backend: str | None = None
    save: bool = True


@dataclass(frozen=True, slots=True)
class CVEAnalysisRequest:
    cve_id: str
    live: bool = False
    use_knowledge: bool = False
    use_llm: bool = False
    use_multi_agent: bool = False
    knowledge_backend: str | None = None
    save: bool = True


def health_payload() -> dict[str, str]:
    return {"status": "ok", "service": "cybersec-analyst-agent"}


def analyze_text_payload(request: TextAnalysisRequest) -> dict[str, Any]:
    finding = Finding.from_text(request.text)
    agent = CybersecurityAnalystAgent()
    result = agent.analyze(
        finding,
        use_knowledge=request.use_knowledge,
        use_llm=request.use_llm,
        use_multi_agent=request.use_multi_agent,
        knowledge_backend=request.knowledge_backend,
    )
    markdown = render_analysis_markdown(finding, result)
    if request.save:
        report_path = save_report(markdown)
        _record_history(
            "analyze-text",
            finding.title,
            [result],
            report_path,
            model_used=_model_used(request.use_llm, request.use_multi_agent),
        )
        markdown += f"\n\nSaved report: {report_path}\n"
    return {
        "finding": finding.to_dict(),
        "analysis": result.to_dict(),
        "markdown": markdown,
    }


def analyze_file_payload(
    path: Path | str,
    use_knowledge: bool = False,
    save: bool = True,
    use_llm: bool = False,
    use_multi_agent: bool = False,
    knowledge_backend: str | None = None,
) -> dict[str, Any]:
    findings = parse_report_file(path)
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
        report_path = save_report(markdown)
        _record_history(
            "analyze-file",
            f"{len(findings)} finding(s)",
            results,
            report_path,
            model_used=_model_used(use_llm, use_multi_agent),
        )
        markdown += f"\n\nSaved report: {report_path}\n"
    return {
        "total_findings": len(findings),
        "findings": [finding.to_dict() for finding in findings],
        "analyses": [result.to_dict() for result in results],
        "markdown": markdown,
    }


def generate_report_payload(
    path: Path | str,
    output_format: str = "markdown",
    use_knowledge: bool = False,
    use_llm: bool = False,
    use_multi_agent: bool = False,
    save: bool = True,
    knowledge_backend: str | None = None,
) -> dict[str, Any]:
    findings = parse_report_file(path)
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
        content: str | bytes = render_consolidated_report_markdown(findings, results)
        mime_type = "text/markdown"
        report_path = save_report(content) if save else None
        report_text = content
        report_base64 = ""
        content_encoding = "utf-8"
    elif output_format == "html":
        content = render_consolidated_report_html(findings, results)
        mime_type = "text/html"
        report_path = save_text_report(content, "html") if save else None
        report_text = content
        report_base64 = ""
        content_encoding = "utf-8"
    elif output_format == "json":
        content = render_report_json(findings, results)
        mime_type = "application/json"
        report_path = save_text_report(content, "json") if save else None
        report_text = content
        report_base64 = ""
        content_encoding = "utf-8"
    elif output_format == "pdf":
        content = render_consolidated_report_pdf(findings, results)
        mime_type = "application/pdf"
        report_path = save_binary_report(content, "pdf") if save else None
        report_text = ""
        report_base64 = base64.b64encode(content).decode("ascii")
        content_encoding = "base64"
    else:
        raise ValueError("Report format must be one of: markdown, html, json, pdf.")

    if save and report_path is not None:
        _record_history(
            "generate-report",
            f"{len(findings)} finding(s) from API upload",
            results,
            report_path,
            model_used=_model_used(use_llm, use_multi_agent),
        )

    return {
        "format": output_format,
        "mime_type": mime_type,
        "content_encoding": content_encoding,
        "report": report_text,
        "report_base64": report_base64,
        "report_path": str(report_path) if report_path else "",
        "total_findings": len(findings),
        "findings": [finding.to_dict() for finding in findings],
        "analyses": [result.to_dict() for result in results],
    }


def analyze_cve_payload(request: CVEAnalysisRequest) -> dict[str, Any]:
    cve = lookup_cve(request.cve_id, offline=not request.live)
    finding = cve_to_finding(cve)
    epss = lookup_epss(cve.cve_id, offline=not request.live)
    finding.epss_score = epss.score
    result = CybersecurityAnalystAgent().analyze(
        finding,
        use_knowledge=request.use_knowledge,
        use_llm=request.use_llm,
        use_multi_agent=request.use_multi_agent,
        knowledge_backend=request.knowledge_backend,
    )
    result.references.extend(cve.references)
    if epss.score is None:
        result.limitations.append("EPSS probability was unavailable for this CVE in the selected lookup mode.")
    else:
        result.references.append(f"EPSS source: {epss.source}; score={epss.score:.4f}; percentile={epss.percentile}.")
    markdown = render_analysis_markdown(finding, result)
    if request.save:
        report_path = save_report(markdown)
        _record_history(
            "analyze-cve",
            cve.cve_id,
            [result],
            report_path,
            model_used=_model_used(request.use_llm, request.use_multi_agent),
        )
        markdown += f"\n\nSaved report: {report_path}\n"
    return {
        "cve": cve.to_dict(),
        "finding": finding.to_dict(),
        "analysis": result.to_dict(),
        "cve_id": cve.cve_id,
        "markdown": markdown,
    }


def list_reports_payload(
    limit: int = 20,
    status: str | None = None,
    priority: str | None = None,
    min_risk_score: int | None = None,
    memory: MemoryService | None = None,
) -> dict[str, Any]:
    service = memory or create_memory_service()
    records = service.list_history(
        limit=limit,
        status=status,
        priority=priority,
        min_risk_score=min_risk_score,
    )
    return {
        "reports": [
            {
                "analysis_id": record.analysis_id,
                "created_at": record.created_at,
                "status": record.status,
                "priority": record.priority,
                "risk_score": record.risk_score,
                "report_path": record.report_path,
                "report_format": _report_format(Path(record.report_path)),
                "mime_type": _report_mime_type(Path(record.report_path)),
                "model_used": record.model_used,
                "agent_version": record.agent_version,
            }
            for record in records
        ]
    }


def export_reports_payload(
    limit: int = 100,
    output_format: str = "json",
    status: str | None = None,
    priority: str | None = None,
    min_risk_score: int | None = None,
    memory: MemoryService | None = None,
) -> dict[str, Any]:
    service = memory or create_memory_service()
    records = service.list_history(
        limit=limit,
        status=status,
        priority=priority,
        min_risk_score=min_risk_score,
    )
    if output_format == "json":
        content = render_history_json(records)
        mime_type = "application/json"
    elif output_format == "csv":
        content = render_history_csv(records)
        mime_type = "text/csv"
    else:
        raise ValueError("Report export format must be one of: json, csv.")
    return {
        "format": output_format,
        "mime_type": mime_type,
        "content_encoding": "utf-8",
        "total_records": len(records),
        "content": content,
    }


def history_summary_payload(memory: MemoryService | None = None) -> dict[str, Any]:
    service = memory or create_memory_service()
    return {"summary": history_summary_to_dict(service.summarize_history())}


def get_report_payload(analysis_id: str, memory: MemoryService | None = None) -> dict[str, Any]:
    service = memory or create_memory_service()
    record = service.get_analysis(analysis_id)
    if not record:
        raise ValueError(f"Analysis not found: {analysis_id}")
    report_path = Path(record.report_path)
    payload = {
        "analysis_id": record.analysis_id,
        "created_at": record.created_at,
        "status": record.status,
        "priority": record.priority,
        "risk_score": record.risk_score,
        "report_path": record.report_path,
        "report_format": _report_format(report_path),
        "mime_type": _report_mime_type(report_path),
        "model_used": record.model_used,
        "agent_version": record.agent_version,
    }
    if not report_path.exists():
        return payload | {"report": "", "report_base64": "", "content_encoding": "missing"}
    if _is_text_report(report_path):
        return payload | {
            "report": report_path.read_text(encoding="utf-8"),
            "report_base64": "",
            "content_encoding": "utf-8",
        }
    return payload | {
        "report": "",
        "report_base64": base64.b64encode(report_path.read_bytes()).decode("ascii"),
        "content_encoding": "base64",
    }


def get_report_download_metadata(
    analysis_id: str,
    memory: MemoryService | None = None,
    reports_dir: Path | str = "reports/generated",
) -> dict[str, Any]:
    service = memory or create_memory_service()
    record = service.get_analysis(analysis_id)
    if not record:
        raise ValueError(f"Analysis not found: {analysis_id}")

    report_path = _resolve_downloadable_report_path(Path(record.report_path), reports_dir=reports_dir)
    if not report_path.exists() or not report_path.is_file():
        raise FileNotFoundError(f"Report file not found: {record.report_path}")

    return {
        "analysis_id": record.analysis_id,
        "path": report_path,
        "file_name": report_path.name,
        "mime_type": _report_mime_type(report_path),
    }


def list_review_queue_payload(limit: int = 20) -> dict[str, Any]:
    records = create_memory_service().list_pending_reviews(limit=limit)
    return {
        "pending_reviews": [
            {
                "analysis_id": record.analysis_id,
                "created_at": record.created_at,
                "command": record.command,
                "input_summary": record.input_summary,
                "status": record.status,
                "priority": record.priority,
                "risk_score": record.risk_score,
                "report_path": record.report_path,
                "model_used": record.model_used,
                "agent_version": record.agent_version,
            }
            for record in records
        ]
    }


def submit_review_payload(analysis_id: str, reviewer: str, decision: str, notes: str = "") -> dict[str, Any]:
    record = create_memory_service().save_review(
        analysis_id=analysis_id,
        reviewer=reviewer,
        decision=decision,
        notes=notes,
    )
    return {
        "review": {
            "review_id": record.review_id,
            "analysis_id": record.analysis_id,
            "created_at": record.created_at,
            "reviewer": record.reviewer,
            "decision": record.decision,
            "notes": record.notes,
        }
    }


def list_reviews_payload(
    analysis_id: str | None = None,
    limit: int = 20,
    decision: str | None = None,
    memory: MemoryService | None = None,
) -> dict[str, Any]:
    service = memory or create_memory_service()
    records = service.list_reviews(analysis_id=analysis_id, limit=limit, decision=decision)
    return {
        "reviews": [
            {
                "review_id": record.review_id,
                "analysis_id": record.analysis_id,
                "created_at": record.created_at,
                "reviewer": record.reviewer,
                "decision": record.decision,
                "notes": record.notes,
            }
            for record in records
        ]
    }


def export_reviews_payload(
    analysis_id: str | None = None,
    limit: int = 100,
    output_format: str = "json",
    decision: str | None = None,
    memory: MemoryService | None = None,
) -> dict[str, Any]:
    service = memory or create_memory_service()
    records = service.list_reviews(analysis_id=analysis_id, limit=limit, decision=decision)
    if output_format == "json":
        content = render_reviews_json(records)
        mime_type = "application/json"
    elif output_format == "csv":
        content = render_reviews_csv(records)
        mime_type = "text/csv"
    else:
        raise ValueError("Review export format must be one of: json, csv.")
    return {
        "format": output_format,
        "mime_type": mime_type,
        "content_encoding": "utf-8",
        "total_records": len(records),
        "content": content,
    }


def refresh_knowledge_payload(
    knowledge_dir: str = "knowledge_docs",
    index_path: str = str(DEFAULT_INDEX_PATH),
) -> dict[str, Any]:
    path = refresh_index(knowledge_dir=knowledge_dir, path=index_path)
    matches = load_index(path)
    return {
        "index_path": str(path),
        "total_documents": len(matches),
    }


def search_knowledge_payload(
    query: str,
    limit: int = 3,
    backend: str | None = "vector",
    index_path: str = str(DEFAULT_INDEX_PATH),
    knowledge_dir: str = "knowledge_docs",
) -> dict[str, Any]:
    source = _knowledge_search_source(backend=backend, index_path=index_path)
    matches = search_configured_knowledge(
        query=query,
        backend=backend,
        knowledge_dir=knowledge_dir,
        index_path=index_path,
        limit=limit,
    )
    return {
        "query": query,
        "backend": backend or "configured",
        "source": source,
        "matches": [
            {
                "source": match.source,
                "title": match.title,
                "snippet": match.snippet,
            }
            for match in matches
        ],
    }


def create_app():
    try:
        from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Request, UploadFile
        from fastapi.responses import FileResponse
        from pydantic import BaseModel
    except ImportError as exc:
        raise RuntimeError("FastAPI support requires installing fastapi and python-multipart.") from exc

    app = FastAPI(title="CyberSec Analyst Agent", version="0.1.0")
    limiter = FixedWindowRateLimiter(max_requests=60, window_seconds=60)

    class TextBody(BaseModel):
        text: str
        use_knowledge: bool = False
        use_llm: bool = False
        use_multi_agent: bool = False
        knowledge_backend: str | None = None
        save: bool = True

    class CVEBody(BaseModel):
        cve_id: str
        live: bool = False
        use_knowledge: bool = False
        use_llm: bool = False
        use_multi_agent: bool = False
        knowledge_backend: str | None = None
        save: bool = True

    class ReviewBody(BaseModel):
        analysis_id: str
        reviewer: str
        decision: str
        notes: str = ""

    def require_role(required_role: str):
        def dependency(
            x_api_key: str | None = Header(default=None),
            authorization: str | None = Header(default=None),
        ) -> None:
            token = x_api_key or token_from_authorization_header(authorization)
            try:
                principal = authenticate_api_token(token, required_role=required_role)
            except APIAuthError as exc:
                write_api_log("auth", "unknown", "denied", str(exc))
                raise HTTPException(status_code=401, detail=str(exc)) from exc
            write_api_log("auth", principal.token_id, "ok", f"role={principal.role}")

        return dependency

    def require_api_key(
        x_api_key: str | None = Header(default=None),
        authorization: str | None = Header(default=None),
    ) -> None:
        token = x_api_key or token_from_authorization_header(authorization)
        try:
            authenticate_api_token(token, required_role="viewer")
        except APIAuthError as exc:
            write_api_log("auth", "unknown", "denied", str(exc))
            raise HTTPException(status_code=401, detail=str(exc)) from exc

    def enforce_rate_limit(request: Request) -> None:
        client = request.client.host if request.client else "unknown"
        if not limiter.allow(client):
            write_api_log("rate_limit", client, "denied", str(request.url.path))
            raise HTTPException(status_code=429, detail="Rate limit exceeded.")

    def protected(_: None = Depends(require_api_key), __: None = Depends(enforce_rate_limit)) -> None:
        return None

    def viewer(_: None = Depends(require_role("viewer")), __: None = Depends(enforce_rate_limit)) -> None:
        return None

    def analyst(_: None = Depends(require_role("analyst")), __: None = Depends(enforce_rate_limit)) -> None:
        return None

    def admin(_: None = Depends(require_role("admin")), __: None = Depends(enforce_rate_limit)) -> None:
        return None

    @app.get("/health")
    def health() -> dict[str, str]:
        return health_payload()

    @app.post("/analyze/text", dependencies=[Depends(analyst)])
    def analyze_text(body: TextBody) -> dict[str, Any]:
        try:
            payload = analyze_text_payload(
                TextAnalysisRequest(
                    text=body.text,
                    use_knowledge=body.use_knowledge,
                    use_llm=body.use_llm,
                    use_multi_agent=body.use_multi_agent,
                    knowledge_backend=body.knowledge_backend,
                    save=body.save,
                )
            )
            write_api_log("analyze_text", "api", "ok", payload["analysis"]["status"])
            return payload
        except (ValueError, RuntimeError, LLMAnalysisError) as exc:
            write_api_log("analyze_text", "api", "error", str(exc))
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/analyze/file", dependencies=[Depends(analyst)])
    async def analyze_file(
        file: Annotated[UploadFile, File()],
        use_knowledge: bool = False,
        use_llm: bool = False,
        use_multi_agent: bool = False,
        knowledge_backend: str | None = None,
        save: bool = True,
    ) -> dict[str, Any]:
        suffix = Path(file.filename or "upload.txt").suffix or ".txt"
        content = await file.read(MAX_UPLOAD_BYTES + 1)
        if len(content) > MAX_UPLOAD_BYTES:
            write_api_log("analyze_file", "api", "error", "upload exceeded maximum size")
            raise HTTPException(status_code=413, detail="Uploaded report exceeds the 1 MB limit.")
        with NamedTemporaryFile(delete=False, suffix=suffix) as temporary:
            temporary.write(content)
            temporary_path = Path(temporary.name)
        try:
            payload = analyze_file_payload(
                temporary_path,
                use_knowledge=use_knowledge,
                use_llm=use_llm,
                use_multi_agent=use_multi_agent,
                save=save,
                knowledge_backend=knowledge_backend,
            )
            write_api_log("analyze_file", "api", "ok", f"{payload['total_findings']} finding(s)")
            return payload
        except (ValueError, RuntimeError, LLMAnalysisError) as exc:
            write_api_log("analyze_file", "api", "error", str(exc))
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        finally:
            temporary_path.unlink(missing_ok=True)

    @app.post("/reports/generate", dependencies=[Depends(analyst)])
    async def generate_report(
        file: Annotated[UploadFile, File()],
        format: Annotated[str, Form()] = "markdown",
        use_knowledge: Annotated[bool, Form()] = False,
        use_llm: Annotated[bool, Form()] = False,
        use_multi_agent: Annotated[bool, Form()] = False,
        knowledge_backend: Annotated[str | None, Form()] = None,
        save: Annotated[bool, Form()] = True,
    ) -> dict[str, Any]:
        suffix = Path(file.filename or "upload.txt").suffix or ".txt"
        content = await file.read(MAX_UPLOAD_BYTES + 1)
        if len(content) > MAX_UPLOAD_BYTES:
            write_api_log("generate_report", "api", "error", "upload exceeded maximum size")
            raise HTTPException(status_code=413, detail="Uploaded report exceeds the 1 MB limit.")
        with NamedTemporaryFile(delete=False, suffix=suffix) as temporary:
            temporary.write(content)
            temporary_path = Path(temporary.name)
        try:
            payload = generate_report_payload(
                temporary_path,
                output_format=format,
                use_knowledge=use_knowledge,
                use_llm=use_llm,
                use_multi_agent=use_multi_agent,
                save=save,
                knowledge_backend=knowledge_backend,
            )
            write_api_log("generate_report", "api", "ok", f"{payload['format']} {payload['total_findings']} finding(s)")
            return payload
        except (ValueError, RuntimeError, LLMAnalysisError) as exc:
            write_api_log("generate_report", "api", "error", str(exc))
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        finally:
            temporary_path.unlink(missing_ok=True)

    @app.post("/analyze/cve", dependencies=[Depends(analyst)])
    def analyze_cve(body: CVEBody) -> dict[str, Any]:
        try:
            payload = analyze_cve_payload(
                CVEAnalysisRequest(
                    cve_id=body.cve_id,
                    live=body.live,
                    use_knowledge=body.use_knowledge,
                    use_llm=body.use_llm,
                    use_multi_agent=body.use_multi_agent,
                    knowledge_backend=body.knowledge_backend,
                    save=body.save,
                )
            )
            write_api_log("analyze_cve", "api", "ok", body.cve_id)
            return payload
        except (ValueError, RuntimeError, LLMAnalysisError) as exc:
            write_api_log("analyze_cve", "api", "error", str(exc))
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/reports", dependencies=[Depends(viewer)])
    def list_reports(
        limit: int = 20,
        status: str | None = None,
        priority: str | None = None,
        min_risk_score: int | None = None,
    ) -> dict[str, Any]:
        try:
            return list_reports_payload(
                limit=limit,
                status=status,
                priority=priority,
                min_risk_score=min_risk_score,
            )
        except (ValueError, RuntimeError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/reports/export", dependencies=[Depends(viewer)])
    def export_reports(
        limit: int = 100,
        format: str = "json",
        status: str | None = None,
        priority: str | None = None,
        min_risk_score: int | None = None,
    ) -> dict[str, Any]:
        try:
            return export_reports_payload(
                limit=limit,
                output_format=format,
                status=status,
                priority=priority,
                min_risk_score=min_risk_score,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/reports/summary", dependencies=[Depends(viewer)])
    def history_summary() -> dict[str, Any]:
        return history_summary_payload()

    @app.get("/reports/{analysis_id}/download", dependencies=[Depends(viewer)])
    def download_report(analysis_id: str) -> FileResponse:
        try:
            metadata = get_report_download_metadata(analysis_id)
            return FileResponse(
                path=metadata["path"],
                media_type=metadata["mime_type"],
                filename=metadata["file_name"],
            )
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/reports/{analysis_id}", dependencies=[Depends(viewer)])
    def get_report(analysis_id: str) -> dict[str, Any]:
        try:
            return get_report_payload(analysis_id)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/reviews/queue", dependencies=[Depends(viewer)])
    def list_review_queue(limit: int = 20) -> dict[str, Any]:
        return list_review_queue_payload(limit=limit)

    @app.post("/reviews", dependencies=[Depends(analyst)])
    def submit_review(body: ReviewBody) -> dict[str, Any]:
        try:
            return submit_review_payload(
                analysis_id=body.analysis_id,
                reviewer=body.reviewer,
                decision=body.decision,
                notes=body.notes,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/reviews", dependencies=[Depends(viewer)])
    def list_reviews(analysis_id: str | None = None, limit: int = 20, decision: str | None = None) -> dict[str, Any]:
        try:
            return list_reviews_payload(analysis_id=analysis_id, limit=limit, decision=decision)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/reviews/export", dependencies=[Depends(viewer)])
    def export_reviews(
        analysis_id: str | None = None,
        limit: int = 100,
        format: str = "json",
        decision: str | None = None,
    ) -> dict[str, Any]:
        try:
            return export_reviews_payload(
                analysis_id=analysis_id,
                limit=limit,
                output_format=format,
                decision=decision,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/knowledge/refresh", dependencies=[Depends(admin)])
    def refresh_knowledge(knowledge_dir: str = "knowledge_docs", index_path: str = str(DEFAULT_INDEX_PATH)) -> dict[str, Any]:
        try:
            return refresh_knowledge_payload(knowledge_dir=knowledge_dir, index_path=index_path)
        except OSError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/knowledge/search", dependencies=[Depends(viewer)])
    def search_knowledge(query: str, limit: int = 3, backend: str = "vector") -> dict[str, Any]:
        try:
            return search_knowledge_payload(query=query, limit=limit, backend=backend)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    return app


try:
    app = create_app()
except RuntimeError:
    app = None


def _report_format(path: Path) -> str:
    return path.suffix.lower().lstrip(".") or "unknown"


def _report_mime_type(path: Path) -> str:
    suffix = path.suffix.lower()
    if suffix == ".pdf":
        return "application/pdf"
    if suffix == ".html":
        return "text/html"
    if suffix == ".json":
        return "application/json"
    if suffix in {".md", ".markdown"}:
        return "text/markdown"
    return "application/octet-stream"


def _is_text_report(path: Path) -> bool:
    return path.suffix.lower() in {".md", ".markdown", ".html", ".json", ".txt"}


def _knowledge_search_source(backend: str | None, index_path: Path | str) -> str:
    selected = (backend or "vector").strip().lower()
    if selected == "simple":
        return "simple-search"
    if selected == "chroma":
        return "chroma"
    return "saved-index" if Path(index_path).exists() else "transient-index"


def _resolve_downloadable_report_path(path: Path, reports_dir: Path | str = "reports/generated") -> Path:
    base_dir = Path(reports_dir).resolve()
    candidate = path if path.is_absolute() else Path.cwd() / path
    resolved = candidate.resolve()
    try:
        resolved.relative_to(base_dir)
    except ValueError as exc:
        raise PermissionError("Report downloads are restricted to reports/generated.") from exc
    return resolved
