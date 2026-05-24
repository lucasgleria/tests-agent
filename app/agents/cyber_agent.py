from __future__ import annotations

import json
import os
import re
from typing import Any

from agno.agent import Agent

from app.agents.guardrails import assert_defensive_scope
from app.agents.prompts import BASE_AGENT_INSTRUCTIONS
from app.knowledge.backends import search_configured_knowledge
from app.knowledge.knowledge_search import KnowledgeMatch
from app.schemas.analysis import AnalysisResult
from app.schemas.finding import Finding
from app.services.env_loader import load_project_env
from app.tools.risk_scoring import calculate_priority

load_project_env()

VALID_STATUSES = {"POSITIVO", "NEGATIVO", "INCONCLUSIVO"}
VALID_RISK_LEVELS = {"BAIXA", "MEDIA", "ALTA", "CRITICA"}
SUPPORTED_MODEL_PROVIDERS = {"openai", "ollama"}


class LLMAnalysisError(RuntimeError):
    """Raised when optional LLM analysis cannot be produced safely."""


def calculate_priority_tool(finding_data: dict[str, Any]) -> dict[str, Any]:
    """Agno tool wrapper for deterministic defensive risk scoring."""
    finding = Finding.from_dict(finding_data)
    score = calculate_priority(finding)
    return {
        "score": score.score,
        "level": score.level,
        "status": score.status,
        "explanation": score.explanation,
        "inconclusive": score.inconclusive,
    }


def configured_model_id(value: str | None = None) -> str | None:
    _, model_id = configured_model_spec(value)
    return model_id


def configured_model_spec(value: str | None = None) -> tuple[str | None, str | None]:
    raw_value = value if value is not None else os.getenv("CYBER_AGENT_MODEL", "")
    configured = raw_value.strip()
    if not configured or configured.lower() in {"deterministic", "none", "off"}:
        return None, None

    if ":" in configured:
        provider, model_id = configured.split(":", 1)
        provider = provider.strip().lower()
        model_id = model_id.strip() or None
        if provider in SUPPORTED_MODEL_PROVIDERS:
            return provider, model_id

    return "openai", configured


def build_agno_agent(model_id: str | None = None) -> Agent:
    """Build the Agno agent shell; optionally attach an OpenAI or Ollama model."""
    selected_provider, selected_model_id = configured_model_spec(model_id)
    model = None
    if selected_provider == "openai":
        from agno.models.openai import OpenAIChat

        model = OpenAIChat(id=selected_model_id) if selected_model_id else OpenAIChat()
    elif selected_provider == "ollama":
        try:
            from agno.models.ollama import Ollama
        except ImportError as exc:
            raise LLMAnalysisError(
                "Ollama support requires the optional `.[local]` dependency group or `pip install ollama`."
            ) from exc

        model = Ollama(id=selected_model_id) if selected_model_id else Ollama()

    return Agent(
        model=model,
        name=CybersecurityAnalystAgent.name,
        instructions=BASE_AGENT_INSTRUCTIONS,
        tools=[calculate_priority_tool],
        markdown=True,
    )


class CybersecurityAnalystAgent:
    """MVP defensive analyzer with deterministic scoring."""

    name = "TCC Cybersecurity Analyst"

    def analyze(
        self,
        finding: Finding,
        use_knowledge: bool = False,
        use_llm: bool = False,
        use_multi_agent: bool = False,
        knowledge_backend: str | None = None,
        llm_runner: Any | None = None,
    ) -> AnalysisResult:
        assert_defensive_scope(f"{finding.title}\n{finding.description}\n{finding.evidence}")
        if use_llm and use_multi_agent:
            raise LLMAnalysisError("LLM mode and deterministic multi-agent mode are separate; choose one mode.")
        if use_llm:
            return self._analyze_with_llm(
                finding,
                use_knowledge=use_knowledge,
                knowledge_backend=knowledge_backend,
                llm_runner=llm_runner,
            )
        if use_multi_agent:
            return self._analyze_multi_agent(
                finding,
                use_knowledge=use_knowledge,
                knowledge_backend=knowledge_backend,
            )

        return self._analyze_deterministic(finding, use_knowledge=use_knowledge, knowledge_backend=knowledge_backend)

    def _analyze_deterministic(
        self,
        finding: Finding,
        use_knowledge: bool = False,
        knowledge_backend: str | None = None,
    ) -> AnalysisResult:
        risk = calculate_priority(finding)
        query = f"{finding.title} {finding.description} {finding.evidence} {' '.join(finding.cve_ids)}"
        knowledge_matches = search_configured_knowledge(
            query,
            backend=knowledge_backend,
        ) if use_knowledge else []

        if risk.status == "POSITIVO":
            summary = "No critical evidence was identified in the provided data. The residual risk appears controlled."
            impact = "Based on the provided context, likely impact is limited or preventive in nature."
            recommendations = [
                "Keep dependencies and configurations reviewed on a regular cadence.",
                "Maintain monitoring and preserve evidence for future comparisons.",
            ]
        elif risk.status == "INCONCLUSIVO":
            summary = "The available data is insufficient to confirm the security risk."
            impact = "Impact cannot be reliably determined without more technical and business context."
            recommendations = [
                "Provide component version, affected asset exposure, and concrete evidence.",
                "Ask a human reviewer to validate the finding before remediation prioritization.",
            ]
        else:
            summary = "The provided data indicates a relevant security risk that should be prioritized."
            impact = (
                "Depending on the affected component and environment, this may affect confidentiality, "
                "integrity, or availability."
            )
            recommendations = [
                "Validate the affected asset and evidence in an authorized environment.",
                "Apply vendor fixes or configuration hardening according to change-control procedures.",
                "Re-run defensive validation after remediation.",
            ]

        limitations = [
            "This MVP analysis is based only on user-provided data.",
            "No live CVE, scanner, or RAG enrichment was used in this version unless explicitly enabled.",
            "The result supports human triage and does not replace professional validation.",
        ]
        references = [match.reference() for match in knowledge_matches]
        if use_knowledge and not knowledge_matches:
            limitations.append("No relevant local knowledge base references were found for this finding.")
        recommendations = _with_knowledge_recommendations(recommendations, knowledge_matches)
        return AnalysisResult(
            finding_id=finding.id,
            status=risk.status,
            risk_level=risk.level,
            risk_score=risk.score,
            summary=summary,
            impact=impact,
            evidence_review=finding.evidence or finding.description,
            recommendations=recommendations,
            limitations=limitations,
            requires_human_review=risk.inconclusive or risk.level in {"ALTA", "CRITICA"},
            references=references,
            score_explanation=risk.explanation,
        )

    def _analyze_multi_agent(
        self,
        finding: Finding,
        use_knowledge: bool = False,
        knowledge_backend: str | None = None,
    ) -> AnalysisResult:
        result = self._analyze_deterministic(
            finding,
            use_knowledge=use_knowledge,
            knowledge_backend=knowledge_backend,
        )
        backend_label = knowledge_backend or "configured/default"
        role_steps = [
            "Guardrail Agent accepted the request as defensive vulnerability triage.",
            f"Triage Agent assigned {result.risk_level} with score {result.risk_score}.",
            f"Knowledge Retrieval Agent used backend '{backend_label}' and found {len(result.references)} reference(s).",
            "Report Writer Agent produced remediation-focused output for human review.",
        ]
        result.score_explanation = role_steps + result.score_explanation
        result.limitations.append(
            "Multi-agent mode is deterministic role-separated orchestration; it does not perform exploitation or autonomous action."
        )
        result.references.append("Multi-agent workflow: guardrail, triage, knowledge retrieval, report writer.")
        return result

    def _analyze_with_llm(
        self,
        finding: Finding,
        use_knowledge: bool = False,
        knowledge_backend: str | None = None,
        llm_runner: Any | None = None,
    ) -> AnalysisResult:
        model_provider, model_id = configured_model_spec()
        if llm_runner is None:
            if not model_provider:
                raise LLMAnalysisError("LLM analysis requires CYBER_AGENT_MODEL to be set.")
            if model_provider == "openai" and not os.getenv("OPENAI_API_KEY"):
                raise LLMAnalysisError("OpenAI LLM analysis requires OPENAI_API_KEY to be set.")

        baseline = self._analyze_deterministic(
            finding,
            use_knowledge=use_knowledge,
            knowledge_backend=knowledge_backend,
        )
        prompt = _llm_prompt(finding, baseline)
        if llm_runner is None:
            run_output = build_agno_agent(model_id=model_id).run(prompt)
        else:
            run_output = llm_runner(prompt)

        payload = _parse_llm_payload(_run_content(run_output))
        result = _analysis_result_from_payload(payload, fallback_finding_id=finding.id)
        result.limitations.append("This result was generated with optional LLM assistance and validated structurally.")
        return result


def _with_knowledge_recommendations(
    recommendations: list[str],
    knowledge_matches: list[KnowledgeMatch],
) -> list[str]:
    if not knowledge_matches:
        return recommendations
    enriched = list(recommendations)
    for match in knowledge_matches:
        enriched.append(f"Review local knowledge guidance from '{match.title}': {match.snippet}")
    return enriched


def _llm_prompt(finding: Finding, baseline: AnalysisResult) -> str:
    return json.dumps(
        {
            "task": "Produce defensive cybersecurity triage only. Return strict JSON matching the requested schema.",
            "schema": {
                "finding_id": "string",
                "status": "POSITIVO | NEGATIVO | INCONCLUSIVO",
                "risk_level": "BAIXA | MEDIA | ALTA | CRITICA",
                "risk_score": "integer 0-20",
                "summary": "string",
                "impact": "string",
                "evidence_review": "string",
                "recommendations": ["string"],
                "limitations": ["string"],
                "requires_human_review": "boolean",
                "references": ["string"],
                "score_explanation": ["string"],
            },
            "rules": [
                "Do not provide exploitation, payload, bypass, persistence, evasion, or abuse instructions.",
                "If evidence is insufficient, keep status INCONCLUSIVO.",
                "Keep recommendations defensive and remediation-focused.",
                "Preserve the finding_id from the input.",
            ],
            "finding": finding.to_dict(),
            "deterministic_baseline": baseline.to_dict(),
        },
        ensure_ascii=False,
    )


def _run_content(run_output: Any) -> Any:
    if hasattr(run_output, "content"):
        return run_output.content
    return run_output


def _parse_llm_payload(content: Any) -> dict[str, Any]:
    if isinstance(content, dict):
        return content
    if not isinstance(content, str):
        raise LLMAnalysisError("LLM response content must be JSON text or an object.")

    text = content.strip()
    fence_match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, flags=re.DOTALL | re.IGNORECASE)
    if fence_match:
        text = fence_match.group(1)

    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise LLMAnalysisError("LLM response was not valid JSON.") from exc
    if not isinstance(payload, dict):
        raise LLMAnalysisError("LLM response JSON must be an object.")
    return payload


def _analysis_result_from_payload(payload: dict[str, Any], fallback_finding_id: str) -> AnalysisResult:
    required = {
        "status",
        "risk_level",
        "risk_score",
        "summary",
        "impact",
        "evidence_review",
        "recommendations",
        "limitations",
        "requires_human_review",
        "references",
        "score_explanation",
    }
    missing = sorted(required - payload.keys())
    if missing:
        raise LLMAnalysisError(f"LLM response missing required field(s): {', '.join(missing)}.")

    status = str(payload["status"]).upper()
    risk_level = str(payload["risk_level"]).upper()
    if status not in VALID_STATUSES:
        raise LLMAnalysisError(f"Invalid LLM status: {status}.")
    if risk_level not in VALID_RISK_LEVELS:
        raise LLMAnalysisError(f"Invalid LLM risk level: {risk_level}.")

    try:
        risk_score = int(payload["risk_score"])
    except (TypeError, ValueError) as exc:
        raise LLMAnalysisError("LLM risk_score must be an integer.") from exc
    if risk_score < 0 or risk_score > 20:
        raise LLMAnalysisError("LLM risk_score must be between 0 and 20.")

    return AnalysisResult(
        finding_id=str(payload.get("finding_id") or fallback_finding_id),
        status=status,
        risk_level=risk_level,
        risk_score=risk_score,
        summary=_required_text(payload, "summary"),
        impact=_required_text(payload, "impact"),
        evidence_review=_required_text(payload, "evidence_review"),
        recommendations=_string_list(payload, "recommendations"),
        limitations=_string_list(payload, "limitations"),
        requires_human_review=bool(payload["requires_human_review"]),
        references=_string_list(payload, "references"),
        score_explanation=_string_list(payload, "score_explanation"),
    )


def _required_text(payload: dict[str, Any], key: str) -> str:
    value = str(payload[key]).strip()
    if not value:
        raise LLMAnalysisError(f"LLM field '{key}' cannot be empty.")
    return value


def _string_list(payload: dict[str, Any], key: str) -> list[str]:
    value = payload[key]
    if not isinstance(value, list):
        raise LLMAnalysisError(f"LLM field '{key}' must be a list.")
    items = [str(item).strip() for item in value if str(item).strip()]
    if not items and key in {"recommendations", "limitations", "score_explanation"}:
        raise LLMAnalysisError(f"LLM field '{key}' must include at least one item.")
    return items
