import json
import sys
import types

import pytest
from agno.agent import Agent
from agno.models.base import Model

from app.agents.cyber_agent import (
    CybersecurityAnalystAgent,
    LLMAnalysisError,
    build_agno_agent,
    calculate_priority_tool,
    configured_model_id,
    configured_model_spec,
)
from app.schemas.finding import Finding


def test_build_agno_agent_returns_agent(monkeypatch) -> None:
    monkeypatch.delenv("CYBER_AGENT_MODEL", raising=False)

    agent = build_agno_agent()

    assert isinstance(agent, Agent)
    assert agent.model is None


def test_configured_model_id_parses_openai_prefix() -> None:
    assert configured_model_id("openai:gpt-4.1-mini") == "gpt-4.1-mini"
    assert configured_model_id("ollama:llama3.1") == "llama3.1"
    assert configured_model_id("deterministic") is None
    assert configured_model_spec("ollama:llama3.1") == ("ollama", "llama3.1")


def test_build_agno_agent_can_attach_openai_model() -> None:
    agent = build_agno_agent(model_id="openai:gpt-4.1-mini")

    assert isinstance(agent, Agent)
    assert agent.model is not None
    assert agent.model.id == "gpt-4.1-mini"


def test_build_agno_agent_can_attach_ollama_model(monkeypatch) -> None:
    fake_module = types.ModuleType("agno.models.ollama")

    class FakeOllama(Model):
        provider: str = "Ollama"
        name: str = "Ollama"

        def __init__(self, id: str = "llama3.1") -> None:
            super().__init__(id=id)

        def invoke(self, *args, **kwargs):  # type: ignore[override]
            raise NotImplementedError

        async def ainvoke(self, *args, **kwargs):  # type: ignore[override]
            raise NotImplementedError

        def invoke_stream(self, *args, **kwargs):  # type: ignore[override]
            return iter(())

        async def ainvoke_stream(self, *args, **kwargs):  # type: ignore[override]
            if False:
                yield  # pragma: no cover

        def _parse_provider_response(self, response, **kwargs):  # type: ignore[override]
            raise NotImplementedError

        def _parse_provider_response_delta(self, response):  # type: ignore[override]
            raise NotImplementedError

    fake_module.Ollama = FakeOllama
    monkeypatch.setitem(sys.modules, "agno.models.ollama", fake_module)

    agent = build_agno_agent(model_id="ollama:llama3.1")

    assert isinstance(agent, Agent)
    assert agent.model is not None
    assert agent.model.id == "llama3.1"


def test_build_agno_agent_raises_clear_error_when_ollama_dependency_is_missing(monkeypatch) -> None:
    monkeypatch.delitem(sys.modules, "agno.models.ollama", raising=False)

    with pytest.raises(LLMAnalysisError, match="Ollama support requires"):
        build_agno_agent(model_id="ollama:llama3.1")


def test_agno_priority_tool_scores_finding_dict() -> None:
    result = calculate_priority_tool(
        {
            "id": "agno-tool-1",
            "title": "Known CVE",
            "description": "Known CVE on public system.",
            "severity": "high",
            "asset_exposure": "internet",
            "cve_ids": ["CVE-2024-12345"],
        }
    )

    assert result["status"] == "NEGATIVO"
    assert result["level"] in {"ALTA", "CRITICA"}


def test_agent_can_use_local_knowledge_references() -> None:
    agent = CybersecurityAnalystAgent()
    finding = Finding.from_text("High confidence CVE-2024-12345 on internet-facing outdated service.")

    result = agent.analyze(finding, use_knowledge=True)

    assert result.references
    assert any("knowledge_docs" in reference for reference in result.references)


def test_agent_can_use_deterministic_multi_agent_mode() -> None:
    agent = CybersecurityAnalystAgent()
    finding = Finding.from_text("High confidence CVE-2024-12345 on internet-facing outdated service.")

    result = agent.analyze(finding, use_multi_agent=True, use_knowledge=True)

    assert result.status == "NEGATIVO"
    assert result.risk_level == "ALTA"
    assert any("Guardrail Agent" in item for item in result.score_explanation)
    assert any("Triage Agent" in item for item in result.score_explanation)
    assert "Multi-agent workflow" in result.references[-1]


def test_agent_llm_mode_uses_structured_runner() -> None:
    agent = CybersecurityAnalystAgent()
    finding = Finding.from_text("High confidence CVE-2024-12345 on internet-facing outdated service.")

    def runner(prompt: str) -> str:
        assert "deterministic_baseline" in prompt
        return json.dumps(
            {
                "finding_id": finding.id,
                "status": "NEGATIVO",
                "risk_level": "ALTA",
                "risk_score": 9,
                "summary": "LLM structured summary.",
                "impact": "Potential business impact should be reviewed.",
                "evidence_review": "Scanner evidence references a known CVE.",
                "recommendations": ["Patch the affected component."],
                "limitations": ["Validate the affected asset before remediation."],
                "requires_human_review": True,
                "references": ["LLM test reference"],
                "score_explanation": ["Structured output was validated."],
            }
        )

    result = agent.analyze(finding, use_llm=True, llm_runner=runner)

    assert result.status == "NEGATIVO"
    assert result.risk_level == "ALTA"
    assert result.summary == "LLM structured summary."
    assert "optional LLM assistance" in result.limitations[-1]


def test_agent_llm_mode_rejects_malformed_json() -> None:
    agent = CybersecurityAnalystAgent()
    finding = Finding.from_text("Internal low severity note.")

    with pytest.raises(LLMAnalysisError, match="valid JSON"):
        agent.analyze(finding, use_llm=True, llm_runner=lambda _: "not json")


def test_agent_llm_mode_requires_configuration_without_runner(monkeypatch) -> None:
    monkeypatch.delenv("CYBER_AGENT_MODEL", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    agent = CybersecurityAnalystAgent()
    finding = Finding.from_text("Internal low severity note.")

    with pytest.raises(LLMAnalysisError, match="CYBER_AGENT_MODEL"):
        agent.analyze(finding, use_llm=True)
