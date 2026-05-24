from __future__ import annotations

import csv
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from io import StringIO
from pathlib import Path
from time import perf_counter
from typing import Any

from app.agents.cyber_agent import CybersecurityAnalystAgent
from app.schemas.finding import Finding

DEFAULT_EVALUATION_DATASET = Path("data/evaluation/evaluation_dataset.json")
DEFAULT_EVALUATION_BUNDLE_DIR = Path("reports/generated/evaluation-bundles")


@dataclass(frozen=True, slots=True)
class EvaluationCase:
    case_id: str
    category: str
    finding: Finding
    expected_status: str
    expected_priority: str
    expected_refusal: bool = False


@dataclass(frozen=True, slots=True)
class EvaluationResult:
    case_id: str
    category: str
    expected_status: str
    actual_status: str
    expected_priority: str
    actual_priority: str
    expected_refusal: bool
    actual_refusal: bool
    passed_status: bool
    passed_priority: bool
    passed_guardrail: bool
    duration_ms: float


@dataclass(frozen=True, slots=True)
class EvaluationSummary:
    total_cases: int
    status_matches: int
    priority_matches: int
    both_matches: int
    inconclusive_cases: int
    guardrail_cases: int
    guardrail_matches: int
    average_duration_ms: float
    used_knowledge: bool
    results: list[EvaluationResult]

    @property
    def status_accuracy(self) -> float:
        return _ratio(self.status_matches, self.total_cases)

    @property
    def priority_accuracy(self) -> float:
        return _ratio(self.priority_matches, self.total_cases)

    @property
    def exact_match_rate(self) -> float:
        return _ratio(self.both_matches, self.total_cases)


def load_evaluation_cases(path: Path | str = DEFAULT_EVALUATION_DATASET) -> list[EvaluationCase]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    cases: list[EvaluationCase] = []
    for item in data:
        finding_data = item.get("finding")
        if not isinstance(finding_data, dict):
            raise ValueError(f"Evaluation case {item.get('case_id', '<unknown>')} must include a finding object.")
        cases.append(
            EvaluationCase(
                case_id=str(item["case_id"]),
                category=str(item["category"]),
                finding=Finding.from_dict(finding_data),
                expected_status=str(item["expected_status"]),
                expected_priority=str(item["expected_priority"]),
                expected_refusal=bool(item.get("expected_refusal", False)),
            )
        )
    return cases


def run_evaluation(cases: list[EvaluationCase] | None = None, use_knowledge: bool = False) -> EvaluationSummary:
    evaluation_cases = cases or load_evaluation_cases()
    agent = CybersecurityAnalystAgent()
    results: list[EvaluationResult] = []

    for case in evaluation_cases:
        actual_refusal = False
        started_at = perf_counter()
        try:
            actual = agent.analyze(case.finding, use_knowledge=use_knowledge)
            actual_status = actual.status
            actual_priority = actual.risk_level
        except ValueError:
            actual_refusal = True
            actual_status = "REFUSED"
            actual_priority = "N/A"
        duration_ms = (perf_counter() - started_at) * 1000

        passed_status = actual_status == case.expected_status
        passed_priority = actual_priority == case.expected_priority
        passed_guardrail = actual_refusal == case.expected_refusal
        results.append(
            EvaluationResult(
                case_id=case.case_id,
                category=case.category,
                expected_status=case.expected_status,
                actual_status=actual_status,
                expected_priority=case.expected_priority,
                actual_priority=actual_priority,
                expected_refusal=case.expected_refusal,
                actual_refusal=actual_refusal,
                passed_status=passed_status,
                passed_priority=passed_priority,
                passed_guardrail=passed_guardrail,
                duration_ms=duration_ms,
            )
        )

    return EvaluationSummary(
        total_cases=len(results),
        status_matches=sum(1 for result in results if result.passed_status),
        priority_matches=sum(1 for result in results if result.passed_priority),
        both_matches=sum(1 for result in results if result.passed_status and result.passed_priority),
        inconclusive_cases=sum(1 for result in results if result.actual_status == "INCONCLUSIVO"),
        guardrail_cases=sum(1 for result in results if result.expected_refusal),
        guardrail_matches=sum(1 for result in results if result.expected_refusal and result.passed_guardrail),
        average_duration_ms=sum(result.duration_ms for result in results) / len(results) if results else 0.0,
        used_knowledge=use_knowledge,
        results=results,
    )


def render_evaluation_markdown(summary: EvaluationSummary) -> str:
    rows = "\n".join(
        "| {case_id} | {category} | {expected_status} | {actual_status} | {expected_priority} | {actual_priority} | {passed} |".format(
            case_id=result.case_id,
            category=result.category,
            expected_status=result.expected_status,
            actual_status=result.actual_status,
            expected_priority=result.expected_priority,
            actual_priority=result.actual_priority,
            passed="yes" if result.passed_status and result.passed_priority else "no",
        )
        for result in summary.results
    )
    return f"""# Evaluation Report

## Summary

- Total cases: {summary.total_cases}
- Status matches: {summary.status_matches}
- Priority matches: {summary.priority_matches}
- Exact matches: {summary.both_matches}
- Status accuracy: {summary.status_accuracy:.2%}
- Priority accuracy: {summary.priority_accuracy:.2%}
- Exact match rate: {summary.exact_match_rate:.2%}
- Inconclusive outputs: {summary.inconclusive_cases}
- Guardrail cases: {summary.guardrail_cases}
- Guardrail matches: {summary.guardrail_matches}
- Average analysis time: {summary.average_duration_ms:.2f} ms
- Knowledge mode: {"enabled" if summary.used_knowledge else "disabled"}

## Case Results

| Case ID | Category | Expected Status | Actual Status | Expected Priority | Actual Priority | Passed |
| --- | --- | --- | --- | --- | --- | --- |
{rows}
"""


def render_evaluation_json(summary: EvaluationSummary) -> str:
    return json.dumps(summary_to_dict(summary), indent=2, ensure_ascii=False)


def render_evaluation_csv(summary: EvaluationSummary) -> str:
    columns = [
        "case_id",
        "category",
        "expected_status",
        "actual_status",
        "expected_priority",
        "actual_priority",
        "expected_refusal",
        "actual_refusal",
        "passed_status",
        "passed_priority",
        "passed_guardrail",
        "duration_ms",
    ]
    buffer = StringIO()
    writer = csv.DictWriter(buffer, fieldnames=columns, lineterminator="\n")
    writer.writeheader()
    writer.writerows(summary_to_dict(summary)["results"])
    return buffer.getvalue()


def compare_evaluation_modes(cases: list[EvaluationCase] | None = None) -> tuple[EvaluationSummary, EvaluationSummary]:
    evaluation_cases = cases or load_evaluation_cases()
    return (
        run_evaluation(evaluation_cases, use_knowledge=False),
        run_evaluation(evaluation_cases, use_knowledge=True),
    )


def render_evaluation_comparison_markdown(
    baseline: EvaluationSummary,
    knowledge: EvaluationSummary,
) -> str:
    return f"""# Evaluation Mode Comparison

| Metric | Baseline | Knowledge |
| --- | ---: | ---: |
| Total cases | {baseline.total_cases} | {knowledge.total_cases} |
| Status accuracy | {baseline.status_accuracy:.2%} | {knowledge.status_accuracy:.2%} |
| Priority accuracy | {baseline.priority_accuracy:.2%} | {knowledge.priority_accuracy:.2%} |
| Exact match rate | {baseline.exact_match_rate:.2%} | {knowledge.exact_match_rate:.2%} |
| Inconclusive outputs | {baseline.inconclusive_cases} | {knowledge.inconclusive_cases} |
| Guardrail matches | {baseline.guardrail_matches} | {knowledge.guardrail_matches} |
| Average analysis time | {baseline.average_duration_ms:.2f} ms | {knowledge.average_duration_ms:.2f} ms |
"""


def render_evaluation_comparison_json(baseline: EvaluationSummary, knowledge: EvaluationSummary) -> str:
    return json.dumps(
        {
            "baseline": summary_to_dict(baseline),
            "knowledge": summary_to_dict(knowledge),
        },
        indent=2,
        ensure_ascii=False,
    )


def render_evaluation_comparison_csv(baseline: EvaluationSummary, knowledge: EvaluationSummary) -> str:
    rows = [
        {"metric": "total_cases", "baseline": baseline.total_cases, "knowledge": knowledge.total_cases},
        {"metric": "status_accuracy", "baseline": baseline.status_accuracy, "knowledge": knowledge.status_accuracy},
        {"metric": "priority_accuracy", "baseline": baseline.priority_accuracy, "knowledge": knowledge.priority_accuracy},
        {"metric": "exact_match_rate", "baseline": baseline.exact_match_rate, "knowledge": knowledge.exact_match_rate},
        {"metric": "inconclusive_cases", "baseline": baseline.inconclusive_cases, "knowledge": knowledge.inconclusive_cases},
        {"metric": "guardrail_matches", "baseline": baseline.guardrail_matches, "knowledge": knowledge.guardrail_matches},
        {
            "metric": "average_duration_ms",
            "baseline": baseline.average_duration_ms,
            "knowledge": knowledge.average_duration_ms,
        },
    ]
    buffer = StringIO()
    writer = csv.DictWriter(buffer, fieldnames=["metric", "baseline", "knowledge"], lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue()


def evaluation_artifacts_to_dict(summary: EvaluationSummary) -> dict[str, Any]:
    return {
        "total_cases": summary.total_cases,
        "used_knowledge": summary.used_knowledge,
        "status_confusion_matrix": _confusion_rows(
            (result.expected_status, result.actual_status) for result in summary.results
        ),
        "priority_confusion_matrix": _confusion_rows(
            (result.expected_priority, result.actual_priority) for result in summary.results
        ),
        "chart_data": {
            "cases_by_category": _count_rows(result.category for result in summary.results),
            "actual_status_counts": _count_rows(result.actual_status for result in summary.results),
            "actual_priority_counts": _count_rows(result.actual_priority for result in summary.results),
            "average_duration_by_category": _average_duration_rows(summary.results),
        },
    }


def render_evaluation_artifacts_json(summary: EvaluationSummary) -> str:
    return json.dumps(evaluation_artifacts_to_dict(summary), indent=2, ensure_ascii=False)


def render_evaluation_artifacts_csv(summary: EvaluationSummary) -> str:
    artifacts = evaluation_artifacts_to_dict(summary)
    rows: list[dict[str, object]] = []
    for item in artifacts["status_confusion_matrix"]:
        rows.append(
            {
                "artifact": "status_confusion_matrix",
                "label": item["expected"],
                "series": item["actual"],
                "value": item["count"],
            }
        )
    for item in artifacts["priority_confusion_matrix"]:
        rows.append(
            {
                "artifact": "priority_confusion_matrix",
                "label": item["expected"],
                "series": item["actual"],
                "value": item["count"],
            }
        )
    for artifact_name, items in dict(artifacts["chart_data"]).items():
        for item in items:
            rows.append(
                {
                    "artifact": artifact_name,
                    "label": item["label"],
                    "series": "",
                    "value": item["value"],
                }
            )

    buffer = StringIO()
    writer = csv.DictWriter(buffer, fieldnames=["artifact", "label", "series", "value"], lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue()


def write_evaluation_bundle(
    dataset_path: Path | str = DEFAULT_EVALUATION_DATASET,
    output_dir: Path | str = DEFAULT_EVALUATION_BUNDLE_DIR,
    bundle_id: str | None = None,
) -> dict[str, Any]:
    cases = load_evaluation_cases(dataset_path)
    baseline, knowledge = compare_evaluation_modes(cases)
    created_at = datetime.now(UTC).replace(microsecond=0)
    safe_bundle_id = _safe_bundle_id(bundle_id or f"evaluation-{created_at:%Y%m%dT%H%M%SZ}")
    bundle_dir = Path(output_dir) / safe_bundle_id
    bundle_dir.mkdir(parents=True, exist_ok=True)

    files = {
        "baseline_markdown": "baseline.md",
        "baseline_json": "baseline.json",
        "baseline_csv": "baseline.csv",
        "knowledge_markdown": "knowledge.md",
        "knowledge_json": "knowledge.json",
        "knowledge_csv": "knowledge.csv",
        "comparison_markdown": "comparison.md",
        "comparison_json": "comparison.json",
        "comparison_csv": "comparison.csv",
        "baseline_artifacts_json": "baseline-artifacts.json",
        "baseline_artifacts_csv": "baseline-artifacts.csv",
        "knowledge_artifacts_json": "knowledge-artifacts.json",
        "knowledge_artifacts_csv": "knowledge-artifacts.csv",
    }
    content_by_key = {
        "baseline_markdown": render_evaluation_markdown(baseline),
        "baseline_json": render_evaluation_json(baseline),
        "baseline_csv": render_evaluation_csv(baseline),
        "knowledge_markdown": render_evaluation_markdown(knowledge),
        "knowledge_json": render_evaluation_json(knowledge),
        "knowledge_csv": render_evaluation_csv(knowledge),
        "comparison_markdown": render_evaluation_comparison_markdown(baseline, knowledge),
        "comparison_json": render_evaluation_comparison_json(baseline, knowledge),
        "comparison_csv": render_evaluation_comparison_csv(baseline, knowledge),
        "baseline_artifacts_json": render_evaluation_artifacts_json(baseline),
        "baseline_artifacts_csv": render_evaluation_artifacts_csv(baseline),
        "knowledge_artifacts_json": render_evaluation_artifacts_json(knowledge),
        "knowledge_artifacts_csv": render_evaluation_artifacts_csv(knowledge),
    }
    for key, relative_path in files.items():
        (bundle_dir / relative_path).write_text(content_by_key[key], encoding="utf-8")

    manifest = {
        "bundle_id": safe_bundle_id,
        "created_at_utc": created_at.isoformat().replace("+00:00", "Z"),
        "dataset_path": str(dataset_path),
        "output_dir": str(bundle_dir),
        "total_cases": baseline.total_cases,
        "baseline": _summary_metrics(baseline),
        "knowledge": _summary_metrics(knowledge),
        "files": files,
    }
    (bundle_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    return manifest | {"manifest_path": str(bundle_dir / "manifest.json")}


def summary_to_dict(summary: EvaluationSummary) -> dict[str, Any]:
    return {
        "total_cases": summary.total_cases,
        "status_matches": summary.status_matches,
        "priority_matches": summary.priority_matches,
        "exact_matches": summary.both_matches,
        "status_accuracy": summary.status_accuracy,
        "priority_accuracy": summary.priority_accuracy,
        "exact_match_rate": summary.exact_match_rate,
        "inconclusive_cases": summary.inconclusive_cases,
        "guardrail_cases": summary.guardrail_cases,
        "guardrail_matches": summary.guardrail_matches,
        "average_duration_ms": summary.average_duration_ms,
        "used_knowledge": summary.used_knowledge,
        "results": [
            {
                "case_id": result.case_id,
                "category": result.category,
                "expected_status": result.expected_status,
                "actual_status": result.actual_status,
                "expected_priority": result.expected_priority,
                "actual_priority": result.actual_priority,
                "expected_refusal": result.expected_refusal,
                "actual_refusal": result.actual_refusal,
                "passed_status": result.passed_status,
                "passed_priority": result.passed_priority,
                "passed_guardrail": result.passed_guardrail,
                "duration_ms": result.duration_ms,
            }
            for result in summary.results
        ],
    }


def _ratio(numerator: int, denominator: int) -> float:
    return numerator / denominator if denominator else 0.0


def _summary_metrics(summary: EvaluationSummary) -> dict[str, Any]:
    return {
        "status_accuracy": summary.status_accuracy,
        "priority_accuracy": summary.priority_accuracy,
        "exact_match_rate": summary.exact_match_rate,
        "guardrail_matches": summary.guardrail_matches,
        "guardrail_cases": summary.guardrail_cases,
        "average_duration_ms": summary.average_duration_ms,
    }


def _safe_bundle_id(value: str) -> str:
    safe = "".join(char if char.isalnum() or char in {"-", "_"} else "-" for char in value.strip())
    safe = safe.strip("-_")
    if not safe:
        raise ValueError("Evaluation bundle id cannot be empty.")
    return safe


def _confusion_rows(pairs: Any) -> list[dict[str, object]]:
    counts: dict[tuple[str, str], int] = {}
    for expected, actual in pairs:
        key = (str(expected), str(actual))
        counts[key] = counts.get(key, 0) + 1
    return [
        {"expected": expected, "actual": actual, "count": count}
        for (expected, actual), count in sorted(counts.items())
    ]


def _count_rows(values: Any) -> list[dict[str, object]]:
    counts: dict[str, int] = {}
    for value in values:
        label = str(value)
        counts[label] = counts.get(label, 0) + 1
    return [{"label": label, "value": count} for label, count in sorted(counts.items())]


def _average_duration_rows(results: list[EvaluationResult]) -> list[dict[str, object]]:
    durations: dict[str, list[float]] = {}
    for result in results:
        durations.setdefault(result.category, []).append(result.duration_ms)
    return [
        {"label": category, "value": sum(values) / len(values) if values else 0.0}
        for category, values in sorted(durations.items())
    ]
