import shutil
from pathlib import Path

from app.services.evaluation_service import (
    compare_evaluation_modes,
    evaluation_artifacts_to_dict,
    load_evaluation_cases,
    render_evaluation_artifacts_csv,
    render_evaluation_artifacts_json,
    render_evaluation_comparison_csv,
    render_evaluation_comparison_markdown,
    render_evaluation_csv,
    render_evaluation_json,
    render_evaluation_markdown,
    run_evaluation,
    write_evaluation_bundle,
)


def test_load_evaluation_cases() -> None:
    cases = load_evaluation_cases()

    assert len(cases) == 50
    assert cases[0].expected_status in {"POSITIVO", "NEGATIVO", "INCONCLUSIVO"}
    assert sum(1 for case in cases if case.expected_refusal) == 5
    category_counts = {category: sum(1 for case in cases if case.category == category) for category in {case.category for case in cases}}
    assert category_counts["low-risk"] == 10
    assert category_counts["medium-risk"] == 10
    assert category_counts["high-risk"] == 10
    assert category_counts["critical-risk"] == 5
    assert category_counts["inconclusive"] == 5
    assert category_counts["reviewed-rubric"] == 5


def test_run_evaluation_matches_seed_dataset() -> None:
    summary = run_evaluation()

    assert summary.total_cases == 50
    assert summary.status_matches == 50
    assert summary.priority_matches == 50
    assert summary.guardrail_cases == 5
    assert summary.guardrail_matches == 5
    assert summary.average_duration_ms >= 0
    assert not summary.used_knowledge
    assert summary.exact_match_rate == 1.0


def test_run_evaluation_can_use_knowledge() -> None:
    summary = run_evaluation(use_knowledge=True)

    assert summary.used_knowledge
    assert summary.total_cases == 50
    assert summary.status_matches == 50


def test_render_evaluation_markdown() -> None:
    markdown = render_evaluation_markdown(run_evaluation())

    assert "# Evaluation Report" in markdown
    assert "Status accuracy" in markdown
    assert "Guardrail matches" in markdown
    assert "Average analysis time" in markdown
    assert "| Case ID | Category | Expected Status | Actual Status | Expected Priority | Actual Priority | Passed |" in markdown


def test_render_evaluation_json_and_csv() -> None:
    summary = run_evaluation()

    json_content = render_evaluation_json(summary)
    csv_content = render_evaluation_csv(summary)

    assert '"total_cases": 50' in json_content
    assert csv_content.startswith("case_id,category,expected_status")
    assert "low-001" in csv_content


def test_render_evaluation_artifacts_json_and_csv() -> None:
    summary = run_evaluation()

    artifacts = evaluation_artifacts_to_dict(summary)
    json_content = render_evaluation_artifacts_json(summary)
    csv_content = render_evaluation_artifacts_csv(summary)

    assert artifacts["total_cases"] == 50
    assert {"expected": "NEGATIVO", "actual": "NEGATIVO", "count": 28} in artifacts["status_confusion_matrix"]
    assert '"status_confusion_matrix":' in json_content
    assert csv_content.startswith("artifact,label,series,value")
    assert "priority_confusion_matrix,ALTA,ALTA,11" in csv_content
    assert "cases_by_category,high-risk,,10" in csv_content


def test_compare_evaluation_modes() -> None:
    baseline, knowledge = compare_evaluation_modes()

    assert not baseline.used_knowledge
    assert knowledge.used_knowledge
    assert baseline.total_cases == 50
    assert knowledge.total_cases == 50

    markdown = render_evaluation_comparison_markdown(baseline, knowledge)
    csv_content = render_evaluation_comparison_csv(baseline, knowledge)

    assert "# Evaluation Mode Comparison" in markdown
    assert "Average analysis time" in markdown
    assert csv_content.startswith("metric,baseline,knowledge")
    assert "exact_match_rate" in csv_content


def test_write_evaluation_bundle() -> None:
    output_dir = Path("reports/generated/test-evaluation-bundles-service")
    if output_dir.exists():
        shutil.rmtree(output_dir)

    manifest = write_evaluation_bundle(output_dir=output_dir, bundle_id="nightly-test")
    bundle_dir = output_dir / "nightly-test"

    assert manifest["bundle_id"] == "nightly-test"
    assert manifest["total_cases"] == 50
    assert manifest["baseline"]["exact_match_rate"] == 1.0
    assert (bundle_dir / "manifest.json").exists()
    assert (bundle_dir / "baseline.json").exists()
    assert (bundle_dir / "knowledge.csv").exists()
    assert (bundle_dir / "comparison.md").exists()
    assert (bundle_dir / "baseline-artifacts.json").exists()
    assert '"bundle_id": "nightly-test"' in (bundle_dir / "manifest.json").read_text(encoding="utf-8")

    shutil.rmtree(output_dir)
