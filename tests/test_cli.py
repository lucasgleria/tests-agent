import shutil
from pathlib import Path

from app.interfaces.cli import main


def test_cli_analyze_text_no_save(capsys) -> None:
    exit_code = main(["analyze-text", "Internal low severity configuration note.", "--no-save"])

    captured = capsys.readouterr()

    assert exit_code == 0
    assert "# Security Analysis Report" in captured.out
    assert "Status:" in captured.out


def test_cli_analyze_csv_file_no_save(capsys) -> None:
    exit_code = main(["analyze-file", "data/samples/sample_findings.csv", "--no-save"])

    captured = capsys.readouterr()

    assert exit_code == 0
    assert "## 3. Findings Table" in captured.out
    assert "Total findings: 2" in captured.out


def test_cli_analyze_cve_no_save(capsys) -> None:
    exit_code = main(["analyze-cve", "CVE-2024-12345", "--no-save"])

    captured = capsys.readouterr()

    assert exit_code == 0
    assert "CVE-2024-12345 vulnerability review" in captured.out
    assert "**Status:** NEGATIVO" in captured.out
    assert "https://nvd.nist.gov/vuln/detail/CVE-2024-12345" in captured.out
    assert "EPSS source: offline-mock; score=0.4200; percentile=0.91." in captured.out


def test_cli_analyze_unknown_cve_no_save(capsys) -> None:
    exit_code = main(["analyze-cve", "CVE-2099-99999", "--no-save"])

    captured = capsys.readouterr()

    assert exit_code == 0
    assert "**Status:** INCONCLUSIVO" in captured.out


def test_cli_analyze_text_with_knowledge_no_save(capsys) -> None:
    exit_code = main(
        [
            "analyze-text",
            "High confidence CVE-2024-12345 on internet-facing outdated service.",
            "--knowledge",
            "--no-save",
        ]
    )

    captured = capsys.readouterr()

    assert exit_code == 0
    assert "knowledge_docs" in captured.out
    assert "Review local knowledge guidance" in captured.out


def test_cli_analyze_text_multi_agent_no_save(capsys) -> None:
    exit_code = main(
        [
            "analyze-text",
            "High confidence CVE-2024-12345 on internet-facing outdated service.",
            "--multi-agent",
            "--no-save",
        ]
    )

    captured = capsys.readouterr()

    assert exit_code == 0
    assert "Guardrail Agent accepted" in captured.out
    assert "Triage Agent assigned" in captured.out


def test_cli_analyze_text_llm_requires_configuration(capsys, monkeypatch) -> None:
    monkeypatch.delenv("CYBER_AGENT_MODEL", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    exit_code = main(["analyze-text", "Internal low severity note.", "--llm", "--no-save"])

    captured = capsys.readouterr()

    assert exit_code == 1
    assert "LLM analysis requires CYBER_AGENT_MODEL" in captured.err


def test_cli_show_history(capsys) -> None:
    exit_code = main(["show-history", "--limit", "1"])

    captured = capsys.readouterr()

    assert exit_code == 0
    assert "# Analysis History" in captured.out or "No analysis history found." in captured.out


def test_cli_show_history_accepts_filters(capsys) -> None:
    exit_code = main(
        [
            "show-history",
            "--limit",
            "1",
            "--status",
            "NEGATIVO",
            "--priority",
            "ALTA",
            "--min-risk-score",
            "8",
        ]
    )

    captured = capsys.readouterr()

    assert exit_code == 0
    assert "# Analysis History" in captured.out or "No analysis history found." in captured.out


def test_cli_history_summary_json(capsys) -> None:
    exit_code = main(["history-summary", "--format", "json"])

    captured = capsys.readouterr()

    assert exit_code == 0
    assert '"summary":' in captured.out
    assert '"total_analyses":' in captured.out


def test_cli_export_history_json(capsys) -> None:
    exit_code = main(["export-history", "--limit", "1", "--format", "json"])

    captured = capsys.readouterr()

    assert exit_code == 0
    assert '"history":' in captured.out


def test_cli_review_queue(capsys) -> None:
    exit_code = main(["review-queue", "--limit", "1"])

    captured = capsys.readouterr()

    assert exit_code == 0
    assert "# Analysis History" in captured.out or "No analyses are pending human review." in captured.out


def test_cli_export_reviews_json(capsys) -> None:
    exit_code = main(["export-reviews", "--limit", "1", "--format", "json"])

    captured = capsys.readouterr()

    assert exit_code == 0
    assert '"reviews":' in captured.out


def test_cli_show_reviews_accepts_decision_filter(capsys) -> None:
    exit_code = main(["show-reviews", "--limit", "1", "--decision", "approved"])

    captured = capsys.readouterr()

    assert exit_code == 0
    assert "# Human Review Records" in captured.out or "No review records found." in captured.out


def test_cli_generate_report_json(capsys) -> None:
    exit_code = main(["generate-report", "data/samples/sample_findings.csv", "--format", "json"])

    captured = capsys.readouterr()

    assert exit_code == 0
    assert "Generated json report:" in captured.out


def test_cli_generate_report_pdf(capsys) -> None:
    exit_code = main(["generate-report", "data/samples/sample_findings.csv", "--format", "pdf"])

    captured = capsys.readouterr()

    assert exit_code == 0
    assert "Generated pdf report:" in captured.out


def test_cli_prune_history(capsys) -> None:
    exit_code = main(["prune-history", "--days", "3650"])

    captured = capsys.readouterr()

    assert exit_code == 0
    assert "history record(s)" in captured.out


def test_cli_evaluate_markdown(capsys) -> None:
    exit_code = main(["evaluate"])

    captured = capsys.readouterr()

    assert exit_code == 0
    assert "# Evaluation Report" in captured.out
    assert "Total cases: 50" in captured.out
    assert "Guardrail matches: 5" in captured.out


def test_cli_evaluate_json(capsys) -> None:
    exit_code = main(["evaluate", "--format", "json"])

    captured = capsys.readouterr()

    assert exit_code == 0
    assert '"total_cases": 50' in captured.out
    assert '"guardrail_matches": 5' in captured.out
    assert '"average_duration_ms":' in captured.out


def test_cli_evaluate_with_knowledge(capsys) -> None:
    exit_code = main(["evaluate", "--knowledge", "--format", "json"])

    captured = capsys.readouterr()

    assert exit_code == 0
    assert '"used_knowledge": true' in captured.out


def test_cli_evaluate_writes_csv_output(capsys) -> None:
    output_path = Path("reports/generated/test-evaluation-export.csv")
    if output_path.exists():
        output_path.unlink()

    exit_code = main(["evaluate", "--format", "csv", "--output", str(output_path)])

    captured = capsys.readouterr()

    assert exit_code == 0
    assert "Exported evaluation" in captured.out
    assert output_path.read_text(encoding="utf-8").startswith("case_id,category,expected_status")

    output_path.unlink()


def test_cli_compare_evaluation(capsys) -> None:
    exit_code = main(["compare-evaluation"])

    captured = capsys.readouterr()

    assert exit_code == 0
    assert "# Evaluation Mode Comparison" in captured.out
    assert "Knowledge" in captured.out


def test_cli_compare_evaluation_json(capsys) -> None:
    exit_code = main(["compare-evaluation", "--format", "json"])

    captured = capsys.readouterr()

    assert exit_code == 0
    assert '"baseline"' in captured.out
    assert '"knowledge"' in captured.out


def test_cli_compare_evaluation_writes_csv_output(capsys) -> None:
    output_path = Path("reports/generated/test-evaluation-comparison.csv")
    if output_path.exists():
        output_path.unlink()

    exit_code = main(["compare-evaluation", "--format", "csv", "--output", str(output_path)])

    captured = capsys.readouterr()

    assert exit_code == 0
    assert "Exported evaluation comparison" in captured.out
    assert output_path.read_text(encoding="utf-8").startswith("metric,baseline,knowledge")

    output_path.unlink()


def test_cli_evaluation_artifacts_writes_json_output(capsys) -> None:
    output_path = Path("reports/generated/test-evaluation-artifacts.json")
    if output_path.exists():
        output_path.unlink()

    exit_code = main(["evaluation-artifacts", "--format", "json", "--output", str(output_path)])

    captured = capsys.readouterr()

    assert exit_code == 0
    assert "Exported evaluation artifacts" in captured.out
    content = output_path.read_text(encoding="utf-8")
    assert '"status_confusion_matrix":' in content
    assert '"chart_data":' in content

    output_path.unlink()


def test_cli_evaluation_bundle_writes_evidence_files(capsys) -> None:
    output_dir = Path("reports/generated/test-evaluation-bundles")
    if output_dir.exists():
        shutil.rmtree(output_dir)

    exit_code = main(
        [
            "evaluation-bundle",
            "--output-dir",
            str(output_dir),
            "--bundle-id",
            "scheduled-test",
        ]
    )

    captured = capsys.readouterr()
    bundle_dir = output_dir / "scheduled-test"

    assert exit_code == 0
    assert "Created evaluation bundle:" in captured.out
    assert "baseline_json: baseline.json" in captured.out
    assert (bundle_dir / "manifest.json").exists()
    assert (bundle_dir / "baseline.csv").exists()
    assert (bundle_dir / "knowledge-artifacts.csv").exists()

    shutil.rmtree(output_dir)


def test_cli_redacts_secret_in_report(capsys) -> None:
    exit_code = main(["analyze-text", "Found api_key=abc123456789 in logs", "--no-save"])

    captured = capsys.readouterr()

    assert exit_code == 0
    assert "abc123456789" not in captured.out
    assert "api_key=[REDACTED]" in captured.out
    assert "**Status:** NEGATIVO" in captured.out


def test_cli_refresh_and_search_knowledge_index(capsys) -> None:
    from pathlib import Path

    index_path = Path("data/cache/test_knowledge_index.json")
    if index_path.exists():
        index_path.unlink()

    refresh_exit = main(["refresh-knowledge-index", "--index-path", str(index_path)])
    refresh_output = capsys.readouterr()

    assert refresh_exit == 0
    assert "Knowledge index refreshed:" in refresh_output.out
    assert index_path.exists()

    search_exit = main(["search-knowledge", "CVE EPSS probability", "--index-path", str(index_path)])
    search_output = capsys.readouterr()

    assert search_exit == 0
    assert "# Knowledge Search Results" in search_output.out
    assert "cve-epss.md" in search_output.out

    index_path.unlink()


def test_cli_search_knowledge_supports_simple_backend(capsys) -> None:
    exit_code = main(["search-knowledge", "CVE EPSS probability", "--backend", "simple"])

    captured = capsys.readouterr()

    assert exit_code == 0
    assert "# Knowledge Search Results" in captured.out
    assert "knowledge_docs" in captured.out
