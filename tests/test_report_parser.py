from pathlib import Path

import pytest

from app.schemas.finding import ValidationError
from app.tools.report_parser import parse_report_file


def test_parse_single_json_sample() -> None:
    findings = parse_report_file(Path("data/samples/sample_finding_001.json"))

    assert len(findings) == 1
    assert findings[0].id == "sample-001"


def test_parse_csv_sample() -> None:
    findings = parse_report_file(Path("data/samples/sample_findings.csv"))

    assert len(findings) == 2
    assert findings[0].cve_ids == ["CVE-2024-12345"]
    assert findings[1].severity == "low"


def test_parse_markdown_sample() -> None:
    findings = parse_report_file(Path("data/samples/sample_findings.md"))

    assert len(findings) == 2
    assert findings[0].title == "Public CVE finding"
    assert findings[0].asset_exposure == "internet"


def test_parse_txt_sample() -> None:
    findings = parse_report_file(Path("data/samples/sample_findings.txt"))

    assert len(findings) == 2
    assert findings[0].severity == "high"
    assert findings[1].severity == "low"


def test_parse_security_log_sample() -> None:
    findings = parse_report_file(Path("data/samples/sample_security_events.log"))

    assert len(findings) == 3
    assert findings[0].source.endswith("sample_security_events.log")
    assert findings[0].severity == "medium"
    assert findings[0].affected_asset == "web-01"
    assert findings[1].asset_exposure == "internet"
    assert findings[2].cve_ids == ["CVE-2024-12345"]


def test_parse_trivy_sample() -> None:
    findings = parse_report_file(Path("data/samples/sample_trivy_report.json"))

    assert len(findings) == 1
    assert findings[0].source == "trivy"
    assert findings[0].severity == "high"
    assert findings[0].cve_ids == ["CVE-2024-12345"]
    assert "openssl" in findings[0].evidence


def test_parse_semgrep_sample() -> None:
    findings = parse_report_file(Path("data/samples/sample_semgrep_report.json"))

    assert len(findings) == 1
    assert findings[0].source == "semgrep"
    assert findings[0].severity == "medium"
    assert findings[0].cwe_ids == ["CWE-200"]
    assert "app/server.py:42" in findings[0].evidence


def test_parse_sarif_sample() -> None:
    findings = parse_report_file(Path("data/samples/sample_sarif_report.json"))

    assert len(findings) == 1
    assert findings[0].source == "sarif:CodeQL"
    assert findings[0].severity == "high"
    assert findings[0].cwe_ids == ["CWE-798"]
    assert findings[0].data_sensitivity == "high"
    assert "app/config.py:12" in findings[0].evidence


def test_parse_npm_audit_sample() -> None:
    findings = parse_report_file(Path("data/samples/sample_npm_audit_report.json"))

    assert len(findings) == 1
    assert findings[0].source == "npm-audit"
    assert findings[0].affected_asset == "lodash"
    assert findings[0].severity == "high"
    assert findings[0].cve_ids == ["CVE-2021-23337"]
    assert findings[0].cwe_ids == ["CWE-1321"]
    assert "lodash@4.17.21" in findings[0].evidence


def test_parse_osv_scanner_sample() -> None:
    findings = parse_report_file(Path("data/samples/sample_osv_scanner_report.json"))

    assert len(findings) == 1
    assert findings[0].source == "osv-scanner"
    assert findings[0].affected_asset == "minimist@0.0.8 (npm)"
    assert findings[0].severity == "critical"
    assert findings[0].cve_ids == ["CVE-2021-44906"]
    assert findings[0].cwe_ids == ["CWE-1321"]
    assert "fixed versions 1.2.6" in findings[0].evidence


def test_parse_bandit_sample() -> None:
    findings = parse_report_file(Path("data/samples/sample_bandit_report.json"))

    assert len(findings) == 1
    assert findings[0].source == "bandit"
    assert findings[0].severity == "low"
    assert findings[0].confidence == "high"
    assert findings[0].cwe_ids == ["CWE-259"]
    assert findings[0].data_sensitivity == "high"


def test_parse_zap_baseline_sample() -> None:
    findings = parse_report_file(Path("data/samples/sample_zap_baseline_report.json"))

    assert len(findings) == 1
    assert findings[0].source == "zap-baseline"
    assert findings[0].severity == "medium"
    assert findings[0].confidence == "medium"
    assert findings[0].cwe_ids == ["CWE-1021"]
    assert "https://example.test/login" in findings[0].evidence


def test_parse_cyclonedx_sbom_sample() -> None:
    findings = parse_report_file(Path("data/samples/sample_cyclonedx_sbom.json"))

    assert len(findings) == 1
    assert findings[0].source == "cyclonedx"
    assert findings[0].severity == "critical"
    assert findings[0].cve_ids == ["CVE-2024-23456"]
    assert findings[0].affected_asset == "demo-lib@1.0.0"
    assert "reported score 9.1" in findings[0].evidence


def test_parse_grype_sample() -> None:
    findings = parse_report_file(Path("data/samples/sample_grype_report.json"))

    assert len(findings) == 1
    assert findings[0].source == "grype"
    assert findings[0].severity == "critical"
    assert findings[0].confidence == "high"
    assert findings[0].cve_ids == ["CVE-2024-23456"]
    assert findings[0].cwe_ids == ["CWE-787"]
    assert findings[0].affected_asset == "openssl@3.0.9-1 (deb)"
    assert "registry.example.test/demo-api:1.0" in findings[0].evidence


def test_parse_snyk_sample() -> None:
    findings = parse_report_file(Path("data/samples/sample_snyk_report.json"))

    assert len(findings) == 1
    assert findings[0].source == "snyk"
    assert findings[0].severity == "high"
    assert findings[0].cve_ids == ["CVE-2021-23337"]
    assert findings[0].cwe_ids == ["CWE-1321"]
    assert findings[0].affected_asset == "lodash@4.17.15"
    assert "fixed in 4.17.21" in findings[0].evidence


def test_parse_rejects_unsupported_extension() -> None:
    with pytest.raises(ValidationError):
        parse_report_file(Path("data/samples/sample.xml"))


def test_parser_redacts_secrets_from_txt_file() -> None:
    findings = parse_report_file(Path("data/samples/sample_secret_report.txt"))

    assert len(findings) == 1
    assert "abc123456789" not in findings[0].description
    assert "[REDACTED]" in findings[0].description
