from __future__ import annotations

import csv
import json
import re
from pathlib import Path
from typing import Any

from app.schemas.finding import Finding, ValidationError

SUPPORTED_EXTENSIONS = {".json", ".csv", ".md", ".markdown", ".txt", ".log"}


def parse_report_file(path: Path | str) -> list[Finding]:
    report_path = Path(path)
    extension = report_path.suffix.lower()
    if extension not in SUPPORTED_EXTENSIONS:
        raise ValidationError(
            f"Unsupported file type '{extension}'. Supported types: {', '.join(sorted(SUPPORTED_EXTENSIONS))}."
        )

    text = report_path.read_text(encoding="utf-8")
    if extension == ".json":
        return parse_json_report(text)
    if extension == ".csv":
        return parse_csv_report(text)
    if extension in {".md", ".markdown"}:
        return parse_markdown_report(text, source=str(report_path))
    if extension == ".log":
        return parse_log_report(text, source=str(report_path))
    return parse_txt_report(text, source=str(report_path))


def parse_json_report(text: str) -> list[Finding]:
    data = json.loads(text)
    scanner_findings = _parse_known_scanner_json(data)
    if scanner_findings:
        return scanner_findings
    if isinstance(data, list):
        return [Finding.from_dict(item) for item in data]
    if isinstance(data, dict) and isinstance(data.get("findings"), list):
        return [Finding.from_dict(item) for item in data["findings"]]
    if isinstance(data, dict):
        return [Finding.from_dict(data)]
    raise ValidationError("JSON report must be an object, a list, or an object with a findings list.")


def _parse_known_scanner_json(data: Any) -> list[Finding]:
    if not isinstance(data, dict):
        return []
    if _looks_like_trivy(data):
        return _parse_trivy_report(data)
    if _looks_like_sarif(data):
        return _parse_sarif_report(data)
    if _looks_like_npm_audit(data):
        return _parse_npm_audit_report(data)
    if _looks_like_osv_scanner(data):
        return _parse_osv_scanner_report(data)
    if _looks_like_semgrep(data):
        return _parse_semgrep_report(data)
    if _looks_like_bandit(data):
        return _parse_bandit_report(data)
    if _looks_like_zap_baseline(data):
        return _parse_zap_baseline_report(data)
    if _looks_like_cyclonedx(data):
        return _parse_cyclonedx_report(data)
    if _looks_like_grype(data):
        return _parse_grype_report(data)
    if _looks_like_snyk(data):
        return _parse_snyk_report(data)
    return []


def _looks_like_grype(data: dict[str, Any]) -> bool:
    return isinstance(data.get("matches"), list) and any(
        isinstance(match, dict) and isinstance(match.get("vulnerability"), dict)
        for match in data["matches"]
    )


def _parse_grype_report(data: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    source_target = _grype_source_target(data)
    for index, match in enumerate(data.get("matches", []), start=1):
        if not isinstance(match, dict):
            continue
        vulnerability = match.get("vulnerability") if isinstance(match.get("vulnerability"), dict) else {}
        artifact = match.get("artifact") if isinstance(match.get("artifact"), dict) else {}
        vuln_id = str(vulnerability.get("id") or f"grype-vulnerability-{index}")
        artifact_name = str(artifact.get("name") or "unknown")
        artifact_version = str(artifact.get("version") or "unknown")
        artifact_type = str(artifact.get("type") or "unknown")
        affected_asset = f"{artifact_name}@{artifact_version} ({artifact_type})"
        description = str(vulnerability.get("description") or vulnerability.get("summary") or vuln_id)
        fixed_versions = vulnerability.get("fix", {}).get("versions") if isinstance(vulnerability.get("fix"), dict) else None
        fixed_text = ", ".join(str(version) for version in fixed_versions) if isinstance(fixed_versions, list) else "unknown"
        combined_text = f"{vuln_id} {description} {json.dumps(vulnerability, ensure_ascii=False)}"
        findings.append(
            Finding.from_dict(
                {
                    "id": f"grype-{index}",
                    "title": vuln_id,
                    "description": description,
                    "source": "grype",
                    "affected_asset": affected_asset,
                    "asset_exposure": "unknown",
                    "severity": _grype_severity(vulnerability),
                    "confidence": "high",
                    "cve_ids": _extract_cve_ids_from_text(combined_text),
                    "cwe_ids": _extract_cwe_ids_from_text_blob(combined_text),
                    "evidence": (
                        f"Artifact {affected_asset}; target {source_target}; "
                        f"namespace {vulnerability.get('namespace') or 'unknown'}; fixed versions {fixed_text}."
                    ),
                    "business_criticality": "unknown",
                    "data_sensitivity": _infer_sensitivity_from_text(combined_text),
                }
            )
        )
    if not findings:
        raise ValidationError("Grype report did not contain vulnerabilities to analyze.")
    return findings


def _looks_like_snyk(data: dict[str, Any]) -> bool:
    vulnerabilities = data.get("vulnerabilities")
    return isinstance(vulnerabilities, list) and any(
        isinstance(vulnerability, dict) and (
            "packageName" in vulnerability
            or "identifiers" in vulnerability
            or str(vulnerability.get("id") or "").startswith("SNYK-")
        )
        for vulnerability in vulnerabilities
    )


def _parse_snyk_report(data: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    project_name = str(data.get("projectName") or data.get("displayTargetFile") or data.get("path") or "snyk-project")
    for index, vulnerability in enumerate(data.get("vulnerabilities", []), start=1):
        if not isinstance(vulnerability, dict):
            continue
        vuln_id = str(vulnerability.get("id") or f"snyk-vulnerability-{index}")
        title = str(vulnerability.get("title") or vulnerability.get("name") or vuln_id)
        package_name = str(vulnerability.get("packageName") or vulnerability.get("name") or "unknown")
        version = _snyk_version(vulnerability)
        affected_asset = f"{package_name}@{version}" if version != "unknown" else package_name
        description = str(vulnerability.get("description") or vulnerability.get("overview") or title)
        combined_text = f"{vuln_id} {title} {description} {json.dumps(vulnerability, ensure_ascii=False)}"
        findings.append(
            Finding.from_dict(
                {
                    "id": f"snyk-{index}",
                    "title": title,
                    "description": description,
                    "source": "snyk",
                    "affected_asset": affected_asset,
                    "asset_exposure": "unknown",
                    "severity": _snyk_severity(vulnerability),
                    "confidence": "medium",
                    "cve_ids": _snyk_cve_ids(vulnerability, combined_text),
                    "cwe_ids": _snyk_cwe_ids(vulnerability, combined_text),
                    "evidence": _snyk_evidence(vulnerability, affected_asset, project_name),
                    "business_criticality": "unknown",
                    "data_sensitivity": _infer_sensitivity_from_text(combined_text),
                }
            )
        )
    if not findings:
        raise ValidationError("Snyk report did not contain vulnerabilities to analyze.")
    return findings


def _looks_like_osv_scanner(data: dict[str, Any]) -> bool:
    return isinstance(data.get("results"), list) and any(
        isinstance(result, dict) and isinstance(result.get("packages"), list)
        for result in data["results"]
    )


def _parse_osv_scanner_report(data: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    for result_index, result in enumerate(data.get("results", []), start=1):
        if not isinstance(result, dict):
            continue
        source = str(result.get("source") or result.get("path") or "osv-scanner")
        for package_index, package in enumerate(result.get("packages") or [], start=1):
            if not isinstance(package, dict):
                continue
            package_info = package.get("package") if isinstance(package.get("package"), dict) else {}
            package_name = str(package_info.get("name") or package.get("name") or "unknown")
            ecosystem = str(package_info.get("ecosystem") or package.get("ecosystem") or "unknown")
            version = str(package_info.get("version") or package.get("version") or "unknown")
            affected_asset = f"{package_name}@{version} ({ecosystem})"
            for vulnerability_index, vulnerability in enumerate(package.get("vulnerabilities") or [], start=1):
                if not isinstance(vulnerability, dict):
                    continue
                vuln_id = str(vulnerability.get("id") or f"osv-vulnerability-{vulnerability_index}")
                aliases = [str(alias) for alias in vulnerability.get("aliases") or [] if alias]
                summary = str(vulnerability.get("summary") or vulnerability.get("details") or vuln_id)
                combined_text = " ".join([vuln_id, summary, *aliases])
                findings.append(
                    Finding.from_dict(
                        {
                            "id": f"osv-{result_index}-{package_index}-{vulnerability_index}",
                            "title": vuln_id,
                            "description": summary,
                            "source": "osv-scanner",
                            "affected_asset": affected_asset,
                            "asset_exposure": "unknown",
                            "severity": _osv_severity(vulnerability),
                            "confidence": "medium",
                            "cve_ids": _extract_cve_ids_from_text(combined_text),
                            "cwe_ids": _extract_cwe_ids_from_text_blob(combined_text),
                            "evidence": _osv_evidence(vulnerability, affected_asset, source, aliases),
                            "business_criticality": "unknown",
                            "data_sensitivity": _infer_sensitivity_from_text(combined_text),
                        }
                    )
                )
    if not findings:
        raise ValidationError("OSV Scanner report did not contain vulnerabilities to analyze.")
    return findings


def _looks_like_npm_audit(data: dict[str, Any]) -> bool:
    vulnerabilities = data.get("vulnerabilities")
    return isinstance(vulnerabilities, dict) and (
        isinstance(data.get("auditReportVersion"), int)
        or isinstance(data.get("metadata"), dict)
        or any(isinstance(value, dict) and "via" in value for value in vulnerabilities.values())
    )


def _parse_npm_audit_report(data: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    vulnerabilities = data.get("vulnerabilities") if isinstance(data.get("vulnerabilities"), dict) else {}
    for index, (package_name, vulnerability) in enumerate(vulnerabilities.items(), start=1):
        if not isinstance(vulnerability, dict):
            continue
        via_items = vulnerability.get("via") if isinstance(vulnerability.get("via"), list) else []
        via_text = " ".join(_npm_via_text(item) for item in via_items)
        title = _npm_title(package_name, via_items)
        affected_range = str(vulnerability.get("range") or "unknown")
        fix_available = vulnerability.get("fixAvailable")
        evidence = (
            f"Package {package_name}; affected range {affected_range}; "
            f"direct={bool(vulnerability.get('isDirect'))}; fix available={_npm_fix_text(fix_available)}."
        )
        description = via_text or title
        combined_text = f"{package_name} {description} {evidence}"
        findings.append(
            Finding.from_dict(
                {
                    "id": f"npm-audit-{index}",
                    "title": title,
                    "description": description,
                    "source": "npm-audit",
                    "affected_asset": str(package_name),
                    "asset_exposure": "unknown",
                    "severity": _scanner_severity(vulnerability.get("severity")),
                    "confidence": "medium",
                    "cve_ids": _extract_cve_ids_from_text(combined_text),
                    "cwe_ids": _npm_cwe_ids(via_items, combined_text),
                    "evidence": evidence,
                    "business_criticality": "unknown",
                    "data_sensitivity": _infer_sensitivity_from_text(combined_text),
                }
            )
        )
    if not findings:
        raise ValidationError("npm audit report did not contain vulnerabilities to analyze.")
    return findings


def _looks_like_sarif(data: dict[str, Any]) -> bool:
    return isinstance(data.get("runs"), list) and (
        str(data.get("version", "")).startswith("2.")
        or "sarif" in str(data.get("$schema", "")).lower()
        or any(isinstance(run, dict) and isinstance(run.get("results"), list) for run in data["runs"])
    )


def _parse_sarif_report(data: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    for run_index, run in enumerate(data.get("runs", []), start=1):
        if not isinstance(run, dict):
            continue
        tool_name = str(_nested_get(run, "tool", "driver", "name") or "sarif")
        rules = _sarif_rules_by_id(run)
        for result_index, result in enumerate(run.get("results") or [], start=1):
            if not isinstance(result, dict):
                continue
            rule_id = str(result.get("ruleId") or f"sarif-result-{result_index}")
            rule = rules.get(rule_id, {})
            message = _sarif_message(result.get("message")) or _sarif_message(rule.get("messageStrings")) or rule_id
            location = _sarif_location(result)
            evidence = f"{location} - {message}" if location else message
            combined_text = f"{rule_id} {message} {json.dumps(rule, ensure_ascii=False)}"
            findings.append(
                Finding.from_dict(
                    {
                        "id": f"sarif-{run_index}-{result_index}",
                        "title": rule_id,
                        "description": message,
                        "source": f"sarif:{tool_name}",
                        "affected_asset": location or "unknown",
                        "asset_exposure": "unknown",
                        "severity": _sarif_severity(result, rule),
                        "confidence": "medium",
                        "cve_ids": _extract_cve_ids_from_text(combined_text),
                        "cwe_ids": _sarif_cwe_ids(rule, combined_text),
                        "evidence": evidence,
                        "business_criticality": "unknown",
                        "data_sensitivity": _infer_sensitivity_from_text(combined_text),
                    }
                )
            )
    if not findings:
        raise ValidationError("SARIF report did not contain findings to analyze.")
    return findings


def _looks_like_trivy(data: dict[str, Any]) -> bool:
    return isinstance(data.get("Results"), list) and any(
        isinstance(result, dict) and isinstance(result.get("Vulnerabilities"), list)
        for result in data["Results"]
    )


def _parse_trivy_report(data: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    for result_index, result in enumerate(data.get("Results", []), start=1):
        if not isinstance(result, dict):
            continue
        target = str(result.get("Target") or result.get("Class") or "unknown")
        for vuln_index, vulnerability in enumerate(result.get("Vulnerabilities") or [], start=1):
            if not isinstance(vulnerability, dict):
                continue
            cve_id = str(vulnerability.get("VulnerabilityID") or "").strip()
            package = str(vulnerability.get("PkgName") or "unknown package")
            installed = str(vulnerability.get("InstalledVersion") or "unknown")
            fixed = str(vulnerability.get("FixedVersion") or "not provided")
            title = str(vulnerability.get("Title") or cve_id or f"Trivy vulnerability {vuln_index}")
            description = str(vulnerability.get("Description") or title)
            evidence = f"Package {package} installed version {installed}; fixed version {fixed}; target {target}."
            findings.append(
                Finding.from_dict(
                    {
                        "id": f"trivy-{result_index}-{vuln_index}",
                        "title": title,
                        "description": description,
                        "source": "trivy",
                        "affected_asset": target,
                        "asset_exposure": "unknown",
                        "severity": _scanner_severity(vulnerability.get("Severity")),
                        "confidence": "high",
                        "cve_ids": [cve_id] if cve_id.upper().startswith("CVE-") else [],
                        "evidence": evidence,
                        "business_criticality": "unknown",
                        "data_sensitivity": "unknown",
                    }
                )
            )
    if not findings:
        raise ValidationError("Trivy report did not contain vulnerabilities to analyze.")
    return findings


def _looks_like_semgrep(data: dict[str, Any]) -> bool:
    return isinstance(data.get("results"), list) and any(
        isinstance(result, dict) and isinstance(result.get("extra"), dict)
        for result in data["results"]
    )


def _parse_semgrep_report(data: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    for index, result in enumerate(data.get("results", []), start=1):
        if not isinstance(result, dict):
            continue
        extra = result.get("extra") if isinstance(result.get("extra"), dict) else {}
        metadata = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
        path = str(result.get("path") or "unknown")
        message = str(extra.get("message") or result.get("check_id") or "Semgrep finding")
        line = _nested_get(result, "start", "line") or "unknown"
        cwe_ids = _extract_cwe_ids(metadata)
        findings.append(
            Finding.from_dict(
                {
                    "id": f"semgrep-{index}",
                    "title": str(result.get("check_id") or message),
                    "description": message,
                    "source": "semgrep",
                    "affected_asset": path,
                    "asset_exposure": "unknown",
                    "severity": _semgrep_severity(extra.get("severity")),
                    "confidence": "medium",
                    "cve_ids": _extract_cve_ids_from_text(message),
                    "cwe_ids": cwe_ids,
                    "evidence": f"{path}:{line} - {message}",
                    "business_criticality": "unknown",
                    "data_sensitivity": _infer_sensitivity_from_text(message),
                }
            )
        )
    if not findings:
        raise ValidationError("Semgrep report did not contain findings to analyze.")
    return findings


def _looks_like_bandit(data: dict[str, Any]) -> bool:
    return isinstance(data.get("results"), list) and any(
        isinstance(result, dict) and "issue_text" in result
        for result in data["results"]
    )


def _parse_bandit_report(data: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    for index, result in enumerate(data.get("results", []), start=1):
        if not isinstance(result, dict):
            continue
        filename = str(result.get("filename") or "unknown")
        line = result.get("line_number") or "unknown"
        issue_text = str(result.get("issue_text") or result.get("test_name") or "Bandit finding")
        cwe = _nested_get(result, "issue_cwe", "id")
        findings.append(
            Finding.from_dict(
                {
                    "id": f"bandit-{index}",
                    "title": str(result.get("test_name") or result.get("test_id") or issue_text),
                    "description": issue_text,
                    "source": "bandit",
                    "affected_asset": filename,
                    "asset_exposure": "unknown",
                    "severity": _scanner_severity(result.get("issue_severity")),
                    "confidence": _scanner_confidence(result.get("issue_confidence")),
                    "cwe_ids": [f"CWE-{cwe}"] if cwe else [],
                    "evidence": f"{filename}:{line} - {issue_text}",
                    "business_criticality": "unknown",
                    "data_sensitivity": _infer_sensitivity_from_text(issue_text),
                }
            )
        )
    if not findings:
        raise ValidationError("Bandit report did not contain findings to analyze.")
    return findings


def _looks_like_zap_baseline(data: dict[str, Any]) -> bool:
    return isinstance(data.get("site"), list) and any(
        isinstance(site, dict) and isinstance(site.get("alerts"), list)
        for site in data["site"]
    )


def _parse_zap_baseline_report(data: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    for site_index, site in enumerate(data.get("site", []), start=1):
        if not isinstance(site, dict):
            continue
        host = str(site.get("@host") or site.get("host") or site.get("@name") or "unknown")
        for alert_index, alert in enumerate(site.get("alerts") or [], start=1):
            if not isinstance(alert, dict):
                continue
            name = str(alert.get("name") or alert.get("alert") or f"ZAP alert {alert_index}")
            description = str(alert.get("desc") or alert.get("description") or name)
            evidence = _zap_evidence(alert, host)
            findings.append(
                Finding.from_dict(
                    {
                        "id": f"zap-{site_index}-{alert_index}",
                        "title": name,
                        "description": description,
                        "source": "zap-baseline",
                        "affected_asset": host,
                        "asset_exposure": "internet",
                        "severity": _zap_risk_to_severity(alert.get("riskcode"), alert.get("riskdesc")),
                        "confidence": _zap_confidence(alert.get("confidence")),
                        "cwe_ids": _zap_cwe_ids(alert),
                        "evidence": evidence,
                        "business_criticality": "unknown",
                        "data_sensitivity": _infer_sensitivity_from_text(f"{name} {description} {evidence}"),
                    }
                )
            )
    if not findings:
        raise ValidationError("ZAP Baseline report did not contain alerts to analyze.")
    return findings


def _looks_like_cyclonedx(data: dict[str, Any]) -> bool:
    return data.get("bomFormat") == "CycloneDX" and isinstance(data.get("components"), list)


def _parse_cyclonedx_report(data: dict[str, Any]) -> list[Finding]:
    vulnerabilities = data.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        raise ValidationError("CycloneDX SBOM does not include vulnerabilities to analyze.")

    components_by_ref = {
        str(component.get("bom-ref")): component
        for component in data.get("components", [])
        if isinstance(component, dict) and component.get("bom-ref")
    }
    findings: list[Finding] = []
    for index, vulnerability in enumerate(vulnerabilities, start=1):
        if not isinstance(vulnerability, dict):
            continue
        vuln_id = str(vulnerability.get("id") or f"cyclonedx-vulnerability-{index}")
        affected_refs = _cyclonedx_affected_refs(vulnerability)
        affected_names = [_cyclonedx_component_name(components_by_ref.get(ref), ref) for ref in affected_refs]
        affected_asset = ", ".join(affected_names) if affected_names else "unknown"
        description = str(vulnerability.get("description") or vulnerability.get("detail") or vuln_id)
        findings.append(
            Finding.from_dict(
                {
                    "id": f"cyclonedx-{index}",
                    "title": vuln_id,
                    "description": description,
                    "source": "cyclonedx",
                    "affected_asset": affected_asset,
                    "asset_exposure": "unknown",
                    "severity": _cyclonedx_severity(vulnerability),
                    "confidence": "medium",
                    "cve_ids": [vuln_id] if vuln_id.upper().startswith("CVE-") else [],
                    "evidence": _cyclonedx_evidence(vulnerability, affected_asset),
                    "business_criticality": "unknown",
                    "data_sensitivity": "unknown",
                }
            )
        )
    if not findings:
        raise ValidationError("CycloneDX SBOM did not contain vulnerabilities to analyze.")
    return findings


def parse_csv_report(text: str) -> list[Finding]:
    rows = list(csv.DictReader(text.splitlines()))
    if not rows:
        raise ValidationError("CSV report must include a header row and at least one finding row.")
    return [Finding.from_dict(_clean_row(row)) for row in rows]


def parse_markdown_report(text: str, source: str = "markdown") -> list[Finding]:
    sections = _split_markdown_sections(text)
    if not sections:
        return [Finding.from_text(text)]

    findings: list[Finding] = []
    for index, (title, body) in enumerate(sections, start=1):
        if not body.strip():
            continue
        finding = Finding.from_text(body)
        finding.id = f"markdown-{index}"
        finding.title = title
        finding.source = source
        findings.append(finding)

    if not findings:
        raise ValidationError("Markdown report did not contain analyzable finding content.")
    return findings


def parse_txt_report(text: str, source: str = "text") -> list[Finding]:
    chunks = [chunk.strip() for chunk in text.split("\n\n") if chunk.strip()]
    if not chunks:
        raise ValidationError("TXT report is empty.")

    findings: list[Finding] = []
    for index, chunk in enumerate(chunks, start=1):
        finding = Finding.from_text(chunk)
        finding.id = f"text-file-{index}"
        finding.title = f"Text finding {index}"
        finding.source = source
        findings.append(finding)
    return findings


def parse_log_report(text: str, source: str = "log") -> list[Finding]:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        raise ValidationError("LOG report is empty.")

    findings: list[Finding] = []
    for index, line in enumerate(lines, start=1):
        if not _is_security_log_line(line):
            continue
        classification = _log_classification(line)
        findings.append(
            Finding.from_dict(
                {
                    "id": f"log-{index}",
                    "title": f"Security log event {index}: {classification}",
                    "description": line,
                    "source": source,
                    "affected_asset": _log_asset(line),
                    "asset_exposure": _log_exposure(line),
                    "severity": _log_severity(line),
                    "confidence": _log_confidence(line),
                    "cve_ids": _extract_cve_ids_from_text(line),
                    "evidence": line,
                    "business_criticality": "unknown",
                    "data_sensitivity": _infer_sensitivity_from_text(line),
                }
            )
        )

    if not findings:
        raise ValidationError("LOG report did not contain security-relevant events to analyze.")
    return findings


def _clean_row(row: dict[str, Any]) -> dict[str, Any]:
    cleaned = {str(key).strip(): value for key, value in row.items() if key is not None}
    for list_field in ("cve_ids", "cwe_ids"):
        value = cleaned.get(list_field)
        if isinstance(value, str):
            cleaned[list_field] = [item.strip() for item in value.replace(";", ",").split(",") if item.strip()]
    return cleaned


def _scanner_severity(value: Any) -> str:
    normalized = str(value or "unknown").strip().lower()
    if normalized in {"low", "medium", "high", "critical"}:
        return normalized
    return "unknown"


def _semgrep_severity(value: Any) -> str:
    normalized = str(value or "unknown").strip().upper()
    if normalized == "ERROR":
        return "high"
    if normalized == "WARNING":
        return "medium"
    if normalized == "INFO":
        return "low"
    return _scanner_severity(value)


def _scanner_confidence(value: Any) -> str:
    normalized = str(value or "unknown").strip().lower()
    if normalized in {"low", "medium", "high"}:
        return normalized
    return "unknown"


def _nested_get(data: dict[str, Any], *keys: str) -> Any:
    current: Any = data
    for key in keys:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current


def _grype_source_target(data: dict[str, Any]) -> str:
    source = data.get("source")
    if not isinstance(source, dict):
        return "unknown"
    target = source.get("target")
    if isinstance(target, dict):
        user_input = target.get("userInput")
        image_id = target.get("imageID")
        if user_input:
            return str(user_input)
        if image_id:
            return str(image_id)
    return str(source.get("type") or "unknown")


def _grype_severity(vulnerability: dict[str, Any]) -> str:
    severity = _scanner_severity(vulnerability.get("severity"))
    if severity != "unknown":
        return severity
    cvss = vulnerability.get("cvss")
    if isinstance(cvss, list):
        scores = [
            float(item["metrics"]["baseScore"])
            for item in cvss
            if isinstance(item, dict)
            and isinstance(item.get("metrics"), dict)
            and item["metrics"].get("baseScore") is not None
        ]
        if scores:
            return _severity_from_cvss(max(scores))
    return "unknown"


def _snyk_version(vulnerability: dict[str, Any]) -> str:
    version = vulnerability.get("version")
    if version:
        return str(version)
    semver = vulnerability.get("semver")
    if isinstance(semver, dict) and semver.get("vulnerable"):
        return str(semver["vulnerable"])
    return "unknown"


def _snyk_severity(vulnerability: dict[str, Any]) -> str:
    severity = _scanner_severity(vulnerability.get("severity"))
    if severity != "unknown":
        return severity
    cvss_score = vulnerability.get("cvssScore")
    try:
        return _severity_from_cvss(float(cvss_score))
    except (TypeError, ValueError):
        return "unknown"


def _snyk_cve_ids(vulnerability: dict[str, Any], fallback_text: str) -> list[str]:
    identifiers = vulnerability.get("identifiers")
    values: list[str] = []
    if isinstance(identifiers, dict) and isinstance(identifiers.get("CVE"), list):
        values.extend(str(value) for value in identifiers["CVE"])
    values.extend(_extract_cve_ids_from_text(fallback_text))
    return sorted(set(value for value in values if value.upper().startswith("CVE-")))


def _snyk_cwe_ids(vulnerability: dict[str, Any], fallback_text: str) -> list[str]:
    identifiers = vulnerability.get("identifiers")
    values: list[str] = []
    if isinstance(identifiers, dict) and isinstance(identifiers.get("CWE"), list):
        values.extend(str(value) for value in identifiers["CWE"])
    values.extend(_extract_cwe_ids_from_text_blob(fallback_text))
    normalized: list[str] = []
    for value in values:
        for cwe_id in _extract_cwe_ids_from_text_blob(value):
            if cwe_id not in normalized:
                normalized.append(cwe_id)
    return normalized


def _snyk_evidence(vulnerability: dict[str, Any], affected_asset: str, project_name: str) -> str:
    fixed_in = vulnerability.get("fixedIn")
    fixed_text = ", ".join(str(version) for version in fixed_in) if isinstance(fixed_in, list) else "unknown"
    exploit = vulnerability.get("exploit")
    exploit_text = f"; exploit maturity {exploit}" if exploit else ""
    return f"Snyk project {project_name}; package {affected_asset}; fixed in {fixed_text}{exploit_text}."


def _osv_severity(vulnerability: dict[str, Any]) -> str:
    severities = vulnerability.get("severity")
    if isinstance(severities, list):
        for severity in severities:
            if not isinstance(severity, dict):
                continue
            score = str(severity.get("score") or "")
            parsed = _cvss_score_from_text(score)
            if parsed is not None:
                return _severity_from_cvss(parsed)
    database_specific = vulnerability.get("database_specific")
    if isinstance(database_specific, dict):
        value = database_specific.get("severity")
        if value:
            return _scanner_severity(value)
    return "unknown"


def _osv_evidence(vulnerability: dict[str, Any], affected_asset: str, source: str, aliases: list[str]) -> str:
    fixed_versions = vulnerability.get("fixed_versions")
    fixed_text = ", ".join(str(version) for version in fixed_versions) if isinstance(fixed_versions, list) else "unknown"
    alias_text = ", ".join(aliases) if aliases else "none"
    return f"OSV finding affects {affected_asset}; source {source}; aliases {alias_text}; fixed versions {fixed_text}."


def _cvss_score_from_text(value: str) -> float | None:
    match = re.search(r"/(?:A|C|I):|^CVSS:", value)
    if not match:
        try:
            return float(value)
        except ValueError:
            return None
    score_match = re.search(r"\b(\d{1,2}\.\d)\b", value)
    if not score_match:
        return None
    return float(score_match.group(1))


def _severity_from_cvss(score: float) -> str:
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    if score >= 0:
        return "low"
    return "unknown"


def _extract_cwe_ids_from_text_blob(text: str) -> list[str]:
    cwe_ids: list[str] = []
    for match in re.findall(r"CWE-?\d+", text, flags=re.IGNORECASE):
        normalized = match.upper().replace("CWE", "CWE-").replace("--", "-")
        if normalized not in cwe_ids:
            cwe_ids.append(normalized)
    return cwe_ids


def _npm_title(package_name: str, via_items: list[Any]) -> str:
    for item in via_items:
        if isinstance(item, dict) and item.get("title"):
            return str(item["title"])
    return f"npm audit vulnerability in {package_name}"


def _npm_via_text(item: Any) -> str:
    if isinstance(item, str):
        return item
    if not isinstance(item, dict):
        return ""
    parts = [
        str(item.get("title") or "").strip(),
        str(item.get("name") or "").strip(),
        str(item.get("url") or "").strip(),
        str(item.get("range") or "").strip(),
    ]
    cwe = item.get("cwe")
    if isinstance(cwe, list):
        parts.extend(str(value) for value in cwe)
    elif cwe:
        parts.append(str(cwe))
    return " ".join(part for part in parts if part)


def _npm_cwe_ids(via_items: list[Any], fallback_text: str) -> list[str]:
    text = " ".join([fallback_text, *(_npm_via_text(item) for item in via_items)])
    cwe_ids: list[str] = []
    for match in re.findall(r"CWE-?\d+", text, flags=re.IGNORECASE):
        normalized = match.upper().replace("CWE", "CWE-").replace("--", "-")
        if normalized not in cwe_ids:
            cwe_ids.append(normalized)
    return cwe_ids


def _npm_fix_text(value: Any) -> str:
    if isinstance(value, dict):
        name = value.get("name")
        version = value.get("version")
        if name and version:
            return f"{name}@{version}"
        if version:
            return str(version)
        return "yes"
    if isinstance(value, bool):
        return "yes" if value else "no"
    return str(value or "unknown")


def _sarif_rules_by_id(run: dict[str, Any]) -> dict[str, dict[str, Any]]:
    rules = _nested_get(run, "tool", "driver", "rules")
    if not isinstance(rules, list):
        return {}
    return {
        str(rule.get("id")): rule
        for rule in rules
        if isinstance(rule, dict) and rule.get("id")
    }


def _sarif_message(value: Any) -> str:
    if isinstance(value, dict):
        if value.get("text"):
            return str(value["text"])
        if value.get("markdown"):
            return str(value["markdown"])
        if isinstance(value.get("default"), dict):
            return _sarif_message(value["default"])
    if isinstance(value, str):
        return value
    return ""


def _sarif_location(result: dict[str, Any]) -> str:
    locations = result.get("locations")
    if not isinstance(locations, list) or not locations:
        return ""
    first = locations[0] if isinstance(locations[0], dict) else {}
    physical = first.get("physicalLocation") if isinstance(first.get("physicalLocation"), dict) else {}
    artifact = physical.get("artifactLocation") if isinstance(physical.get("artifactLocation"), dict) else {}
    region = physical.get("region") if isinstance(physical.get("region"), dict) else {}
    uri = str(artifact.get("uri") or "").strip()
    line = region.get("startLine")
    if uri and line:
        return f"{uri}:{line}"
    return uri


def _sarif_severity(result: dict[str, Any], rule: dict[str, Any]) -> str:
    level = str(result.get("level") or "").lower()
    if level == "error":
        return "high"
    if level == "warning":
        return "medium"
    if level == "note":
        return "low"

    security_severity = _nested_get(result, "properties", "security-severity") or _nested_get(rule, "properties", "security-severity")
    try:
        score = float(security_severity)
    except (TypeError, ValueError):
        score = -1.0
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    if score >= 0:
        return "low"

    return _scanner_severity(_nested_get(rule, "properties", "severity"))


def _sarif_cwe_ids(rule: dict[str, Any], fallback_text: str) -> list[str]:
    tags = _nested_get(rule, "properties", "tags")
    values = tags if isinstance(tags, list) else []
    values.append(fallback_text)
    cwe_ids: list[str] = []
    for value in values:
        for match in re.findall(r"CWE-?\d+", str(value), flags=re.IGNORECASE):
            normalized = match.upper().replace("CWE", "CWE-").replace("--", "-")
            if normalized not in cwe_ids:
                cwe_ids.append(normalized)
    return cwe_ids


def _extract_cwe_ids(metadata: dict[str, Any]) -> list[str]:
    values: list[Any] = []
    for key in ("cwe", "cwe_id", "cwe_ids"):
        value = metadata.get(key)
        if isinstance(value, list):
            values.extend(value)
        elif value:
            values.append(value)
    cwe_ids: list[str] = []
    for value in values:
        for match in re.findall(r"CWE-?\d+", str(value), flags=re.IGNORECASE):
            normalized = match.upper().replace("CWE", "CWE-").replace("--", "-")
            if normalized not in cwe_ids:
                cwe_ids.append(normalized)
    return cwe_ids


def _extract_cve_ids_from_text(text: str) -> list[str]:
    return sorted(set(re.findall(r"CVE-\d{4}-\d{4,}", text, flags=re.IGNORECASE)))


def _infer_sensitivity_from_text(text: str) -> str:
    lowered = text.lower()
    if any(term in lowered for term in ("secret", "password", "token", "credential", "api key")):
        return "high"
    return "unknown"


def _is_security_log_line(line: str) -> bool:
    lowered = line.lower()
    indicators = {
        "auth",
        "cve-",
        "denied",
        "error",
        "exploit",
        "failed",
        "forbidden",
        "invalid password",
        "malware",
        "secret",
        "sql injection",
        "token",
        "unauthorized",
        "vulnerability",
        "warning",
        "xss",
    }
    return any(indicator in lowered for indicator in indicators)


def _log_classification(line: str) -> str:
    lowered = line.lower()
    if "cve-" in lowered or "vulnerability" in lowered:
        return "vulnerability indicator"
    if "failed" in lowered or "denied" in lowered or "unauthorized" in lowered or "forbidden" in lowered:
        return "access control event"
    if "secret" in lowered or "token" in lowered or "password" in lowered:
        return "sensitive data exposure"
    if "sql injection" in lowered or "xss" in lowered:
        return "application attack indicator"
    return "security event"


def _log_severity(line: str) -> str:
    lowered = line.lower()
    if any(term in lowered for term in ("critical", "crit", "ransomware", "malware", "exploit succeeded")):
        return "critical"
    if any(term in lowered for term in ("high", "cve-", "secret", "token", "sql injection", "xss", "unauthorized")):
        return "high"
    if any(term in lowered for term in ("warning", "warn", "denied", "failed", "forbidden", "error")):
        return "medium"
    if "info" in lowered:
        return "low"
    return "unknown"


def _log_confidence(line: str) -> str:
    lowered = line.lower()
    if any(term in lowered for term in ("confirmed", "blocked", "denied", "failed", "cve-", "secret", "token")):
        return "high"
    if any(term in lowered for term in ("warning", "error", "possible", "suspected")):
        return "medium"
    return "unknown"


def _log_exposure(line: str) -> str:
    lowered = line.lower()
    if any(term in lowered for term in ("internet", "public", "external", "0.0.0.0")):
        return "internet"
    if any(term in lowered for term in ("vpn", "restricted", "allowlist")):
        return "restricted"
    if any(term in lowered for term in ("internal", "localhost", "127.0.0.1", "10.", "192.168.")):
        return "internal"
    return "unknown"


def _log_asset(line: str) -> str:
    patterns = (
        r"\b(?:asset|host|hostname|service|target)=([A-Za-z0-9_.:/-]+)",
        r"\b(?:src|source|ip|client)=([A-Za-z0-9_.:-]+)",
    )
    for pattern in patterns:
        match = re.search(pattern, line, flags=re.IGNORECASE)
        if match:
            return match.group(1)
    return "unknown"


def _zap_risk_to_severity(riskcode: Any, riskdesc: Any) -> str:
    code = str(riskcode or "").strip()
    if code == "3":
        return "high"
    if code == "2":
        return "medium"
    if code == "1":
        return "low"
    description = str(riskdesc or "").lower()
    if "high" in description:
        return "high"
    if "medium" in description:
        return "medium"
    if "low" in description or "informational" in description:
        return "low"
    return "unknown"


def _zap_confidence(confidence: Any) -> str:
    value = str(confidence or "").strip()
    if value == "3":
        return "high"
    if value == "2":
        return "medium"
    if value == "1":
        return "low"
    return _scanner_confidence(confidence)


def _zap_cwe_ids(alert: dict[str, Any]) -> list[str]:
    cwe_id = str(alert.get("cweid") or "").strip()
    if not cwe_id or cwe_id in {"0", "-1"}:
        return []
    return [f"CWE-{cwe_id}"]


def _zap_evidence(alert: dict[str, Any], host: str) -> str:
    instances = alert.get("instances")
    if isinstance(instances, list) and instances:
        first = instances[0] if isinstance(instances[0], dict) else {}
        uri = first.get("uri") or first.get("url") or host
        method = first.get("method") or "GET"
        evidence = first.get("evidence") or first.get("param") or ""
        return f"{method} {uri} {evidence}".strip()
    return f"ZAP passive alert observed on {host}."


def _cyclonedx_affected_refs(vulnerability: dict[str, Any]) -> list[str]:
    refs: list[str] = []
    for affected in vulnerability.get("affects") or []:
        if not isinstance(affected, dict):
            continue
        ref = affected.get("ref")
        if ref:
            refs.append(str(ref))
    return refs


def _cyclonedx_component_name(component: dict[str, Any] | None, fallback: str) -> str:
    if not component:
        return fallback
    name = str(component.get("name") or fallback)
    version = str(component.get("version") or "").strip()
    return f"{name}@{version}" if version else name


def _cyclonedx_severity(vulnerability: dict[str, Any]) -> str:
    ratings = vulnerability.get("ratings")
    if isinstance(ratings, list):
        severities = [_scanner_severity(rating.get("severity")) for rating in ratings if isinstance(rating, dict)]
        for severity in ("critical", "high", "medium", "low"):
            if severity in severities:
                return severity
    return "unknown"


def _cyclonedx_evidence(vulnerability: dict[str, Any], affected_asset: str) -> str:
    ratings = vulnerability.get("ratings")
    score = None
    if isinstance(ratings, list):
        for rating in ratings:
            if isinstance(rating, dict) and rating.get("score") is not None:
                score = rating.get("score")
                break
    if score is None:
        return f"CycloneDX vulnerability affects {affected_asset}."
    return f"CycloneDX vulnerability affects {affected_asset}; reported score {score}."


def _split_markdown_sections(text: str) -> list[tuple[str, str]]:
    sections: list[tuple[str, str]] = []
    current_title: str | None = None
    current_lines: list[str] = []

    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            if current_title is not None:
                sections.append((current_title, "\n".join(current_lines).strip()))
            current_title = stripped.lstrip("#").strip() or "Markdown finding"
            current_lines = []
        elif current_title is not None:
            current_lines.append(line)

    if current_title is not None:
        sections.append((current_title, "\n".join(current_lines).strip()))
    return sections
