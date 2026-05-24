# Scanner Formats

The parser accepts generic JSON, CSV, Markdown, TXT, and LOG reports. It also normalizes common scanner-style JSON formats into the project `Finding` schema.

## Project Finding Schema

Use `data/samples/sample_finding_001.json` as a minimal structured example.

Required fields:

- `title`
- `description`

Common optional fields:

- `id`
- `source`
- `affected_asset`
- `asset_exposure`
- `severity`
- `confidence`
- `cve_ids`
- `cwe_ids`
- `evidence`
- `business_criticality`
- `data_sensitivity`
- `epss_score`

## Security Logs

Sample: `data/samples/sample_security_events.log`

The `.log` parser extracts security-relevant lines and converts each event into a `Finding`. It recognizes indicators such as failed access attempts, denied or unauthorized requests, vulnerability or CVE mentions, SQL injection or XSS indicators, and accidental secret/token exposure. Non-security operational lines are ignored.

The parser infers:

- `severity` from clear terms such as critical, high, warning, CVE, SQL injection, XSS, denied, or failed.
- `confidence` from concrete evidence such as blocked, denied, failed, CVE, secret, or token.
- `asset_exposure` from terms such as public, external, internet, restricted, VPN, internal, localhost, or private network hints.
- `affected_asset` from simple `host=`, `asset=`, `service=`, `target=`, `src=`, `source=`, `ip=`, or `client=` fields when present.

Logs without security-relevant events are rejected as non-analyzable.

## Trivy

Sample: `data/samples/sample_trivy_report.json`

Expected shape:

- top-level `Results`
- each result can include `Vulnerabilities`
- vulnerability fields such as `VulnerabilityID`, `PkgName`, `InstalledVersion`, `FixedVersion`, `Severity`, `Title`, and `Description`

## Semgrep

Sample: `data/samples/sample_semgrep_report.json`

Expected shape:

- top-level `results`
- each result has `check_id`, `path`, `start.line`, and `extra`
- `extra.severity` maps to project severity
- `extra.metadata.cwe` is extracted when present

## SARIF

Sample: `data/samples/sample_sarif_report.json`

Expected shape:

- top-level `runs`
- each run can include `tool.driver.name`, `tool.driver.rules`, and `results`
- result fields such as `ruleId`, `level`, `message.text`, and `locations[].physicalLocation`
- rule `properties.security-severity` maps numeric scanner severity when result `level` is not enough
- CWE and CVE identifiers are extracted from rule tags, messages, and rule metadata

## npm audit

Sample: `data/samples/sample_npm_audit_report.json`

Expected shape:

- top-level `auditReportVersion`
- top-level `vulnerabilities` object keyed by package name
- vulnerability fields such as `name`, `severity`, `isDirect`, `via`, `range`, and `fixAvailable`
- CVE identifiers are extracted from advisories and text entries in `via`
- CWE identifiers are extracted from advisory `cwe` fields
- `fixAvailable` is included in evidence when present

## OSV Scanner

Sample: `data/samples/sample_osv_scanner_report.json`

Expected shape:

- top-level `results`
- each result can include `source` and `packages`
- package fields such as `package.name`, `package.version`, and `package.ecosystem`
- vulnerability fields such as `id`, `summary`, `details`, `aliases`, `severity`, and `fixed_versions`
- CVE and CWE identifiers are extracted from aliases and text
- CVSS-like severity scores are mapped to project severity when available

## Bandit

Sample: `data/samples/sample_bandit_report.json`

Expected shape:

- top-level `results`
- fields such as `filename`, `line_number`, `test_id`, `test_name`, `issue_text`, `issue_severity`, `issue_confidence`, and `issue_cwe.id`

## ZAP Baseline

Sample: `data/samples/sample_zap_baseline_report.json`

Expected shape:

- top-level `site`
- each site has `alerts`
- alert fields such as `name`, `riskcode`, `confidence`, `desc`, `cweid`, and `instances`

The parser treats ZAP Baseline findings as internet-exposed because baseline scans are usually run against reachable web targets.

## CycloneDX SBOM

Sample: `data/samples/sample_cyclonedx_sbom.json`

Expected shape:

- `bomFormat` set to `CycloneDX`
- `components`
- `vulnerabilities`
- vulnerability `id`, `ratings`, `description`, and `affects`

CycloneDX SBOMs without `vulnerabilities` are rejected as non-analyzable by the current MVP.

## Grype

Sample: `data/samples/sample_grype_report.json`

Expected shape:

- top-level `matches`
- each match has `vulnerability` and `artifact`
- vulnerability fields such as `id`, `namespace`, `severity`, `description`, `fix.versions`, and `cvss`
- artifact fields such as `name`, `version`, and `type`
- CVE and CWE identifiers are extracted from vulnerability IDs and text
- CVSS base scores are used when scanner severity is not present

## Snyk

Sample: `data/samples/sample_snyk_report.json`

Expected shape:

- top-level `vulnerabilities`
- vulnerability fields such as `id`, `title`, `packageName`, `version`, `severity`, `description`, `identifiers`, `fixedIn`, and `exploit`
- CVE identifiers are extracted from `identifiers.CVE` and vulnerability text
- CWE identifiers are extracted from `identifiers.CWE` and vulnerability text
- fixed versions and exploit maturity are included in evidence when present
