# Defensive Vulnerability Triage

Vulnerability triage should prioritize findings by severity, asset exposure, evidence confidence, business criticality, data sensitivity, and probability of exploitation.

Internet-facing assets with known CVEs usually deserve faster review than internal preventive hardening notes.

Findings with missing evidence, unknown affected versions, or unclear exposure should be marked inconclusive until a human reviewer validates the missing context.

# Remediation Workflow

Recommended remediation steps include validating the affected asset, confirming the vulnerable version, applying vendor patches or configuration hardening, and re-running defensive validation after the change.

Production changes should follow change-control procedures and preserve evidence for auditability.
