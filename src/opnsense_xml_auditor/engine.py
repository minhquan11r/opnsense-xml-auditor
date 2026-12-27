"""Core audit engine orchestrating parsing and rule evaluation."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from opnsense_xml_auditor.models import AuditReport, Finding, PassedCheck, PolicyConfig
from opnsense_xml_auditor.parser import parse_opnsense_file, parse_opnsense_string
from opnsense_xml_auditor.rules import AUDIT_MODULES


def audit_config(
    root: ET.Element,
    source: str = "<memory>",
    policy: PolicyConfig | None = None,
) -> AuditReport:
    """Execute all registered security audit rules against an OPNsense XML root."""
    effective_policy = policy or PolicyConfig()
    ignored = {rule_id.upper() for rule_id in effective_policy.ignored_rules}

    all_findings: list[Finding] = []
    all_passed: list[PassedCheck] = []

    for audit_fn in AUDIT_MODULES:
        findings, passed = audit_fn(root, effective_policy)
        all_findings.extend(
            f for f in findings if f.rule_id.upper() not in ignored
        )
        all_passed.extend(
            p for p in passed if p.rule_id.upper() not in ignored
        )

    # Sort findings by highest severity first, then by rule_id and xpath
    all_findings.sort(
        key=lambda f: (-f.severity.rank, f.rule_id, f.xpath)
    )
    all_passed.sort(key=lambda p: p.rule_id)

    profile_value = (
        effective_policy.profile.value
        if hasattr(effective_policy.profile, "value")
        else str(effective_policy.profile)
    )
    report = AuditReport(
        source=source,
        findings=all_findings,
        passed_checks=all_passed,
        ignored_rules=sorted(ignored),
        profile=profile_value,
    )

    if effective_policy.min_severity.rank > 0:
        return report.filtered(effective_policy.min_severity)
    return report


def audit_xml_string(
    xml_text: str,
    source: str = "<string>",
    policy: PolicyConfig | None = None,
) -> AuditReport:
    """Parse an OPNsense XML string and run the audit engine."""
    root = parse_opnsense_string(xml_text)
    return audit_config(root, source=source, policy=policy)


def audit_file(
    path: str | Path,
    policy: PolicyConfig | None = None,
) -> AuditReport:
    """Parse an OPNsense config.xml file from disk and run the audit engine."""
    file_path = Path(path)
    root = parse_opnsense_file(file_path)
    return audit_config(root, source=str(file_path), policy=policy)
