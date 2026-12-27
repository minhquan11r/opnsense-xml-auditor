"""Report formatters for terminal text, JSON, Markdown, and SARIF 2.1.0."""

from __future__ import annotations

import json
from typing import Any

from opnsense_xml_auditor import __version__
from opnsense_xml_auditor.models import AuditReport, Severity
from opnsense_xml_auditor.rules import ALL_RULES

_ANSI_COLORS: dict[Severity, str] = {
    Severity.CRITICAL: "\033[1;31m",  # Bold Red
    Severity.HIGH: "\033[31m",        # Red
    Severity.MEDIUM: "\033[33m",      # Yellow
    Severity.LOW: "\033[36m",         # Cyan
    Severity.INFO: "\033[34m",        # Blue
}
_ANSI_GREEN = "\033[32m"
_ANSI_BOLD = "\033[1m"
_ANSI_RESET = "\033[0m"

_SARIF_LEVELS: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def format_text(report: AuditReport, use_color: bool = False) -> str:
    """Render an audit report as readable terminal text."""
    bold = _ANSI_BOLD if use_color else ""
    green = _ANSI_GREEN if use_color else ""
    reset = _ANSI_RESET if use_color else ""

    lines: list[str] = [
        f"{bold}OPNsense XML Security Audit Report{reset}",
        "=" * 60,
        f"Target      : {report.source}",
        f"Profile     : {report.profile}",
        f"Score/Grade : {report.score}/100 (Grade {report.grade})",
        f"Findings    : {len(report.findings)} "
        f"(CRITICAL={report.severity_counts['critical']}, "
        f"HIGH={report.severity_counts['high']}, "
        f"MEDIUM={report.severity_counts['medium']}, "
        f"LOW={report.severity_counts['low']}, "
        f"INFO={report.severity_counts['info']})",
        f"Passed      : {len(report.passed_checks)}",
    ]
    if report.ignored_rules:
        lines.append(f"Ignored     : {', '.join(report.ignored_rules)}")

    lines.append("")
    if not report.findings:
        lines.append(f"{green}No security findings detected.{reset}")
    else:
        lines.append(f"{bold}FINDINGS{reset}")
        lines.append("-" * 60)
        for idx, finding in enumerate(report.findings, start=1):
            sev_color = _ANSI_COLORS[finding.severity] if use_color else ""
            sev_label = finding.severity.value.upper()
            lines.append(
                f"{idx}. [{sev_color}{sev_label}{reset}] {finding.rule_id}: {finding.title}"
            )
            lines.append(f"   Location    : {finding.xpath}")
            lines.append(f"   Details     : {finding.message}")
            if finding.evidence:
                lines.append(f"   Evidence    : {finding.evidence}")
            lines.append(f"   Remediation : {finding.remediation}")
            lines.append("")

    if report.passed_checks:
        lines.append(f"{bold}PASSED CHECKS{reset}")
        lines.append("-" * 60)
        for check in report.passed_checks:
            lines.append(
                f"  [{green}PASS{reset}] {check.rule_id} ({check.title}): {check.detail}"
            )

    return "\n".join(lines) + "\n"


def format_json(report: AuditReport) -> str:
    """Render an audit report as pretty-printed JSON."""
    return json.dumps(report.to_dict(), indent=2) + "\n"


def format_markdown(report: AuditReport) -> str:
    """Render an audit report as GitHub-flavored Markdown."""
    counts = report.severity_counts
    lines: list[str] = [
        "# OPNsense XML Security Audit Report",
        "",
        f"- **Target**: `{report.source}`",
        f"- **Profile**: `{report.profile}`",
        f"- **Security Score**: **{report.score}/100** (Grade **{report.grade}**)",
        f"- **Findings**: {len(report.findings)} "
        f"(Critical: {counts['critical']}, High: {counts['high']}, "
        f"Medium: {counts['medium']}, Low: {counts['low']}, Info: {counts['info']})",
        f"- **Passed Checks**: {len(report.passed_checks)}",
        "",
    ]

    if report.ignored_rules:
        lines.append(f"- **Ignored Rules**: {', '.join(f'`{r}`' for r in report.ignored_rules)}")
        lines.append("")

    lines.append("## Findings")
    lines.append("")
    if not report.findings:
        lines.append("No security findings detected.")
        lines.append("")
    else:
        lines.append("| Severity | Rule ID | Location | Finding | Remediation |")
        lines.append("|----------|---------|----------|---------|-------------|")
        for f in report.findings:
            sev = f.severity.value.upper()
            msg = f.message.replace("|", "\\|")
            rem = f.remediation.replace("|", "\\|")
            lines.append(
                f"| **{sev}** | `{f.rule_id}` | `{f.xpath}` | {msg} | {rem} |"
            )
        lines.append("")

    lines.append("## Passed Checks")
    lines.append("")
    if not report.passed_checks:
        lines.append("No passed checks recorded.")
    else:
        for p in report.passed_checks:
            lines.append(f"- **{p.rule_id}** ({p.title}): {p.detail}")
    lines.append("")

    return "\n".join(lines)


def format_sarif(report: AuditReport) -> str:
    """Render an audit report as SARIF 2.1.0 JSON for CI/CD integration."""
    rules_spec: list[dict[str, Any]] = [
        {
            "id": rule.rule_id,
            "name": rule.title,
            "shortDescription": {"text": rule.title},
            "fullDescription": {"text": rule.description},
            "defaultConfiguration": {"level": _SARIF_LEVELS[rule.default_severity]},
            "properties": {"category": rule.category},
        }
        for rule in ALL_RULES
    ]

    results: list[dict[str, Any]] = [
        {
            "ruleId": f.rule_id,
            "level": _SARIF_LEVELS[f.severity],
            "message": {"text": f"{f.message} Remediation: {f.remediation}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": report.source}
                    },
                    "logicalLocations": [
                        {
                            "fullyQualifiedName": f.xpath,
                            "kind": "xmlElement",
                        }
                    ],
                }
            ],
            "properties": {
                "severity": f.severity.value,
                "category": f.category,
                "evidence": f.evidence,
            },
        }
        for f in report.findings
    ]

    sarif_doc: dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "opnsense-xml-auditor",
                        "version": __version__,
                        "rules": rules_spec,
                    }
                },
                "results": results,
                "properties": {"profile": report.profile},
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2) + "\n"


def format_report(
    report: AuditReport,
    fmt: str = "text",
    use_color: bool = False,
) -> str:
    """Dispatch formatting to the selected output format."""
    if fmt == "text":
        return format_text(report, use_color=use_color)
    if fmt == "json":
        return format_json(report)
    if fmt == "markdown":
        return format_markdown(report)
    if fmt == "sarif":
        return format_sarif(report)
    raise ValueError(f"Unsupported format: {fmt}")
