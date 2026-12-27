"""Command-line interface for opnsense-xml-auditor."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from opnsense_xml_auditor import __version__
from opnsense_xml_auditor.engine import audit_file, audit_xml_string
from opnsense_xml_auditor.formatters import format_report
from opnsense_xml_auditor.models import AuditProfile, PolicyConfig, Severity
from opnsense_xml_auditor.parser import XMLAuditParseError
from opnsense_xml_auditor.rules import ALL_RULES

_SEVERITY_CHOICES = tuple(sev.value for sev in Severity)
_FAIL_ON_CHOICES = ("none",) + _SEVERITY_CHOICES
_PROFILE_CHOICES = tuple(profile.value for profile in AuditProfile)


def build_parser() -> argparse.ArgumentParser:
    """Construct the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="opnsense-xml-auditor",
        description="Audit OPNsense config.xml files for firewall, NAT, system, sysctl, and service security issues.",
    )
    parser.add_argument(
        "config_file",
        nargs="?",
        help="Path to OPNsense config.xml file (or '-' to read from stdin).",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=("text", "json", "markdown", "sarif"),
        default="text",
        help="Output report format (default: text).",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Write formatted report to a file path instead of stdout.",
    )
    parser.add_argument(
        "--profile",
        choices=_PROFILE_CHOICES,
        default=AuditProfile.STRICT.value,
        help=(
            "Audit policy profile (default: strict). Use 'homelab-double-nat' for "
            "homelab firewalls behind an upstream RFC1918 router."
        ),
    )
    parser.add_argument(
        "--min-severity",
        choices=_SEVERITY_CHOICES,
        default="info",
        help="Minimum severity to include in the report (default: info).",
    )
    parser.add_argument(
        "--fail-on",
        choices=_FAIL_ON_CHOICES,
        default="high",
        help="Exit with code 1 if any finding meets or exceeds this severity (default: high; use 'none' to always exit 0 on valid audits).",
    )
    parser.add_argument(
        "--ignore",
        action="append",
        default=[],
        metavar="RULE_ID",
        help="Ignore a rule ID (repeatable or comma-separated, e.g. --ignore SYSCTL-003).",
    )
    parser.add_argument(
        "--require-proxy",
        action="store_true",
        help="Flag disabled OPNsense Web Proxy (<enabled>0</enabled>) as a finding.",
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="List all built-in audit rules and exit.",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color codes in text output.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def _parse_ignored_rules(raw_values: Sequence[str]) -> frozenset[str]:
    result: set[str] = set()
    for item in raw_values:
        for token in item.split(","):
            cleaned = token.strip().upper()
            if cleaned:
                result.add(cleaned)
    return frozenset(result)


def _format_rule_catalog() -> str:
    lines = [
        f"{'RULE ID':<12} {'SEVERITY':<10} {'CATEGORY':<10} TITLE",
        "-" * 78,
    ]
    for rule in ALL_RULES:
        lines.append(
            f"{rule.rule_id:<12} {rule.default_severity.value.upper():<10} "
            f"{rule.category:<10} {rule.title}"
        )
    return "\n".join(lines) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        sys.stdout.write(_format_rule_catalog())
        return 0

    if not args.config_file:
        parser.error("the following arguments are required: config_file (unless --list-rules is used)")

    policy = PolicyConfig(
        ignored_rules=_parse_ignored_rules(args.ignore),
        require_proxy=args.require_proxy,
        min_severity=Severity(args.min_severity),
        profile=AuditProfile(args.profile),
    )

    try:
        if args.config_file == "-":
            xml_content = sys.stdin.read()
            report = audit_xml_string(xml_content, source="<stdin>", policy=policy)
        else:
            report = audit_file(args.config_file, policy=policy)
    except XMLAuditParseError as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 2
    except OSError as exc:
        sys.stderr.write(f"Error reading input: {exc}\n")
        return 2

    use_color = (
        args.format == "text"
        and not args.no_color
        and args.output is None
        and sys.stdout.isatty()
    )
    rendered = format_report(report, fmt=args.format, use_color=use_color)

    if args.output is not None:
        try:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered, encoding="utf-8")
        except OSError as exc:
            sys.stderr.write(f"Error writing output file '{args.output}': {exc}\n")
            return 2
    else:
        sys.stdout.write(rendered)

    if args.fail_on != "none":
        threshold = Severity(args.fail_on)
        if report.has_findings_at_or_above(threshold):
            return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
