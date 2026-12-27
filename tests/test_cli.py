"""End-to-end engine, sample config, formatter, and CLI tests."""

from __future__ import annotations

import io
import json
from pathlib import Path
import pytest

from opnsense_xml_auditor import __version__
from opnsense_xml_auditor.cli import main
from opnsense_xml_auditor.engine import audit_file, audit_xml_string
from opnsense_xml_auditor.models import PolicyConfig, Severity


def test_sample_opnsense_config_findings(sample_config_path: Path) -> None:
    report = audit_file(sample_config_path)
    rule_ids = {f.rule_id for f in report.findings}

    # Every security issue seeded in sample_opnsense_config.xml must be detected
    assert "FW-001" in rule_ids       # INSECURE WAN ALLOW ANY
    assert "FW-002" in rule_ids       # INSECURE WG0 ALLOW ANY
    assert "NAT-001" in rule_ids      # MISSING NAT DNS REDIRECT PORT 53
    assert "SYS-001" in rule_ids      # SSH enabled without hardening
    assert "SYS-003" in rule_ids      # Active root user
    assert "SYSCTL-001" in rule_ids   # net.isr.dispatch=deferred
    assert "SYSCTL-003" in rule_ids   # Missing security sysctl baseline
    assert "FW-005" in rule_ids       # WAN/WG0 pass rules missing <log/>

    # Proxy disabled (<enabled>0</enabled>) should register as passed
    passed_ids = {p.rule_id for p in report.passed_checks}
    assert "SVC-001" in passed_ids
    assert "SYS-004" in passed_ids  # [REDACTED] password not flagged as plaintext

    assert report.severity_counts["critical"] >= 1
    assert report.grade == "F"


def test_hardened_config_scores_100(hardened_config_xml: str) -> None:
    report = audit_xml_string(hardened_config_xml)
    assert report.findings == []
    assert report.score == 100
    assert report.grade == "A"
    assert len(report.passed_checks) >= 8


def test_cli_json_output_and_exit_code_1(
    sample_config_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main([str(sample_config_path), "--format", "json"])
    assert code == 1
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert payload["summary"]["total_findings"] >= 8
    assert payload["summary"]["severity_counts"]["critical"] == 1
    assert payload["summary"]["grade"] == "F"


def test_cli_markdown_and_output_file(
    sample_config_path: Path, tmp_path: Path
) -> None:
    out_file = tmp_path / "audit.md"
    code = main(
        [
            str(sample_config_path),
            "--format",
            "markdown",
            "-o",
            str(out_file),
            "--fail-on",
            "none",
        ]
    )
    assert code == 0
    content = out_file.read_text(encoding="utf-8")
    assert "# OPNsense XML Security Audit Report" in content
    assert "`FW-001`" in content
    assert "`NAT-001`" in content
    assert "`SYSCTL-001`" in content


def test_cli_sarif_output(
    sample_config_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main([str(sample_config_path), "--format", "sarif", "--fail-on", "none"])
    assert code == 0
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0"
    results = sarif["runs"][0]["results"]
    assert any(r["ruleId"] == "FW-001" and r["level"] == "error" for r in results)


def test_cli_ignore_and_min_severity(
    sample_config_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main(
        [
            str(sample_config_path),
            "--format",
            "json",
            "--min-severity",
            "high",
            "--ignore",
            "FW-001,NAT-001",
            "--fail-on",
            "critical",
        ]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    returned_ids = {f["rule_id"] for f in payload["findings"]}
    assert "FW-001" not in returned_ids
    assert "NAT-001" not in returned_ids
    assert "FW-002" in returned_ids
    assert all(f["severity"] in {"high", "critical"} for f in payload["findings"])


def test_cli_stdin_hardened_passes_exit_0(
    hardened_config_xml: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO(hardened_config_xml))
    code = main(["-", "--no-color"])
    assert code == 0
    out = capsys.readouterr().out
    assert "100/100 (Grade A)" in out
    assert "No security findings detected." in out


def test_cli_list_rules(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["--list-rules"])
    assert code == 0
    out = capsys.readouterr().out
    assert "FW-001" in out
    assert "NAT-001" in out
    assert "SYSCTL-001" in out
    assert "SVC-001" in out


def test_cli_error_exit_code_2_on_missing_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main([str(tmp_path / "missing.xml")])
    assert code == 2
    err = capsys.readouterr().err
    assert "Error:" in err


def test_policy_ignore_case_insensitive() -> None:
    xml = "<opnsense><nat/></opnsense>"
    report = audit_xml_string(
        xml, policy=PolicyConfig(ignored_rules=frozenset({"nat-001", "sysctl-003"}))
    )
    assert report.findings == []
    assert report.ignored_rules == ["NAT-001", "SYSCTL-003"]


def test_package_version_is_0_3_0(
    sample_config_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert __version__ == "0.3.0"
    code = main([str(sample_config_path), "--format", "sarif", "--fail-on", "none"])
    assert code == 0
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["runs"][0]["tool"]["driver"]["version"] == "0.3.0"


def test_cli_profile_homelab_double_nat_json_and_exit_code(
    sample_config_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main(
        [
            str(sample_config_path),
            "--profile",
            "homelab-double-nat",
            "--format",
            "json",
        ]
    )
    # HIGH/CRITICAL findings (FW-001, FW-002, NAT-001, SYS-001) still fail default --fail-on high
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["profile"] == "homelab-double-nat"
    by_id = {f["rule_id"]: f for f in payload["findings"]}
    assert by_id["SYS-003"]["severity"] == "low"
    assert by_id["FW-001"]["severity"] == "critical"
    assert by_id["FW-002"]["severity"] == "high"
    assert by_id["NAT-001"]["severity"] == "high"
    assert by_id["SYS-001"]["severity"] == "high"


def test_cli_rejects_unknown_profile(
    sample_config_path: Path,
) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main([str(sample_config_path), "--profile", "invalid-profile"])
    assert excinfo.value.code == 2
