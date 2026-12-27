"""Tests for system, SSH, user, and WebGUI security rules."""

from __future__ import annotations

from opnsense_xml_auditor.engine import audit_xml_string
from opnsense_xml_auditor.models import Severity


def test_ssh_enabled_unhardened_triggers_sys001() -> None:
    xml = """
    <opnsense>
      <system><ssh><enabled>enabled</enabled></ssh></system>
    </opnsense>
    """
    report = audit_xml_string(xml)
    sys001 = [f for f in report.findings if f.rule_id == "SYS-001"]
    assert len(sys001) == 1
    assert sys001[0].severity == Severity.HIGH
    assert "root SSH login" in sys001[0].message
    assert "password authentication" in sys001[0].message


def test_ssh_bound_to_wan_triggers_critical_sys002() -> None:
    xml = """
    <opnsense>
      <system>
        <ssh>
          <enabled>1</enabled>
          <permitrootlogin>0</permitrootlogin>
          <passwordauth>0</passwordauth>
          <interfaces>wan,lan</interfaces>
        </ssh>
      </system>
    </opnsense>
    """
    report = audit_xml_string(xml)
    sys002 = [f for f in report.findings if f.rule_id == "SYS-002"]
    assert len(sys002) == 1
    assert sys002[0].severity == Severity.CRITICAL


def test_ssh_disabled_passes_sys001() -> None:
    xml = """
    <opnsense>
      <system><ssh><enabled>0</enabled></ssh></system>
    </opnsense>
    """
    report = audit_xml_string(xml)
    assert not any(f.rule_id in {"SYS-001", "SYS-002"} for f in report.findings)
    assert any(p.rule_id == "SYS-001" for p in report.passed_checks)


def test_active_root_and_plaintext_password() -> None:
    xml = """
    <opnsense>
      <system>
        <user><name>root</name><password>hunter2</password></user>
      </system>
    </opnsense>
    """
    report = audit_xml_string(xml)
    by_id = {f.rule_id: f for f in report.findings}
    assert "SYS-003" in by_id
    assert by_id["SYS-003"].severity == Severity.MEDIUM
    assert "SYS-004" in by_id
    assert by_id["SYS-004"].severity == Severity.CRITICAL


def test_redacted_password_does_not_false_positive_sys004() -> None:
    xml = """
    <opnsense>
      <system>
        <user><name>netadmin</name><password>[REDACTED]</password></user>
      </system>
    </opnsense>
    """
    report = audit_xml_string(xml)
    assert not any(f.rule_id == "SYS-004" for f in report.findings)
    assert any(p.rule_id == "SYS-004" for p in report.passed_checks)


def test_empty_password_triggers_high_sys004() -> None:
    xml = """
    <opnsense>
      <system>
        <user><name>netadmin</name><password></password></user>
      </system>
    </opnsense>
    """
    report = audit_xml_string(xml)
    sys004 = [f for f in report.findings if f.rule_id == "SYS-004"]
    assert len(sys004) == 1
    assert sys004[0].severity == Severity.HIGH


def test_insecure_webgui_checks() -> None:
    xml = """
    <opnsense>
      <system>
        <webgui>
          <protocol>http</protocol>
          <interfaces>wan</interfaces>
          <nodnsrebindcheck/>
          <nohttpreferercheck/>
        </webgui>
      </system>
    </opnsense>
    """
    report = audit_xml_string(xml)
    sys005 = [f for f in report.findings if f.rule_id == "SYS-005"]
    assert len(sys005) == 4
    severities = {f.severity for f in sys005}
    assert Severity.CRITICAL in severities
    assert Severity.HIGH in severities
    assert Severity.MEDIUM in severities
