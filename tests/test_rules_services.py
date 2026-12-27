"""Tests for OPNsense proxy and service audit rules."""

from __future__ import annotations

from opnsense_xml_auditor.engine import audit_xml_string
from opnsense_xml_auditor.models import PolicyConfig, Severity


def test_proxy_disabled_passes_by_default() -> None:
    xml = """
    <opnsense>
      <OPNsense><proxy><general><enabled>0</enabled></general></proxy></OPNsense>
    </opnsense>
    """
    report = audit_xml_string(xml)
    assert not any(f.rule_id.startswith("SVC-") for f in report.findings)
    assert any(p.rule_id == "SVC-001" for p in report.passed_checks)


def test_proxy_disabled_fails_when_require_proxy_enabled() -> None:
    xml = """
    <opnsense>
      <OPNsense><proxy><general><enabled>0</enabled></general></proxy></OPNsense>
    </opnsense>
    """
    report = audit_xml_string(xml, policy=PolicyConfig(require_proxy=True))
    svc001 = [f for f in report.findings if f.rule_id == "SVC-001"]
    assert len(svc001) == 1
    assert svc001[0].severity == Severity.MEDIUM


def test_proxy_enabled_on_wan_without_auth_or_logging() -> None:
    xml = """
    <opnsense>
      <OPNsense>
        <proxy>
          <general><enabled>1</enabled></general>
          <forward><interfaces>wan,lan</interfaces></forward>
          <authentication><method></method></authentication>
          <logging><enable><accessLog>0</accessLog></enable></logging>
        </proxy>
      </OPNsense>
    </opnsense>
    """
    report = audit_xml_string(xml)
    by_id = {f.rule_id: f for f in report.findings}
    assert by_id["SVC-002"].severity == Severity.CRITICAL
    assert by_id["SVC-003"].severity == Severity.MEDIUM
    assert by_id["SVC-004"].severity == Severity.LOW


def test_proxy_enabled_hardened_passes() -> None:
    xml = """
    <opnsense>
      <OPNsense>
        <proxy>
          <general><enabled>1</enabled></general>
          <forward><interfaces>lan</interfaces></forward>
          <authentication><method>Local Database</method></authentication>
          <logging><enable><accessLog>1</accessLog></enable></logging>
        </proxy>
      </OPNsense>
    </opnsense>
    """
    report = audit_xml_string(xml)
    assert not any(f.rule_id.startswith("SVC-") for f in report.findings)
    assert any(p.rule_id == "SVC-001" for p in report.passed_checks)
