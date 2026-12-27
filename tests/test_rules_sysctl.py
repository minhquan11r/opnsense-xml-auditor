"""Tests for kernel sysctl tunable security rules."""

from __future__ import annotations

from opnsense_xml_auditor.engine import audit_xml_string
from opnsense_xml_auditor.models import Severity


def test_net_isr_dispatch_deferred_triggers_sysctl001() -> None:
    xml = """
    <opnsense>
      <sysctl>
        <item><tunable>net.isr.dispatch</tunable><value>deferred</value></item>
      </sysctl>
    </opnsense>
    """
    report = audit_xml_string(xml)
    s001 = [f for f in report.findings if f.rule_id == "SYSCTL-001"]
    s003 = [f for f in report.findings if f.rule_id == "SYSCTL-003"]
    assert len(s001) == 1
    assert s001[0].severity == Severity.MEDIUM
    assert "deferred" in s001[0].message
    assert len(s003) == 1
    assert s003[0].severity == Severity.LOW


def test_insecure_sysctl_override_triggers_sysctl002() -> None:
    xml = """
    <opnsense>
      <sysctl>
        <item><tunable>net.isr.dispatch</tunable><value>direct</value></item>
        <item><tunable>net.inet.ip.redirect</tunable><value>1</value></item>
      </sysctl>
    </opnsense>
    """
    report = audit_xml_string(xml)
    assert any(p.rule_id == "SYSCTL-001" for p in report.passed_checks)
    s002 = [f for f in report.findings if f.rule_id == "SYSCTL-002"]
    assert len(s002) == 1
    assert s002[0].severity == Severity.MEDIUM
    assert "net.inet.ip.redirect" in s002[0].message


def test_sysctl_default_values_not_flagged_as_sysctl002_suggests_pinning() -> None:
    xml = """
    <opnsense>
      <sysctl>
        <item><tunable>net.isr.dispatch</tunable><value>default</value></item>
        <item><tunable>net.inet.tcp.blackhole</tunable><value>default</value></item>
        <item><tunable>net.inet.udp.blackhole</tunable><value>default</value></item>
        <item><tunable>net.inet.icmp.drop_redirect</tunable><value>1</value></item>
        <item><tunable>net.inet.ip.redirect</tunable><value>0</value></item>
        <item><tunable>net.inet.tcp.drop_synfin</tunable><value>1</value></item>
        <item><tunable>security.bsd.see_other_uids</tunable><value>0</value></item>
        <item><tunable>security.bsd.see_other_gids</tunable><value>0</value></item>
      </sysctl>
    </opnsense>
    """
    report = audit_xml_string(xml)
    assert any(p.rule_id == "SYSCTL-001" for p in report.passed_checks)
    assert not any(f.rule_id == "SYSCTL-001" for f in report.findings)
    assert not any(f.rule_id == "SYSCTL-002" for f in report.findings)

    s003 = [f for f in report.findings if f.rule_id == "SYSCTL-003"]
    assert len(s003) == 1
    assert s003[0].severity == Severity.LOW
    assert "default" in s003[0].message.lower()
    assert "net.inet.tcp.blackhole=2" in s003[0].message
    assert "net.inet.udp.blackhole=1" in s003[0].message


def test_sysctl_mixed_default_missing_and_insecure() -> None:
    xml = """
    <opnsense>
      <sysctl>
        <item><tunable>net.inet.tcp.blackhole</tunable><value>default</value></item>
        <item><tunable>net.inet.ip.redirect</tunable><value>1</value></item>
      </sysctl>
    </opnsense>
    """
    report = audit_xml_string(xml)
    s002 = [f for f in report.findings if f.rule_id == "SYSCTL-002"]
    s003 = [f for f in report.findings if f.rule_id == "SYSCTL-003"]

    assert len(s002) == 1
    assert s002[0].severity == Severity.MEDIUM
    assert "net.inet.ip.redirect" in s002[0].message
    assert "net.inet.tcp.blackhole" not in s002[0].message

    assert len(s003) == 1
    assert s003[0].severity == Severity.LOW
    assert "net.inet.tcp.blackhole=2" in s003[0].message
    assert "default_count=1" in s003[0].evidence
    assert "missing_count=5" in s003[0].evidence
