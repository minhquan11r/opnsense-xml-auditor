"""Tests for NAT DNS redirect and port-forwarding security rules."""

from __future__ import annotations

from opnsense_xml_auditor.engine import audit_xml_string
from opnsense_xml_auditor.models import Severity


def test_missing_nat_dns_redirect_triggers_nat001() -> None:
    xml = "<opnsense><nat><!-- MISSING NAT DNS REDIRECT PORT 53 --></nat></opnsense>"
    report = audit_xml_string(xml)
    nat001 = [f for f in report.findings if f.rule_id == "NAT-001"]
    assert len(nat001) == 1
    assert nat001[0].severity == Severity.HIGH


def test_valid_lan_dns_redirect_passes_nat001() -> None:
    xml = """
    <opnsense>
      <nat>
        <rule>
          <interface>lan</interface>
          <destination><port>53</port></destination>
          <target>127.0.0.1</target>
          <local-port>53</local-port>
        </rule>
      </nat>
    </opnsense>
    """
    report = audit_xml_string(xml)
    assert not any(f.rule_id == "NAT-001" for f in report.findings)
    assert any(p.rule_id == "NAT-001" for p in report.passed_checks)


def test_disabled_dns_redirect_still_triggers_nat001() -> None:
    xml = """
    <opnsense>
      <nat>
        <rule>
          <disabled>1</disabled>
          <interface>lan</interface>
          <destination><port>53</port></destination>
          <target>127.0.0.1</target>
          <local-port>53</local-port>
        </rule>
      </nat>
    </opnsense>
    """
    report = audit_xml_string(xml)
    assert any(f.rule_id == "NAT-001" for f in report.findings)


def test_wan_permissive_nat_port_forwards_trigger_nat002() -> None:
    xml = """
    <opnsense>
      <nat>
        <rule>
          <interface>wan</interface>
          <source><any/></source>
          <destination><network>wanip</network></destination>
          <target>198.51.100.50</target>
        </rule>
        <rule>
          <interface>wan</interface>
          <source><any/></source>
          <destination><port>3389</port></destination>
          <target>198.51.100.51</target>
          <local-port>3389</local-port>
        </rule>
        <outbound><mode>disabled</mode></outbound>
      </nat>
    </opnsense>
    """
    report = audit_xml_string(xml)
    nat002 = [f for f in report.findings if f.rule_id == "NAT-002"]
    nat003 = [f for f in report.findings if f.rule_id == "NAT-003"]
    assert len(nat002) == 2
    assert {f.severity for f in nat002} == {Severity.CRITICAL, Severity.HIGH}
    assert len(nat003) == 1
    assert nat003[0].severity == Severity.MEDIUM
