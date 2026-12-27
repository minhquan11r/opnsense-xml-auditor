"""Tests for audit profiles (strict vs homelab-double-nat)."""

from __future__ import annotations

import io
import json
import pytest

from opnsense_xml_auditor.cli import main
from opnsense_xml_auditor.engine import audit_xml_string
from opnsense_xml_auditor.models import (
    AuditProfile,
    AuditReport,
    Finding,
    PolicyConfig,
    Severity,
)


def test_homelab_double_nat_downgrades_fw006_and_sys003() -> None:
    xml = """
    <opnsense>
      <system>
        <user><name>root</name><password>[REDACTED]</password></user>
      </system>
      <interfaces>
        <wan><if>em0</if></wan>
      </interfaces>
    </opnsense>
    """
    strict_report = audit_xml_string(xml, policy=PolicyConfig(profile=AuditProfile.STRICT))
    homelab_report = audit_xml_string(
        xml, policy=PolicyConfig(profile=AuditProfile.HOMELAB_DOUBLE_NAT)
    )

    strict_by_id = {f.rule_id: f for f in strict_report.findings}
    homelab_by_id = {f.rule_id: f for f in homelab_report.findings}

    assert strict_by_id["FW-006"].severity == Severity.MEDIUM
    assert strict_by_id["SYS-003"].severity == Severity.MEDIUM

    assert homelab_by_id["FW-006"].severity == Severity.INFO
    assert homelab_by_id["SYS-003"].severity == Severity.LOW
    assert homelab_report.profile == "homelab-double-nat"


def test_homelab_double_nat_exempts_default_lan_allow_any_but_keeps_other_vlans() -> None:
    xml = """
    <opnsense>
      <interfaces>
        <lan><if>em1</if><descr>LAN</descr></lan>
        <opt5><if>em2</if><descr>GuestVLAN</descr></opt5>
      </interfaces>
      <filter>
        <rule>
          <interface>lan</interface>
          <type>pass</type>
          <source><any/></source>
          <destination><any/></destination>
          <descr>Default allow LAN to any rule</descr>
        </rule>
        <rule>
          <interface>opt5</interface>
          <type>pass</type>
          <source><any/></source>
          <destination><any/></destination>
          <descr>Guest allow any</descr>
        </rule>
      </filter>
    </opnsense>
    """
    strict_report = audit_xml_string(xml, policy=PolicyConfig(profile="strict"))
    homelab_report = audit_xml_string(
        xml, policy=PolicyConfig(profile="homelab-double-nat")
    )

    strict_fw003 = [f for f in strict_report.findings if f.rule_id == "FW-003"]
    homelab_fw003 = [f for f in homelab_report.findings if f.rule_id == "FW-003"]

    assert len(strict_fw003) == 2
    assert len(homelab_fw003) == 1
    assert "opt5" in homelab_fw003[0].evidence
    assert homelab_fw003[0].severity == Severity.MEDIUM


def test_homelab_double_nat_no_fw003_penalty_for_lan_only_default_rule() -> None:
    xml = """
    <opnsense>
      <system>
        <ssh><enabled>0</enabled></ssh>
        <webgui><protocol>https</protocol><interfaces>lan</interfaces></webgui>
        <user><name>netadmin</name><password>[REDACTED]</password></user>
      </system>
      <interfaces>
        <wan><blockpriv>1</blockpriv><blockbogons>1</blockbogons></wan>
        <lan><if>em1</if></lan>
      </interfaces>
      <filter>
        <rule>
          <interface>lan</interface>
          <type>pass</type>
          <source><any/></source>
          <destination><any/></destination>
          <descr>Default allow LAN to any rule</descr>
        </rule>
      </filter>
      <nat>
        <rule>
          <interface>lan</interface>
          <destination><port>53</port></destination>
          <target>127.0.0.1</target>
          <local-port>53</local-port>
        </rule>
      </nat>
      <sysctl>
        <item><tunable>net.isr.dispatch</tunable><value>direct</value></item>
        <item><tunable>net.inet.tcp.blackhole</tunable><value>2</value></item>
        <item><tunable>net.inet.udp.blackhole</tunable><value>1</value></item>
        <item><tunable>net.inet.icmp.drop_redirect</tunable><value>1</value></item>
        <item><tunable>net.inet.ip.redirect</tunable><value>0</value></item>
        <item><tunable>net.inet.tcp.drop_synfin</tunable><value>1</value></item>
        <item><tunable>security.bsd.see_other_uids</tunable><value>0</value></item>
        <item><tunable>security.bsd.see_other_gids</tunable><value>0</value></item>
      </sysctl>
    </opnsense>
    """
    strict_report = audit_xml_string(xml, policy=PolicyConfig(profile="strict"))
    homelab_report = audit_xml_string(
        xml, policy=PolicyConfig(profile="homelab-double-nat")
    )

    assert any(f.rule_id == "FW-003" for f in strict_report.findings)
    assert strict_report.score == 92

    assert not any(f.rule_id == "FW-003" for f in homelab_report.findings)
    assert any(p.rule_id == "FW-003" for p in homelab_report.passed_checks)
    assert homelab_report.score == 100


def test_homelab_double_nat_preserves_high_critical_severities() -> None:
    xml = """
    <opnsense>
      <system>
        <ssh><enabled>1</enabled></ssh>
        <user><name>root</name><password>[REDACTED]</password></user>
      </system>
      <interfaces>
        <wan><if>em0</if></wan>
        <opt1><if>wg0</if><descr>WireGuard</descr></opt1>
      </interfaces>
      <filter>
        <rule>
          <interface>wan</interface><type>pass</type><log/>
          <source><any/></source><destination><any/></destination>
          <descr>WAN allow any</descr>
        </rule>
        <rule>
          <interface>wg0</interface><type>pass</type><log/>
          <source><any/></source><destination><any/></destination>
          <descr>WG0 allow any</descr>
        </rule>
        <rule>
          <interface>opt1</interface><type>pass</type><log/>
          <source><network>198.51.100.0/24</network></source>
          <destination><any/></destination>
          <descr>Mapped opt1 VPN allow any</descr>
        </rule>
      </filter>
      <nat/>
    </opnsense>
    """
    report = audit_xml_string(
        xml, policy=PolicyConfig(profile=AuditProfile.HOMELAB_DOUBLE_NAT)
    )

    fw001 = [f for f in report.findings if f.rule_id == "FW-001"]
    fw002 = [f for f in report.findings if f.rule_id == "FW-002"]
    nat001 = [f for f in report.findings if f.rule_id == "NAT-001"]
    sys001 = [f for f in report.findings if f.rule_id == "SYS-001"]
    fw006 = [f for f in report.findings if f.rule_id == "FW-006"]
    sys003 = [f for f in report.findings if f.rule_id == "SYS-003"]

    assert len(fw001) == 1 and fw001[0].severity == Severity.CRITICAL
    assert len(fw002) == 2 and all(f.severity == Severity.HIGH for f in fw002)
    assert len(nat001) == 1 and nat001[0].severity == Severity.HIGH
    assert len(sys001) == 1 and sys001[0].severity == Severity.HIGH
    assert len(fw006) == 1 and fw006[0].severity == Severity.INFO
    assert len(sys003) == 1 and sys003[0].severity == Severity.LOW


def test_homelab_double_nat_caps_sysctl003_score_deduction_at_5() -> None:
    findings = [
        Finding(
            rule_id="SYSCTL-003",
            title="Missing Recommended Security Sysctl Hardening Tunables",
            severity=Severity.LOW,
            category="sysctl",
            xpath=f"/opnsense/sysctl/item[{idx}]",
            message=f"Missing tunable #{idx}",
            remediation="Pin tunable.",
        )
        for idx in range(1, 5)
    ]

    strict_report = AuditReport(
        source="<memory>",
        findings=findings,
        profile=AuditProfile.STRICT.value,
    )
    homelab_report = AuditReport(
        source="<memory>",
        findings=findings,
        profile=AuditProfile.HOMELAB_DOUBLE_NAT.value,
    )

    # 4 * LOW (3 each) = 12 points under strict; capped at 5 points under homelab-double-nat
    assert strict_report.score == 88
    assert homelab_report.score == 95
    assert homelab_report.filtered(Severity.LOW).score == 95


def test_cli_homelab_double_nat_clean_homelab_passes_with_high_score(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    homelab_xml = """<?xml version="1.0"?>
    <opnsense>
      <system>
        <ssh>
          <enabled>1</enabled>
          <permitrootlogin>0</permitrootlogin>
          <passwordauth>0</passwordauth>
          <interfaces>lan</interfaces>
        </ssh>
        <webgui><protocol>https</protocol><interfaces>lan</interfaces></webgui>
        <user><name>root</name><password>[REDACTED]</password></user>
      </system>
      <interfaces>
        <wan><if>em0</if></wan>
        <lan><if>em1</if></lan>
        <opt1><if>wg0</if></opt1>
      </interfaces>
      <filter>
        <rule>
          <interface>lan</interface><type>pass</type>
          <source><any/></source><destination><any/></destination>
          <descr>Default allow LAN to any rule</descr>
        </rule>
        <rule>
          <interface>opt1</interface><type>pass</type><log/>
          <source><network>198.51.100.0/24</network></source>
          <destination><network>192.0.2.0/24</network><port>443</port></destination>
          <descr>Scoped WireGuard access</descr>
        </rule>
      </filter>
      <nat>
        <rule>
          <interface>lan</interface>
          <destination><port>53</port></destination>
          <target>127.0.0.1</target>
          <local-port>53</local-port>
        </rule>
      </nat>
      <sysctl/>
      <OPNsense><proxy><general><enabled>0</enabled></general></proxy></OPNsense>
    </opnsense>
    """
    monkeypatch.setattr("sys.stdin", io.StringIO(homelab_xml))
    code = main(["-", "--profile", "homelab-double-nat", "--format", "json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["profile"] == "homelab-double-nat"
    # Only FW-006 (INFO=0), SYS-003 (LOW=3), SYSCTL-003 (LOW=3, capped<=5) -> score 94 (Grade A)
    assert payload["summary"]["score"] == 94
    assert payload["summary"]["grade"] == "A"
    by_id = {f["rule_id"]: f for f in payload["findings"]}
    assert "FW-003" not in by_id
    assert by_id["FW-006"]["severity"] == "info"
    assert by_id["SYS-003"]["severity"] == "low"
    assert by_id["SYSCTL-003"]["severity"] == "low"
