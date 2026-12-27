"""Tests for firewall filter rules and WAN interface protections."""

from __future__ import annotations

from opnsense_xml_auditor.engine import audit_xml_string
from opnsense_xml_auditor.models import Severity


def test_wan_and_wg0_allow_any_rules() -> None:
    xml = """
    <opnsense>
      <filter>
        <rule>
          <interface>wan</interface><type>pass</type>
          <source><any/></source><destination><any/></destination>
          <descr>INSECURE WAN ALLOW ANY</descr>
        </rule>
        <rule>
          <interface>wg0</interface><type>pass</type>
          <source><any/></source><destination><any/></destination>
          <descr>INSECURE WG0 ALLOW ANY</descr>
        </rule>
      </filter>
    </opnsense>
    """
    report = audit_xml_string(xml)
    fw001 = [f for f in report.findings if f.rule_id == "FW-001"]
    fw002 = [f for f in report.findings if f.rule_id == "FW-002"]
    fw005 = [f for f in report.findings if f.rule_id == "FW-005"]
    assert len(fw001) == 1 and fw001[0].severity == Severity.CRITICAL
    assert len(fw002) == 1 and fw002[0].severity == Severity.HIGH
    assert len(fw005) == 2 and all(f.severity == Severity.LOW for f in fw005)


def test_disabled_and_block_rules_are_ignored() -> None:
    xml = """
    <opnsense>
      <filter>
        <rule>
          <disabled/>
          <interface>wan</interface><type>pass</type>
          <source><any/></source><destination><any/></destination>
        </rule>
        <rule>
          <interface>wan</interface><type>block</type>
          <source><any/></source><destination><any/></destination>
        </rule>
      </filter>
    </opnsense>
    """
    report = audit_xml_string(xml)
    assert not any(f.rule_id.startswith("FW-") for f in report.findings)
    assert any(p.rule_id == "FW-001" for p in report.passed_checks)
    assert any(p.rule_id == "FW-002" for p in report.passed_checks)


def test_lan_allow_any_triggers_fw003() -> None:
    xml = """
    <opnsense>
      <filter>
        <rule>
          <interface>lan</interface><type>pass</type>
          <source><any/></source><destination><any/></destination>
        </rule>
      </filter>
    </opnsense>
    """
    report = audit_xml_string(xml)
    fw003 = [f for f in report.findings if f.rule_id == "FW-003"]
    assert len(fw003) == 1
    assert fw003[0].severity == Severity.MEDIUM


def test_wan_sensitive_port_exposure_triggers_fw004() -> None:
    xml = """
    <opnsense>
      <filter>
        <rule>
          <interface>wan</interface><type>pass</type><log/>
          <source><any/></source>
          <destination><network>wanip</network><port>22</port></destination>
          <descr>Exposed SSH</descr>
        </rule>
      </filter>
    </opnsense>
    """
    report = audit_xml_string(xml)
    fw004 = [f for f in report.findings if f.rule_id == "FW-004"]
    assert len(fw004) == 1
    assert fw004[0].severity == Severity.HIGH


def test_wan_missing_blockpriv_and_blockbogons_triggers_fw006() -> None:
    xml = """
    <opnsense>
      <interfaces>
        <wan><if>em0</if></wan>
      </interfaces>
    </opnsense>
    """
    report = audit_xml_string(xml)
    fw006 = [f for f in report.findings if f.rule_id == "FW-006"]
    assert len(fw006) == 1
    assert "blockpriv" in fw006[0].message
    assert "blockbogons" in fw006[0].message


def test_wan_icmp_and_ipv6_icmp_allow_any_downgraded_to_low() -> None:
    xml = """
    <opnsense>
      <filter>
        <rule>
          <interface>wan</interface>
          <type>pass</type>
          <protocol>icmp</protocol>
          <log/>
          <source><any/></source>
          <destination><any/></destination>
          <descr>Allow WAN ICMP</descr>
        </rule>
        <rule>
          <interface>wan</interface>
          <type>pass</type>
          <protocol>ipv6-icmp</protocol>
          <log/>
          <source><any/></source>
          <destination><any/></destination>
          <descr>Allow WAN ICMPv6</descr>
        </rule>
      </filter>
    </opnsense>
    """
    report = audit_xml_string(xml)
    fw001 = [f for f in report.findings if f.rule_id == "FW-001"]
    assert len(fw001) == 2
    assert all(f.severity in {Severity.LOW, Severity.INFO} for f in fw001)
    assert all(f.severity != Severity.CRITICAL for f in fw001)
    assert report.severity_counts["critical"] == 0


def test_optx_mapped_vpn_interfaces_audited_by_fw002() -> None:
    xml = """
    <opnsense>
      <interfaces>
        <opt1><if>wg0</if><descr>WireGuard</descr></opt1>
        <opt2><if>ovpns1</if><descr>OpenVPN</descr></opt2>
        <opt3><if>enc0</if><descr>IPsec</descr></opt3>
        <opt4><if>tailscale0</if><descr>Tailscale</descr></opt4>
        <opt5><if>em2</if><descr>GuestLAN</descr></opt5>
      </interfaces>
      <filter>
        <rule>
          <interface>opt1</interface><type>pass</type><log/>
          <source><any/></source><destination><any/></destination>
          <descr>WG opt1 allow any</descr>
        </rule>
        <rule>
          <interface>opt2</interface><type>pass</type><log/>
          <source><network>198.51.100.0/24</network></source>
          <destination><any/></destination>
          <descr>OpenVPN broad subnet to any</descr>
        </rule>
        <rule>
          <interface>opt3</interface><type>pass</type><log/>
          <source><address>VPN_Clients</address></source>
          <destination><any/></destination>
          <descr>IPsec alias to any</descr>
        </rule>
        <rule>
          <interface>opt4</interface><type>pass</type>
          <source><network>opt4</network></source>
          <destination><any/></destination>
          <descr>Tailscale net to any without log</descr>
        </rule>
        <rule>
          <interface>opt5</interface><type>pass</type>
          <source><any/></source><destination><any/></destination>
          <descr>Non-VPN opt5 allow any</descr>
        </rule>
      </filter>
    </opnsense>
    """
    report = audit_xml_string(xml)
    fw002 = [f for f in report.findings if f.rule_id == "FW-002"]
    fw003 = [f for f in report.findings if f.rule_id == "FW-003"]
    fw005 = [f for f in report.findings if f.rule_id == "FW-005"]

    assert len(fw002) == 4
    assert all(f.severity == Severity.HIGH for f in fw002)
    evidences = " | ".join(f.evidence for f in fw002)
    assert "opt1 (wg0)" in evidences
    assert "opt2 (ovpns1)" in evidences
    assert "opt3 (enc0)" in evidences
    assert "opt4 (tailscale0)" in evidences

    # Non-VPN opt5 stays FW-003 (MEDIUM)
    assert len(fw003) == 1
    assert fw003[0].severity == Severity.MEDIUM
    assert "opt5" in fw003[0].evidence

    # opt4 (tailscale0) had no <log/> so FW-005 flags it, not opt5
    assert len(fw005) == 1
    assert "opt4 (tailscale0)" in fw005[0].evidence


def test_vpn_narrow_source_or_restricted_dest_passes_fw002() -> None:
    xml = """
    <opnsense>
      <interfaces>
        <opt1><if>wg0</if></opt1>
      </interfaces>
      <filter>
        <rule>
          <interface>opt1</interface><type>pass</type><log/>
          <source><network>203.0.113.10/32</network></source>
          <destination><any/></destination>
          <descr>Single admin host over VPN</descr>
        </rule>
        <rule>
          <interface>opt1</interface><type>pass</type><log/>
          <source><network>198.51.100.0/24</network></source>
          <destination><network>192.0.2.0/24</network></destination>
          <descr>VPN subnet to specific destination subnet</descr>
        </rule>
        <rule>
          <interface>opt1</interface><type>pass</type><log/>
          <source><address>VPN_Clients</address></source>
          <destination><any/><port>443</port></destination>
          <descr>VPN alias HTTPS only</descr>
        </rule>
      </filter>
    </opnsense>
    """
    report = audit_xml_string(xml)
    assert not any(f.rule_id == "FW-002" for f in report.findings)
    assert any(p.rule_id == "FW-002" for p in report.passed_checks)
