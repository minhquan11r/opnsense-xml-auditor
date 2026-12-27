"""NAT port forwarding, DNS redirect enforcement, and outbound NAT checks."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from opnsense_xml_auditor.models import (
    Finding,
    PassedCheck,
    PolicyConfig,
    RuleMetadata,
    Severity,
)
from opnsense_xml_auditor.parser import child_text, is_flag_enabled, split_csv_lower

RULE_METADATA: list[RuleMetadata] = [
    RuleMetadata(
        rule_id="NAT-001",
        title="Missing NAT DNS Redirect (Port 53)",
        category="nat",
        default_severity=Severity.HIGH,
        description=(
            "Verifies that a NAT port-forward redirect rule intercepts outbound "
            "DNS (port 53) traffic to the local resolver to prevent DNS bypass/leaks."
        ),
    ),
    RuleMetadata(
        rule_id="NAT-002",
        title="Overly Permissive Inbound WAN NAT Port Forward",
        category="nat",
        default_severity=Severity.HIGH,
        description=(
            "Flags active WAN NAT port-forward rules exposing all ports or sensitive "
            "services to any source address."
        ),
    ),
    RuleMetadata(
        rule_id="NAT-003",
        title="Outbound NAT Disabled",
        category="nat",
        default_severity=Severity.MEDIUM,
        description="Flags configurations where outbound NAT mode is explicitly disabled.",
    ),
]

_DANGEROUS_NAT_PORTS = frozenset({"22", "23", "445", "3306", "3389", "5432", "5900", "ssh", "rdp"})


def _port_matches_dns(port_text: str) -> bool:
    """Return True if a port specification covers DNS port 53."""
    val = port_text.strip().lower()
    if not val:
        return False
    if val in {"53", "dns", "domain"}:
        return True
    if "-" in val:
        parts = val.split("-", 1)
        if parts[0].isdigit() and parts[1].isdigit():
            return int(parts[0]) <= 53 <= int(parts[1])
    return False


def _is_dns_redirect_rule(rule: ET.Element) -> bool:
    """Detect an active NAT port-forward rule redirecting DNS port 53."""
    if is_flag_enabled(rule, "disabled"):
        return False

    dest = rule.find("destination")
    if dest is None:
        return False

    dst_port = child_text(dest, "port")
    if not _port_matches_dns(dst_port):
        return False

    # A redirect typically specifies a target (e.g. 127.0.0.1 / firewall IP)
    # and/or local-port (e.g. 53) and is on an internal interface (not WAN).
    interfaces = split_csv_lower(child_text(rule, "interface"))
    if interfaces and all(i == "wan" or i.startswith("wan") for i in interfaces):
        return False

    target = child_text(rule, "target")
    local_port = child_text(rule, "local-port")
    return bool(target or local_port)


def audit_nat(
    root: ET.Element, policy: PolicyConfig
) -> tuple[list[Finding], list[PassedCheck]]:
    """Run NAT security checks including DNS port 53 redirect enforcement."""
    findings: list[Finding] = []
    passed: list[PassedCheck] = []

    nat = root.find("nat")
    rules = nat.findall("rule") if nat is not None else []

    has_dns_redirect = any(_is_dns_redirect_rule(r) for r in rules)
    if not has_dns_redirect:
        findings.append(
            Finding(
                rule_id="NAT-001",
                title="Missing NAT DNS Redirect (Port 53)",
                severity=Severity.HIGH,
                category="nat",
                xpath="/opnsense/nat",
                message=(
                    "No active NAT port-forward rule redirects outbound DNS (port 53) "
                    "traffic to the local firewall resolver."
                ),
                evidence=f"nat_rules_count={len(rules)}, dns_port_53_redirect=false",
                remediation=(
                    "Add a NAT port-forward rule on internal interfaces (e.g., LAN/VLAN/WG) "
                    "matching TCP/UDP destination port 53 (inverted firewall address) and "
                    "redirecting to <target>127.0.0.1</target> <local-port>53</local-port> "
                    "to enforce local DNS filtering and prevent rogue DNS leaks."
                ),
            )
        )
    else:
        passed.append(
            PassedCheck(
                rule_id="NAT-001",
                title="NAT DNS Redirect (Port 53)",
                category="nat",
                detail="Active NAT port-forward rule redirects DNS port 53 traffic.",
            )
        )

    for idx, rule in enumerate(rules, start=1):
        if is_flag_enabled(rule, "disabled"):
            continue
        interfaces = split_csv_lower(child_text(rule, "interface"))
        if not any(i == "wan" or i.startswith("wan") for i in interfaces):
            continue

        source = rule.find("source")
        src_any = source is None or source.find("any") is not None
        dest = rule.find("destination")
        dst_port = child_text(dest, "port").lower() if dest is not None else ""
        target = child_text(rule, "target")
        xpath = f"/opnsense/nat/rule[{idx}]"

        if src_any and not dst_port:
            findings.append(
                Finding(
                    rule_id="NAT-002",
                    title="Overly Permissive Inbound WAN NAT Port Forward",
                    severity=Severity.CRITICAL,
                    category="nat",
                    xpath=xpath,
                    message=(
                        f"WAN NAT rule forwards ALL ports from ANY source to '{target or 'unknown'}'."
                    ),
                    evidence=f"interface={','.join(interfaces)}, source=any, port=any, target={target}",
                    remediation="Restrict WAN NAT port forwards to specific ports and trusted sources.",
                )
            )
        elif src_any and dst_port in _DANGEROUS_NAT_PORTS:
            findings.append(
                Finding(
                    rule_id="NAT-002",
                    title="Overly Permissive Inbound WAN NAT Port Forward",
                    severity=Severity.HIGH,
                    category="nat",
                    xpath=xpath,
                    message=(
                        f"WAN NAT rule forwards sensitive port '{dst_port}' from ANY source "
                        f"to '{target or 'unknown'}'."
                    ),
                    evidence=f"interface={','.join(interfaces)}, source=any, port={dst_port}, target={target}",
                    remediation=(
                        "Avoid forwarding administrative or database ports directly from the "
                        "internet; use a VPN or restrict source IP allowlists."
                    ),
                )
            )

    if nat is not None:
        outbound = nat.find("outbound")
        if outbound is not None and child_text(outbound, "mode").lower() == "disabled":
            findings.append(
                Finding(
                    rule_id="NAT-003",
                    title="Outbound NAT Disabled",
                    severity=Severity.MEDIUM,
                    category="nat",
                    xpath="/opnsense/nat/outbound/mode",
                    message="Outbound NAT mode is explicitly disabled.",
                    evidence="mode=disabled",
                    remediation=(
                        "Verify whether outbound NAT should be set to 'automatic' or 'hybrid' "
                        "unless operating as a pure routed/transparent firewall."
                    ),
                )
            )

    return findings, passed
