"""Firewall filter rule and interface protection checks."""

from __future__ import annotations

import ipaddress
import re
import xml.etree.ElementTree as ET

from opnsense_xml_auditor.models import (
    AuditProfile,
    Finding,
    PassedCheck,
    PolicyConfig,
    RuleMetadata,
    Severity,
)
from opnsense_xml_auditor.parser import child_text, is_flag_enabled, split_csv_lower

RULE_METADATA: list[RuleMetadata] = [
    RuleMetadata(
        rule_id="FW-001",
        title="Overly Permissive WAN Allow-Any Firewall Rule",
        category="firewall",
        default_severity=Severity.CRITICAL,
        description=(
            "Flags active WAN pass rules allowing unrestricted source=any to "
            "destination=any traffic (downgraded to LOW for icmp/ipv6-icmp)."
        ),
    ),
    RuleMetadata(
        rule_id="FW-002",
        title="Overly Permissive VPN/WireGuard Allow-Any Firewall Rule",
        category="firewall",
        default_severity=Severity.HIGH,
        description=(
            "Flags active VPN/WireGuard (wg*, ovpn*, enc*, tailscale*, or mapped "
            "optX) pass rules allowing unrestricted any/broad subnet/alias source "
            "to destination=any traffic."
        ),
    ),
    RuleMetadata(
        rule_id="FW-003",
        title="Overly Permissive Internal Allow-Any Firewall Rule",
        category="firewall",
        default_severity=Severity.MEDIUM,
        description=(
            "Flags active internal/other interface pass rules allowing unrestricted "
            "source=any to destination=any without port restrictions."
        ),
    ),
    RuleMetadata(
        rule_id="FW-004",
        title="WAN Rule Exposes Sensitive Management Port",
        category="firewall",
        default_severity=Severity.HIGH,
        description=(
            "Flags WAN pass rules permitting any source to reach sensitive "
            "management or administrative ports (SSH, RDP, WebGUI, etc.)."
        ),
    ),
    RuleMetadata(
        rule_id="FW-005",
        title="WAN/VPN Pass Rule Missing Traffic Logging",
        category="firewall",
        default_severity=Severity.LOW,
        description=(
            "Flags WAN or VPN pass rules that do not enable <log/> for visibility "
            "and incident forensics."
        ),
    ),
    RuleMetadata(
        rule_id="FW-006",
        title="WAN Interface Missing Bogon or Private Network Blocking",
        category="firewall",
        default_severity=Severity.MEDIUM,
        description=(
            "Flags WAN interface configurations lacking <blockpriv> or <blockbogons>."
        ),
    ),
]

_VPN_IFACE_RE = re.compile(
    r"^(wg\d*|tun_wg\d*|wireguard.*|ovpn.*|openvpn.*|ipsec.*|enc\d*|tailscale.*)$",
    re.IGNORECASE,
)

_ICMP_PROTOCOLS = frozenset({"icmp", "ipv6-icmp", "icmpv6"})

_SELF_IP_RE = re.compile(r"^(wan\d*|lan\d*|opt\d+|lo\d*)ip$", re.IGNORECASE)

_SENSITIVE_PORTS = frozenset(
    {
        "22",
        "23",
        "80",
        "443",
        "445",
        "3306",
        "3389",
        "5432",
        "5900",
        "8443",
        "ssh",
        "telnet",
        "http",
        "https",
        "rdp",
        "smb",
    }
)


def _build_interface_map(root: ET.Element) -> dict[str, tuple[str, str]]:
    """Map logical interface names (e.g. 'opt1') to (device_if, descr)."""
    iface_map: dict[str, tuple[str, str]] = {}
    interfaces_elem = root.find("interfaces")
    if interfaces_elem is None:
        return iface_map
    for child in interfaces_elem:
        key = child.tag.strip().lower()
        if not key:
            continue
        dev = child_text(child, "if").lower()
        descr = child_text(child, "descr")
        iface_map[key] = (dev, descr)
    return iface_map


def _is_any_endpoint(endpoint: ET.Element | None) -> bool:
    """Return True if <source> or <destination> matches any host/network."""
    if endpoint is None:
        return False
    if endpoint.find("any") is not None:
        return True
    for tag in ("network", "address"):
        val = child_text(endpoint, tag).lower()
        if val in {"any", "0.0.0.0/0", "::/0", "*"}:
            return True
    return False


def _describe_endpoint(endpoint: ET.Element | None) -> str:
    """Return a concise label describing a <source> or <destination> element."""
    if endpoint is None:
        return "unspecified"
    negated = "!" if endpoint.find("not") is not None else ""
    if endpoint.find("any") is not None:
        return f"{negated}any"
    for tag in ("network", "address"):
        val = child_text(endpoint, tag)
        if val:
            return f"{negated}{val}"
    return "unspecified"


def _is_broad_source(endpoint: ET.Element | None) -> bool:
    """Return True if <source> is any, negated, a multi-host subnet, interface net, or alias."""
    if endpoint is None:
        return False
    if _is_any_endpoint(endpoint):
        return True
    if endpoint.find("not") is not None:
        return True
    for tag in ("network", "address"):
        val = child_text(endpoint, tag)
        if not val:
            continue
        low = val.lower()
        try:
            net = ipaddress.ip_network(val, strict=False)
            return net.num_addresses > 1
        except ValueError:
            pass
        if low in {"(self)", "self"} or _SELF_IP_RE.match(low):
            return False
        # Interface network reference (e.g. 'opt1', 'wg0') or OPNsense alias
        return True
    return False


def _is_wan(iface: str) -> bool:
    low = iface.lower()
    return low == "wan" or low.startswith("wan")


def _is_vpn(
    iface: str, iface_map: dict[str, tuple[str, str]] | None = None
) -> bool:
    if _VPN_IFACE_RE.match(iface):
        return True
    if iface_map:
        entry = iface_map.get(iface.lower())
        if entry and entry[0] and _VPN_IFACE_RE.match(entry[0]):
            return True
    return False


def _format_interfaces(
    interfaces: list[str], iface_map: dict[str, tuple[str, str]]
) -> str:
    if not interfaces:
        return "unspecified"
    parts: list[str] = []
    for iface in interfaces:
        entry = iface_map.get(iface)
        if entry and entry[0] and entry[0] != iface:
            parts.append(f"{iface} ({entry[0]})")
        else:
            parts.append(iface)
    return ",".join(parts)


def _matches_sensitive_port(port_spec: str) -> bool:
    if not port_spec:
        return False
    tokens = re.split(r"[\s,]+", port_spec.strip().lower())
    for token in tokens:
        if token in _SENSITIVE_PORTS:
            return True
        if "-" in token:
            parts = token.split("-", 1)
            if parts[0].isdigit() and parts[1].isdigit():
                lo, hi = int(parts[0]), int(parts[1])
                for p in (22, 23, 80, 443, 445, 3306, 3389, 5432, 5900, 8443):
                    if lo <= p <= hi:
                        return True
    return False


def audit_firewall(
    root: ET.Element, policy: PolicyConfig
) -> tuple[list[Finding], list[PassedCheck]]:
    """Run firewall filter rule and WAN interface protection checks."""
    findings: list[Finding] = []
    passed: list[PassedCheck] = []

    iface_map = _build_interface_map(root)
    filter_elem = root.find("filter")
    wan_allow_any_found = False
    vpn_allow_any_found = False
    fw003_found = False
    lan_default_allow_any_exempted = False
    is_homelab = policy.profile == AuditProfile.HOMELAB_DOUBLE_NAT

    if filter_elem is not None:
        rules = filter_elem.findall("rule")
        for idx, rule in enumerate(rules, start=1):
            if is_flag_enabled(rule, "disabled"):
                continue

            action = child_text(rule, "type", "pass").lower()
            if action != "pass":
                continue

            interfaces = split_csv_lower(child_text(rule, "interface"))
            descr = child_text(rule, "descr")
            protocol = child_text(rule, "protocol").lower()
            xpath = f"/opnsense/filter/rule[{idx}]"
            source = rule.find("source")
            dest = rule.find("destination")

            src_any = _is_any_endpoint(source)
            dst_any = _is_any_endpoint(dest)
            dst_port = child_text(dest, "port") if dest is not None else ""
            has_port_restriction = bool(dst_port)
            has_wan = any(_is_wan(i) for i in interfaces)
            has_vpn = any(_is_vpn(i, iface_map) for i in interfaces)
            is_icmp = protocol in _ICMP_PROTOCOLS

            label = f"'{descr}'" if descr else f"rule #{idx}"
            iface_str = _format_interfaces(interfaces, iface_map)

            if has_wan and src_any and dst_any and not has_port_restriction:
                wan_allow_any_found = True
                if is_icmp:
                    findings.append(
                        Finding(
                            rule_id="FW-001",
                            title="Overly Permissive WAN Allow-Any Firewall Rule",
                            severity=Severity.LOW,
                            category="firewall",
                            xpath=xpath,
                            message=(
                                f"WAN pass rule {label} permits {protocol.upper()} traffic "
                                "from ANY source to ANY destination (downgraded from CRITICAL "
                                "because protocol is restricted to ICMP)."
                            ),
                            evidence=(
                                f"interface={iface_str}, type=pass, protocol={protocol}, "
                                f"source=any, destination=any, descr={descr or '<none>'}"
                            ),
                            remediation=(
                                "Consider scoping WAN ICMP/ICMPv6 pass rules to specific "
                                "ICMP types and destination 'wanip' instead of destination=any."
                            ),
                        )
                    )
                else:
                    findings.append(
                        Finding(
                            rule_id="FW-001",
                            title="Overly Permissive WAN Allow-Any Firewall Rule",
                            severity=Severity.CRITICAL,
                            category="firewall",
                            xpath=xpath,
                            message=(
                                f"WAN pass rule {label} permits unrestricted traffic from "
                                "ANY source to ANY destination."
                            ),
                            evidence=(
                                f"interface={iface_str}, type=pass, source=any, "
                                f"destination=any, descr={descr or '<none>'}"
                            ),
                            remediation=(
                                "Remove or replace this WAN allow-any rule immediately. "
                                "Enforce default-deny on WAN and allow only explicitly "
                                "required protocols, destinations, and source ranges."
                            ),
                        )
                    )
            elif (
                has_vpn
                and dst_any
                and not has_port_restriction
                and _is_broad_source(source)
            ):
                vpn_allow_any_found = True
                src_label = _describe_endpoint(source)
                if src_any:
                    msg = (
                        f"VPN/WireGuard ({iface_str}) pass rule {label} permits "
                        "unrestricted traffic from ANY source to ANY destination."
                    )
                else:
                    msg = (
                        f"VPN/WireGuard ({iface_str}) pass rule {label} permits "
                        f"unrestricted traffic from broad source '{src_label}' to "
                        "ANY destination."
                    )
                findings.append(
                    Finding(
                        rule_id="FW-002",
                        title="Overly Permissive VPN/WireGuard Allow-Any Firewall Rule",
                        severity=Severity.HIGH,
                        category="firewall",
                        xpath=xpath,
                        message=msg,
                        evidence=(
                            f"interface={iface_str}, type=pass, source={src_label}, "
                            f"destination=any, descr={descr or '<none>'}"
                        ),
                        remediation=(
                            "Apply least-privilege segmentation on VPN tunnel interfaces "
                            f"({iface_str}): restrict source peers, target subnets, and "
                            "destination ports instead of allowing unrestricted "
                            "destination=any access."
                        ),
                    )
                )
            elif (
                not has_wan
                and not has_vpn
                and src_any
                and dst_any
                and not has_port_restriction
            ):
                if (
                    is_homelab
                    and interfaces == ["lan"]
                    and not is_flag_enabled(rule, "floating")
                ):
                    lan_default_allow_any_exempted = True
                else:
                    fw003_found = True
                    findings.append(
                        Finding(
                            rule_id="FW-003",
                            title="Overly Permissive Internal Allow-Any Firewall Rule",
                            severity=Severity.MEDIUM,
                            category="firewall",
                            xpath=xpath,
                            message=(
                                f"Interface '{iface_str}' pass rule {label} allows "
                                "unrestricted ANY-to-ANY traffic."
                            ),
                            evidence=(
                                f"interface={iface_str}, type=pass, source=any, "
                                f"destination=any, descr={descr or '<none>'}"
                            ),
                            remediation=(
                                "Restrict source networks, destination subnets, and required "
                                "service ports to enforce least-privilege egress and lateral "
                                "movement controls."
                            ),
                        )
                    )
            elif has_wan and src_any and _matches_sensitive_port(dst_port):
                findings.append(
                    Finding(
                        rule_id="FW-004",
                        title="WAN Rule Exposes Sensitive Management Port",
                        severity=Severity.HIGH,
                        category="firewall",
                        xpath=xpath,
                        message=(
                            f"WAN pass rule {label} exposes sensitive port '{dst_port}' "
                            "to ANY source IP."
                        ),
                        evidence=(
                            f"interface={iface_str}, source=any, destination_port={dst_port}"
                        ),
                        remediation=(
                            "Restrict source IP addresses to trusted management hosts or "
                            "place administrative access behind a VPN."
                        ),
                    )
                )

            if (has_wan or has_vpn) and not is_flag_enabled(rule, "log"):
                findings.append(
                    Finding(
                        rule_id="FW-005",
                        title="WAN/VPN Pass Rule Missing Traffic Logging",
                        severity=Severity.LOW,
                        category="firewall",
                        xpath=xpath,
                        message=(
                            f"Pass rule {label} on '{iface_str}' does not have packet "
                            "logging (<log/>) enabled."
                        ),
                        evidence=f"interface={iface_str}, log=disabled",
                        remediation=(
                            "Enable logging (<log/>) on external WAN and VPN pass rules "
                            "for auditability and intrusion detection."
                        ),
                    )
                )

    if not wan_allow_any_found:
        passed.append(
            PassedCheck(
                rule_id="FW-001",
                title="WAN Allow-Any Restriction",
                category="firewall",
                detail="No overly permissive WAN allow-any pass rules detected.",
            )
        )

    if not vpn_allow_any_found:
        passed.append(
            PassedCheck(
                rule_id="FW-002",
                title="VPN/WireGuard Allow-Any Restriction",
                category="firewall",
                detail="No overly permissive VPN/WireGuard allow-any pass rules detected.",
            )
        )

    if lan_default_allow_any_exempted and not fw003_found:
        passed.append(
            PassedCheck(
                rule_id="FW-003",
                title="LAN Outbound Allow-Any Rule",
                category="firewall",
                detail=(
                    "Default outbound allow-any rule on 'lan' is permitted under "
                    "the 'homelab-double-nat' profile."
                ),
            )
        )

    _check_wan_interface_protections(root, policy, findings, passed)

    return findings, passed


def _check_wan_interface_protections(
    root: ET.Element,
    policy: PolicyConfig,
    findings: list[Finding],
    passed: list[PassedCheck],
) -> None:
    wan = root.find("./interfaces/wan")
    if wan is None:
        return

    missing: list[str] = []
    if not is_flag_enabled(wan, "blockpriv"):
        missing.append("blockpriv (RFC1918 private networks)")
    if not is_flag_enabled(wan, "blockbogons"):
        missing.append("blockbogons (bogon networks)")

    if missing:
        severity = (
            Severity.INFO
            if policy.profile == AuditProfile.HOMELAB_DOUBLE_NAT
            else Severity.MEDIUM
        )
        findings.append(
            Finding(
                rule_id="FW-006",
                title="WAN Interface Missing Bogon or Private Network Blocking",
                severity=severity,
                category="firewall",
                xpath="/opnsense/interfaces/wan",
                message=f"WAN interface is missing: {', '.join(missing)}.",
                evidence=f"missing={','.join(missing)}",
                remediation=(
                    "Enable <blockpriv>1</blockpriv> and <blockbogons>1</blockbogons> "
                    "under <interfaces><wan> unless WAN sits behind an upstream RFC1918 router."
                ),
            )
        )
    else:
        passed.append(
            PassedCheck(
                rule_id="FW-006",
                title="WAN Bogon & Private Network Blocking",
                category="firewall",
                detail="WAN interface blocks private and bogon networks.",
            )
        )
