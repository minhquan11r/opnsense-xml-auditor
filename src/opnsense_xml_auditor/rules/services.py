"""OPNsense plugin & service security checks (e.g., Web Proxy)."""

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
        rule_id="SVC-001",
        title="OPNsense Web Proxy Policy Check",
        category="services",
        default_severity=Severity.MEDIUM,
        description=(
            "Evaluates <OPNsense><proxy><general><enabled>. Passes when disabled "
            "(minimal attack surface) unless --require-proxy is set."
        ),
    ),
    RuleMetadata(
        rule_id="SVC-002",
        title="Web Proxy Exposed on WAN Interface",
        category="services",
        default_severity=Severity.CRITICAL,
        description=(
            "Flags an enabled OPNsense Squid web proxy listening on a WAN interface "
            "(open proxy risk)."
        ),
    ),
    RuleMetadata(
        rule_id="SVC-003",
        title="Web Proxy Enabled Without Authentication",
        category="services",
        default_severity=Severity.MEDIUM,
        description="Flags an enabled OPNsense web proxy with no authentication method configured.",
    ),
    RuleMetadata(
        rule_id="SVC-004",
        title="Web Proxy Enabled Without Access Logging",
        category="services",
        default_severity=Severity.LOW,
        description="Flags an enabled OPNsense web proxy without access logging enabled.",
    ),
]


def _find_opnsense_plugins(root: ET.Element) -> ET.Element | None:
    """Locate the <OPNsense> plugin configuration container (case-insensitive)."""
    node = root.find("OPNsense")
    if node is not None:
        return node
    for child in root:
        if child.tag.lower() == "opnsense":
            return child
    return None


def audit_services(
    root: ET.Element, policy: PolicyConfig
) -> tuple[list[Finding], list[PassedCheck]]:
    """Audit OPNsense add-on services such as the Squid web proxy."""
    findings: list[Finding] = []
    passed: list[PassedCheck] = []

    opn = _find_opnsense_plugins(root)
    if opn is None:
        return findings, passed

    proxy = opn.find("proxy")
    if proxy is None:
        return findings, passed

    general = proxy.find("general")
    proxy_enabled = is_flag_enabled(general, "enabled")

    if not proxy_enabled:
        if policy.require_proxy:
            findings.append(
                Finding(
                    rule_id="SVC-001",
                    title="OPNsense Web Proxy Policy Check",
                    severity=Severity.MEDIUM,
                    category="services",
                    xpath="/opnsense/OPNsense/proxy/general/enabled",
                    message=(
                        "OPNsense Web Proxy is disabled (<enabled>0</enabled>), "
                        "violating the active --require-proxy policy."
                    ),
                    evidence="proxy.general.enabled=0",
                    remediation=(
                        "Enable the OPNsense Web Proxy with authentication, access logging, "
                        "and internal-only interface bindings, or omit --require-proxy if "
                        "proxy inspection is intentionally disabled."
                    ),
                )
            )
        else:
            passed.append(
                PassedCheck(
                    rule_id="SVC-001",
                    title="OPNsense Web Proxy Attack Surface",
                    category="services",
                    detail="OPNsense Web Proxy is disabled (<enabled>0</enabled>), minimizing attack surface.",
                )
            )
        return findings, passed

    # Proxy IS enabled: audit its hardening
    proxy_issues = 0
    forward = proxy.find("forward")
    if forward is not None:
        ifaces = split_csv_lower(child_text(forward, "interfaces"))
        if any(i == "wan" or i.startswith("wan") for i in ifaces):
            proxy_issues += 1
            findings.append(
                Finding(
                    rule_id="SVC-002",
                    title="Web Proxy Exposed on WAN Interface",
                    severity=Severity.CRITICAL,
                    category="services",
                    xpath="/opnsense/OPNsense/proxy/forward/interfaces",
                    message=(
                        "OPNsense Web Proxy is enabled and bound to a WAN interface, "
                        "creating a potential open proxy vulnerability."
                    ),
                    evidence=f"interfaces={','.join(ifaces)}",
                    remediation=(
                        "Remove WAN from <OPNsense><proxy><forward><interfaces> and bind "
                        "the proxy strictly to internal LAN/VLAN interfaces."
                    ),
                )
            )

    auth = proxy.find("authentication")
    auth_method = child_text(auth, "method") if auth is not None else ""
    if not auth_method:
        proxy_issues += 1
        findings.append(
            Finding(
                rule_id="SVC-003",
                title="Web Proxy Enabled Without Authentication",
                severity=Severity.MEDIUM,
                category="services",
                xpath="/opnsense/OPNsense/proxy/authentication/method",
                message="OPNsense Web Proxy is enabled with no authentication method configured.",
                evidence="authentication.method=<empty>",
                remediation=(
                    "Configure proxy authentication (e.g., Local Database, LDAP, or RADIUS) "
                    "under <OPNsense><proxy><authentication><method>."
                ),
            )
        )

    logging_enable = proxy.find("./logging/enable")
    if not is_flag_enabled(logging_enable, "accessLog"):
        proxy_issues += 1
        findings.append(
            Finding(
                rule_id="SVC-004",
                title="Web Proxy Enabled Without Access Logging",
                severity=Severity.LOW,
                category="services",
                xpath="/opnsense/OPNsense/proxy/logging/enable/accessLog",
                message="OPNsense Web Proxy is enabled without access logging (<accessLog>).",
                evidence="logging.enable.accessLog=disabled",
                remediation="Enable <accessLog>1</accessLog> for egress HTTP audit trails.",
            )
        )

    if proxy_issues == 0:
        passed.append(
            PassedCheck(
                rule_id="SVC-001",
                title="OPNsense Web Proxy Hardening",
                category="services",
                detail="Web Proxy is enabled with internal binding, authentication, and logging.",
            )
        )

    return findings, passed
