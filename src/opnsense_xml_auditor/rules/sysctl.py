"""FreeBSD / OPNsense kernel sysctl tunable security checks."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from opnsense_xml_auditor.models import (
    Finding,
    PassedCheck,
    PolicyConfig,
    RuleMetadata,
    Severity,
)
from opnsense_xml_auditor.parser import child_text

RULE_METADATA: list[RuleMetadata] = [
    RuleMetadata(
        rule_id="SYSCTL-001",
        title="Non-Default net.isr.dispatch Tunable Configured",
        category="sysctl",
        default_severity=Severity.MEDIUM,
        description=(
            "Flags net.isr.dispatch set to 'deferred' (or other non-direct mode), "
            "which alters packet dispatch ordering and queue memory pressure."
        ),
    ),
    RuleMetadata(
        rule_id="SYSCTL-002",
        title="Insecure Kernel Sysctl Value Configured",
        category="sysctl",
        default_severity=Severity.MEDIUM,
        description=(
            "Flags security-critical FreeBSD sysctl tunables explicitly set to "
            "weak or insecure values (excluding <value>default</value>)."
        ),
    ),
    RuleMetadata(
        rule_id="SYSCTL-003",
        title="Missing Recommended Security Sysctl Hardening Tunables",
        category="sysctl",
        default_severity=Severity.LOW,
        description=(
            "Checks for baseline FreeBSD/OPNsense security sysctl tunables "
            "that are missing or left at '<value>default</value>' instead of "
            "explicitly pinned."
        ),
    ),
]

RECOMMENDED_SYSCTLS: dict[str, tuple[str, str]] = {
    "net.inet.tcp.blackhole": ("2", "Drop packets to closed TCP ports silently"),
    "net.inet.udp.blackhole": ("1", "Drop packets to closed UDP ports silently"),
    "net.inet.icmp.drop_redirect": ("1", "Ignore inbound ICMP redirect messages"),
    "net.inet.ip.redirect": ("0", "Disable sending IPv4 ICMP redirects"),
    "net.inet.tcp.drop_synfin": ("1", "Drop malformed TCP packets with both SYN and FIN set"),
    "security.bsd.see_other_uids": ("0", "Prevent users from inspecting other users' processes"),
    "security.bsd.see_other_gids": ("0", "Prevent users from inspecting other groups' processes"),
}


def audit_sysctl(
    root: ET.Element, policy: PolicyConfig
) -> tuple[list[Finding], list[PassedCheck]]:
    """Run kernel sysctl tunable audit checks."""
    findings: list[Finding] = []
    passed: list[PassedCheck] = []

    sysctl_elem = root.find("sysctl")
    tunables: dict[str, tuple[str, int]] = {}

    if sysctl_elem is not None:
        for idx, item in enumerate(sysctl_elem.findall("item"), start=1):
            name = child_text(item, "tunable")
            value = child_text(item, "value")
            if name:
                tunables[name] = (value, idx)

    # SYSCTL-001: net.isr.dispatch
    if "net.isr.dispatch" in tunables:
        val, idx = tunables["net.isr.dispatch"]
        if val.lower() not in {"direct", "default"}:
            findings.append(
                Finding(
                    rule_id="SYSCTL-001",
                    title="Non-Default net.isr.dispatch Tunable Configured",
                    severity=Severity.MEDIUM,
                    category="sysctl",
                    xpath=f"/opnsense/sysctl/item[{idx}]",
                    message=(
                        f"Kernel tunable 'net.isr.dispatch' is set to '{val}' instead of "
                        "'direct', queuing packets asynchronously across ISR threads."
                    ),
                    evidence=f"net.isr.dispatch={val}",
                    remediation=(
                        "Set net.isr.dispatch to 'direct' (default) for deterministic "
                        "synchronous packet filtering and lower queue exhaustion risk under "
                        "flood/DoS conditions, unless multi-queue NIC tuning explicitly "
                        "requires 'deferred' with bounded net.isr.maxqlimit."
                    ),
                )
            )
        else:
            detail = (
                "net.isr.dispatch is set to 'direct'."
                if val.lower() == "direct"
                else "net.isr.dispatch uses safe FreeBSD default ('default' -> 'direct')."
            )
            passed.append(
                PassedCheck(
                    rule_id="SYSCTL-001",
                    title="net.isr.dispatch Mode",
                    category="sysctl",
                    detail=detail,
                )
            )
    else:
        passed.append(
            PassedCheck(
                rule_id="SYSCTL-001",
                title="net.isr.dispatch Mode",
                category="sysctl",
                detail="net.isr.dispatch uses safe FreeBSD default ('direct').",
            )
        )

    # SYSCTL-002 & SYSCTL-003: Recommended security tunables
    missing: list[str] = []
    unpinned_defaults: list[str] = []
    insecure_count = 0

    for tunable_name, (expected, rationale) in RECOMMENDED_SYSCTLS.items():
        if tunable_name not in tunables:
            missing.append(f"{tunable_name}={expected}")
            continue
        actual, idx = tunables[tunable_name]
        if actual.lower() == "default":
            unpinned_defaults.append(f"{tunable_name}={expected}")
            continue
        if actual != expected:
            insecure_count += 1
            findings.append(
                Finding(
                    rule_id="SYSCTL-002",
                    title="Insecure Kernel Sysctl Value Configured",
                    severity=Severity.MEDIUM,
                    category="sysctl",
                    xpath=f"/opnsense/sysctl/item[{idx}]",
                    message=(
                        f"Security tunable '{tunable_name}' is set to '{actual}' "
                        f"(recommended: '{expected}' — {rationale})."
                    ),
                    evidence=f"{tunable_name}={actual} (expected {expected})",
                    remediation=f"Set <tunable>{tunable_name}</tunable> to <value>{expected}</value>.",
                )
            )

    if missing or unpinned_defaults:
        msg_parts: list[str] = []
        evidence_parts: list[str] = []
        if missing:
            msg_parts.append(
                f"{len(missing)} recommended FreeBSD security sysctl tunable(s) "
                f"are not explicitly configured: {', '.join(missing)}"
            )
            evidence_parts.append(f"missing_count={len(missing)}")
        if unpinned_defaults:
            msg_parts.append(
                f"{len(unpinned_defaults)} recommended tunable(s) use "
                "'<value>default</value>' and should be explicitly pinned: "
                f"{', '.join(unpinned_defaults)}"
            )
            evidence_parts.append(f"default_count={len(unpinned_defaults)}")

        findings.append(
            Finding(
                rule_id="SYSCTL-003",
                title="Missing Recommended Security Sysctl Hardening Tunables",
                severity=Severity.LOW,
                category="sysctl",
                xpath="/opnsense/sysctl",
                message="; ".join(msg_parts) + ".",
                evidence=", ".join(evidence_parts),
                remediation=(
                    "Explicitly pin the recommended baseline security tunables to "
                    "their hardened values (rather than leaving them absent or set "
                    "to 'default') under System -> Settings -> Tunables (<sysctl><item>)."
                ),
            )
        )
    elif insecure_count == 0:
        passed.append(
            PassedCheck(
                rule_id="SYSCTL-003",
                title="Security Sysctl Hardening Baseline",
                category="sysctl",
                detail="All recommended FreeBSD security sysctl tunables are configured.",
            )
        )

    return findings, passed
