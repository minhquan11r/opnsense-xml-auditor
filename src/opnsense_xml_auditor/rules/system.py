"""System, SSH, User, and WebGUI security audit rules."""

from __future__ import annotations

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
from opnsense_xml_auditor.parser import (
    child_text,
    flag_state,
    is_flag_enabled,
    split_csv_lower,
)

RULE_METADATA: list[RuleMetadata] = [
    RuleMetadata(
        rule_id="SYS-001",
        title="SSH Service Enabled Without Full Hardening",
        category="system",
        default_severity=Severity.HIGH,
        description=(
            "Flags enabled SSH services that allow root login, allow password "
            "authentication, or lack interface binding restrictions."
        ),
    ),
    RuleMetadata(
        rule_id="SYS-002",
        title="SSH Service Bound to WAN Interface",
        category="system",
        default_severity=Severity.CRITICAL,
        description="Flags SSH configurations explicitly bound to a WAN interface.",
    ),
    RuleMetadata(
        rule_id="SYS-003",
        title="Active Default Privileged User Account",
        category="system",
        default_severity=Severity.MEDIUM,
        description=(
            "Flags active default privileged accounts (root/admin) that should "
            "be disabled or replaced with named administrative accounts."
        ),
    ),
    RuleMetadata(
        rule_id="SYS-004",
        title="Weak, Empty, or Plaintext User Password",
        category="system",
        default_severity=Severity.CRITICAL,
        description=(
            "Flags user accounts with missing, empty, or non-hashed plaintext passwords."
        ),
    ),
    RuleMetadata(
        rule_id="SYS-005",
        title="Insecure WebGUI Configuration",
        category="system",
        default_severity=Severity.HIGH,
        description=(
            "Flags unencrypted HTTP WebGUI, WAN exposure, or disabled DNS rebind / "
            "HTTP referer protections."
        ),
    ),
]

_PRIVILEGED_DEFAULT_USERS = frozenset({"root", "admin"})
_HASH_PREFIXES = ("$2y$", "$2a$", "$2b$", "$5$", "$6$", "$1$", "$argon2", "$y$")
_LOCKED_HASHES = frozenset({"*", "!", "!!", "*LOCKED*"})
_REDACTED_RE = re.compile(r"^\[?REDACTED\]?$", re.IGNORECASE)


def audit_system(
    root: ET.Element, policy: PolicyConfig
) -> tuple[list[Finding], list[PassedCheck]]:
    """Run all system-level security checks."""
    findings: list[Finding] = []
    passed: list[PassedCheck] = []

    system = root.find("system")
    if system is None:
        return findings, passed

    _check_ssh(system, findings, passed)
    _check_users(system, policy, findings, passed)
    _check_webgui(system, findings, passed)

    return findings, passed


def _check_ssh(
    system: ET.Element,
    findings: list[Finding],
    passed: list[PassedCheck],
) -> None:
    ssh = system.find("ssh")
    if ssh is None or not is_flag_enabled(ssh, "enabled"):
        passed.append(
            PassedCheck(
                rule_id="SYS-001",
                title="SSH Service Hardening",
                category="system",
                detail="SSH service is disabled.",
            )
        )
        return

    interfaces = split_csv_lower(child_text(ssh, "interfaces"))
    if any(iface == "wan" or iface.startswith("wan") for iface in interfaces):
        findings.append(
            Finding(
                rule_id="SYS-002",
                title="SSH Service Bound to WAN Interface",
                severity=Severity.CRITICAL,
                category="system",
                xpath="/opnsense/system/ssh/interfaces",
                message="SSH daemon is explicitly bound to a WAN interface.",
                evidence=f"interfaces={','.join(interfaces)}",
                remediation=(
                    "Remove WAN from <system><ssh><interfaces> and bind SSH exclusively "
                    "to management/LAN or VPN interfaces."
                ),
            )
        )

    permit_root = flag_state(ssh, "permitrootlogin")
    password_auth = flag_state(ssh, "passwordauth")

    issues: list[str] = []
    high_risk = False

    if permit_root is True:
        issues.append("root SSH login is explicitly enabled (<permitrootlogin>)")
        high_risk = True
    elif permit_root is None:
        issues.append("root SSH login is not explicitly disabled (<permitrootlogin>0</permitrootlogin> missing)")
        high_risk = True

    if password_auth is True:
        issues.append("password authentication is explicitly enabled (<passwordauth>)")
        high_risk = True
    elif password_auth is None:
        issues.append("password authentication is not explicitly disabled (<passwordauth>0</passwordauth> missing)")
        high_risk = True

    if not interfaces:
        issues.append("SSH is not restricted to specific management interfaces (<interfaces> missing)")

    if issues:
        findings.append(
            Finding(
                rule_id="SYS-001",
                title="SSH Service Enabled Without Full Hardening",
                severity=Severity.HIGH if high_risk else Severity.MEDIUM,
                category="system",
                xpath="/opnsense/system/ssh",
                message=(
                    "SSH is enabled without full hardening: " + "; ".join(issues) + "."
                ),
                evidence=f"enabled={child_text(ssh, 'enabled') or 'enabled'}",
                remediation=(
                    "Disable SSH if unneeded, or harden it by setting "
                    "<permitrootlogin>0</permitrootlogin>, <passwordauth>0</passwordauth> "
                    "(key-based authentication only), and restricting <interfaces> to a "
                    "trusted management/LAN interface."
                ),
            )
        )
    else:
        passed.append(
            PassedCheck(
                rule_id="SYS-001",
                title="SSH Service Hardening",
                category="system",
                detail=(
                    f"SSH enabled with hardened settings (no root login, key-only auth, "
                    f"bound to {','.join(interfaces)})."
                ),
            )
        )


def _check_users(
    system: ET.Element,
    policy: PolicyConfig,
    findings: list[Finding],
    passed: list[PassedCheck],
) -> None:
    users = system.findall("user")
    if not users:
        return

    default_user_flagged = False
    password_flagged = False
    default_user_severity = (
        Severity.LOW
        if policy.profile == AuditProfile.HOMELAB_DOUBLE_NAT
        else Severity.MEDIUM
    )

    for idx, user in enumerate(users, start=1):
        name = child_text(user, "name")
        lower_name = name.lower()
        disabled = is_flag_enabled(user, "disabled")
        xpath = f"/opnsense/system/user[{idx}]"

        if lower_name in _PRIVILEGED_DEFAULT_USERS and not disabled:
            default_user_flagged = True
            findings.append(
                Finding(
                    rule_id="SYS-003",
                    title="Active Default Privileged User Account",
                    severity=default_user_severity,
                    category="system",
                    xpath=xpath,
                    message=(
                        f"Default privileged account '{name}' is active and not disabled."
                    ),
                    evidence=f"name={name}, disabled=false",
                    remediation=(
                        f"Create a dedicated named administrator account with MFA/SSH keys "
                        f"and disable the default '{name}' account (<disabled>1</disabled>)."
                    ),
                )
            )

        if disabled:
            continue

        pw_elem = user.find("password")
        pw_val = (pw_elem.text or "").strip() if pw_elem is not None else ""

        if not pw_val:
            password_flagged = True
            findings.append(
                Finding(
                    rule_id="SYS-004",
                    title="Weak, Empty, or Plaintext User Password",
                    severity=Severity.HIGH,
                    category="system",
                    xpath=f"{xpath}/password",
                    message=f"Active user '{name or idx}' has an empty or missing password.",
                    evidence=f"name={name}, password=<empty>",
                    remediation=(
                        "Set a strong hashed password or lock/disable unused accounts."
                    ),
                )
            )
        elif (
            not _REDACTED_RE.match(pw_val)
            and pw_val not in _LOCKED_HASHES
            and not pw_val.startswith(_HASH_PREFIXES)
        ):
            password_flagged = True
            findings.append(
                Finding(
                    rule_id="SYS-004",
                    title="Weak, Empty, or Plaintext User Password",
                    severity=Severity.CRITICAL,
                    category="system",
                    xpath=f"{xpath}/password",
                    message=(
                        f"Active user '{name or idx}' password does not appear to be a "
                        "recognized cryptographic hash (possible plaintext secret)."
                    ),
                    evidence=f"name={name}, password_length={len(pw_val)}",
                    remediation=(
                        "Store only strong cryptographic password hashes (e.g., bcrypt $2y$ "
                        "or SHA-512 $6$) and rotate any exposed credentials immediately."
                    ),
                )
            )

    if not default_user_flagged:
        passed.append(
            PassedCheck(
                rule_id="SYS-003",
                title="Default Privileged Accounts",
                category="system",
                detail="No active default root/admin accounts detected.",
            )
        )
    if not password_flagged:
        passed.append(
            PassedCheck(
                rule_id="SYS-004",
                title="User Password Hygiene",
                category="system",
                detail="All active user passwords use valid hashes or redacted placeholders.",
            )
        )


def _check_webgui(
    system: ET.Element,
    findings: list[Finding],
    passed: list[PassedCheck],
) -> None:
    webgui = system.find("webgui")
    if webgui is None:
        return

    webgui_issues = 0
    protocol = child_text(webgui, "protocol").lower()
    if protocol == "http":
        webgui_issues += 1
        findings.append(
            Finding(
                rule_id="SYS-005",
                title="Insecure WebGUI Configuration",
                severity=Severity.HIGH,
                category="system",
                xpath="/opnsense/system/webgui/protocol",
                message="WebGUI is configured to use unencrypted HTTP instead of HTTPS.",
                evidence="protocol=http",
                remediation="Set <system><webgui><protocol>https</protocol> with a valid TLS certificate.",
            )
        )

    interfaces = split_csv_lower(child_text(webgui, "interfaces"))
    if any(iface == "wan" or iface.startswith("wan") for iface in interfaces):
        webgui_issues += 1
        findings.append(
            Finding(
                rule_id="SYS-005",
                title="Insecure WebGUI Configuration",
                severity=Severity.CRITICAL,
                category="system",
                xpath="/opnsense/system/webgui/interfaces",
                message="WebGUI management interface is explicitly exposed on WAN.",
                evidence=f"interfaces={','.join(interfaces)}",
                remediation="Bind WebGUI strictly to LAN or a dedicated management/VPN interface.",
            )
        )

    if is_flag_enabled(webgui, "nodnsrebindcheck"):
        webgui_issues += 1
        findings.append(
            Finding(
                rule_id="SYS-005",
                title="Insecure WebGUI Configuration",
                severity=Severity.MEDIUM,
                category="system",
                xpath="/opnsense/system/webgui/nodnsrebindcheck",
                message="WebGUI DNS Rebind Check protection is disabled.",
                evidence="nodnsrebindcheck=enabled",
                remediation="Remove <nodnsrebindcheck/> to keep DNS rebinding protection active.",
            )
        )

    if is_flag_enabled(webgui, "nohttpreferercheck"):
        webgui_issues += 1
        findings.append(
            Finding(
                rule_id="SYS-005",
                title="Insecure WebGUI Configuration",
                severity=Severity.MEDIUM,
                category="system",
                xpath="/opnsense/system/webgui/nohttpreferercheck",
                message="WebGUI HTTP_REFERER CSRF protection check is disabled.",
                evidence="nohttpreferercheck=enabled",
                remediation="Remove <nohttpreferercheck/> to enforce HTTP_REFERER validation.",
            )
        )

    if webgui_issues == 0:
        passed.append(
            PassedCheck(
                rule_id="SYS-005",
                title="WebGUI Hardening",
                category="system",
                detail="WebGUI uses HTTPS with CSRF/DNS-rebind protections intact.",
            )
        )
