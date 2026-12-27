"""Registry of all OPNsense XML security audit rule modules."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Callable

from opnsense_xml_auditor.models import (
    Finding,
    PassedCheck,
    PolicyConfig,
    RuleMetadata,
)
from opnsense_xml_auditor.rules import firewall, nat, services, sysctl, system

AuditFunc = Callable[[ET.Element, PolicyConfig], tuple[list[Finding], list[PassedCheck]]]

AUDIT_MODULES: tuple[AuditFunc, ...] = (
    system.audit_system,
    firewall.audit_firewall,
    nat.audit_nat,
    sysctl.audit_sysctl,
    services.audit_services,
)

ALL_RULES: tuple[RuleMetadata, ...] = tuple(
    system.RULE_METADATA
    + firewall.RULE_METADATA
    + nat.RULE_METADATA
    + sysctl.RULE_METADATA
    + services.RULE_METADATA
)

ALL_RULE_IDS: frozenset[str] = frozenset(rule.rule_id for rule in ALL_RULES)
