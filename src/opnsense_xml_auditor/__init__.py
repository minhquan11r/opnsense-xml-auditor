"""OPNsense XML security configuration auditor."""

__version__ = "0.3.0"

from opnsense_xml_auditor.engine import audit_config, audit_file, audit_xml_string
from opnsense_xml_auditor.models import (
    AuditProfile,
    AuditReport,
    CheckStatus,
    Finding,
    PolicyConfig,
    RuleMetadata,
    Severity,
)

__all__ = [
    "__version__",
    "AuditProfile",
    "AuditReport",
    "CheckStatus",
    "Finding",
    "PolicyConfig",
    "RuleMetadata",
    "Severity",
    "audit_config",
    "audit_file",
    "audit_xml_string",
]
