"""Data models for OPNsense XML security audits."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Finding severity ordered from lowest to highest."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    @property
    def weight(self) -> int:
        return _SEVERITY_WEIGHT[self]

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank >= other.rank

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank > other.rank

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank <= other.rank

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank < other.rank


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

_SEVERITY_WEIGHT: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 3,
    Severity.MEDIUM: 8,
    Severity.HIGH: 15,
    Severity.CRITICAL: 25,
}


class AuditProfile(str, Enum):
    """Built-in audit policy profiles."""

    STRICT = "strict"
    HOMELAB_DOUBLE_NAT = "homelab-double-nat"


_PROFILE_RULE_PENALTY_CAPS: dict[str, dict[str, int]] = {
    AuditProfile.STRICT.value: {},
    AuditProfile.HOMELAB_DOUBLE_NAT.value: {"SYSCTL-003": 5},
}


class CheckStatus(str, Enum):
    """Status of an individual rule check."""

    PASS = "pass"
    FAIL = "fail"
    SKIPPED = "skipped"


@dataclass(frozen=True)
class RuleMetadata:
    """Static metadata describing an audit rule."""

    rule_id: str
    title: str
    category: str
    default_severity: Severity
    description: str


@dataclass(frozen=True)
class Finding:
    """A security finding detected in an OPNsense config.xml."""

    rule_id: str
    title: str
    severity: Severity
    category: str
    xpath: str
    message: str
    remediation: str
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "category": self.category,
            "xpath": self.xpath,
            "message": self.message,
            "remediation": self.remediation,
            "evidence": self.evidence,
        }


@dataclass(frozen=True)
class PassedCheck:
    """A security check that passed validation."""

    rule_id: str
    title: str
    category: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "category": self.category,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class PolicyConfig:
    """Configurable audit policy flags."""

    ignored_rules: frozenset[str] = field(default_factory=frozenset)
    require_proxy: bool = False
    min_severity: Severity = Severity.INFO
    profile: AuditProfile | str = AuditProfile.STRICT

    def __post_init__(self) -> None:
        if not isinstance(self.profile, AuditProfile):
            object.__setattr__(self, "profile", AuditProfile(self.profile))


@dataclass
class AuditReport:
    """Complete result of auditing an OPNsense configuration."""

    source: str
    findings: list[Finding] = field(default_factory=list)
    passed_checks: list[PassedCheck] = field(default_factory=list)
    ignored_rules: list[str] = field(default_factory=list)
    profile: str = AuditProfile.STRICT.value
    rule_penalty_caps: dict[str, int] = field(default_factory=dict)
    audited_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    @property
    def severity_counts(self) -> dict[str, int]:
        counts = {sev.value: 0 for sev in reversed(list(Severity))}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    @property
    def score(self) -> int:
        profile_key = (
            self.profile.value
            if isinstance(self.profile, AuditProfile)
            else str(self.profile)
        )
        caps = dict(_PROFILE_RULE_PENALTY_CAPS.get(profile_key, {}))
        caps.update({k.upper(): v for k, v in self.rule_penalty_caps.items()})

        per_rule_penalty: dict[str, int] = {}
        per_rule_sev: dict[str, Severity] = {}
        for finding in self.findings:
            rule_id = finding.rule_id.upper()
            per_rule_penalty[rule_id] = (
                per_rule_penalty.get(rule_id, 0) + finding.severity.weight
            )
            if rule_id not in per_rule_sev or finding.severity.weight > per_rule_sev[rule_id].weight:
                per_rule_sev[rule_id] = finding.severity

        sev_group_totals: dict[str, int] = {}
        for rule_id, raw_penalty in per_rule_penalty.items():
            cap = caps.get(rule_id)
            rule_pen = min(raw_penalty, cap) if cap is not None else raw_penalty
            sev_key = per_rule_sev[rule_id].value
            sev_group_totals[sev_key] = sev_group_totals.get(sev_key, 0) + rule_pen

        # Cap non-critical severity groups so configurations without CRITICAL
        # findings do not bottom out at 0/100 alongside exposed-WAN configs.
        group_caps = (
            {
                Severity.HIGH.value: 30,
                Severity.MEDIUM.value: 20,
                Severity.LOW.value: 10,
                Severity.INFO.value: 0,
            }
            if profile_key == AuditProfile.HOMELAB_DOUBLE_NAT.value
            else {}
        )
        total_penalty = 0
        for sev_key, group_pen in sev_group_totals.items():
            gcap = group_caps.get(sev_key)
            total_penalty += min(group_pen, gcap) if gcap is not None else group_pen
        return max(0, 100 - total_penalty)

    @property
    def grade(self) -> str:
        s = self.score
        if s >= 90:
            return "A"
        if s >= 80:
            return "B"
        if s >= 70:
            return "C"
        if s >= 60:
            return "D"
        return "F"

    def has_findings_at_or_above(self, threshold: Severity) -> bool:
        return any(f.severity >= threshold for f in self.findings)

    def filtered(self, min_severity: Severity) -> AuditReport:
        """Return a shallow copy containing only findings >= min_severity."""
        return AuditReport(
            source=self.source,
            findings=[f for f in self.findings if f.severity >= min_severity],
            passed_checks=list(self.passed_checks),
            ignored_rules=list(self.ignored_rules),
            profile=self.profile,
            rule_penalty_caps=dict(self.rule_penalty_caps),
            audited_at=self.audited_at,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "audited_at": self.audited_at,
            "summary": {
                "profile": self.profile,
                "score": self.score,
                "grade": self.grade,
                "total_findings": len(self.findings),
                "total_passed": len(self.passed_checks),
                "severity_counts": self.severity_counts,
                "ignored_rules": self.ignored_rules,
            },
            "findings": [f.to_dict() for f in self.findings],
            "passed_checks": [p.to_dict() for p in self.passed_checks],
        }
