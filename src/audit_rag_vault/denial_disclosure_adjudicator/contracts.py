"""Data contracts for denial disclosure caliber adjudication and compliance answer reports."""

from __future__ import annotations

import dataclasses
from typing import Any

# Disclosure calibers (拒答披露口径) the adjudicator can rule for a security denial.
CALIBER_EXPLICIT = "EXPLICIT_INTERCEPT_NOTICE"
CALIBER_OPAQUE = "OPAQUE_NO_MATCH"
CALIBER_NOT_REQUIRED = "NOT_REQUIRED"

DISCLOSURE_CALIBERS = frozenset({CALIBER_EXPLICIT, CALIBER_OPAQUE, CALIBER_NOT_REQUIRED})

# Denial reason codes (from M3 AclDecision) that mark the principal as untrusted for
# disclosure purposes: no legitimate elevation path exists via this entry point.
UNTRUSTED_DENIAL_REASONS = frozenset(
    {"GRANT_REVOKED", "NO_ACTIVE_GRANT", "ENGAGEMENT_SCOPE_MISMATCH"}
)


@dataclasses.dataclass(frozen=True)
class DisclosurePolicy:
    """Policy knobs governing denial disclosure caliber adjudication and redaction."""

    mode: str = "adaptive"  # explicit | opaque | adaptive
    explicit_roles: tuple[str, ...] = ("SENIOR_AUDITOR", "ENGAGEMENT_PARTNER", "COMPLIANCE_ADMIN")
    privileged_roles: tuple[str, ...] = ("ENGAGEMENT_PARTNER", "COMPLIANCE_ADMIN", "AUDIT_COMMITTEE")
    probe_threshold: int = 2
    elevation_channel: str = "项目组密级管理员工单流"
    redaction_marker: str = "[REDACTED-CLASSIFIED]"
    opaque_code: str = "ABSTAIN_OOD_LOW_CONFIDENCE"
    opaque_message: str = "未检索到与当前核查问题相关的有效现行底稿。"
    ood_message: str = "校准后证据置信度不足或问题超出授权底稿分布范围，已触发安全拒识。"

    def validate(self) -> None:
        if self.mode not in {"explicit", "opaque", "adaptive"}:
            raise ValueError("disclosure mode must be explicit | opaque | adaptive")
        if self.probe_threshold < 1:
            raise ValueError("probe_threshold must be >= 1")
        if not self.opaque_code or not self.opaque_message or not self.ood_message:
            raise ValueError("opaque_code, opaque_message and ood_message must be non-empty")

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "explicit_roles": list(self.explicit_roles),
            "privileged_roles": list(self.privileged_roles),
            "probe_threshold": self.probe_threshold,
            "elevation_channel": self.elevation_channel,
            "redaction_marker": self.redaction_marker,
            "opaque_code": self.opaque_code,
            "opaque_message": self.opaque_message,
            "ood_message": self.ood_message,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any] | None) -> "DisclosurePolicy":
        payload = dict(raw or {})
        policy = cls(
            mode=str(payload.get("mode", "adaptive")),
            explicit_roles=tuple(str(r) for r in payload.get("explicit_roles", cls.explicit_roles)),
            privileged_roles=tuple(
                str(r) for r in payload.get("privileged_roles", cls.privileged_roles)
            ),
            probe_threshold=int(payload.get("probe_threshold", 2)),
            elevation_channel=str(payload.get("elevation_channel", cls.elevation_channel)),
            redaction_marker=str(payload.get("redaction_marker", cls.redaction_marker)),
            opaque_code=str(payload.get("opaque_code", cls.opaque_code)),
            opaque_message=str(payload.get("opaque_message", cls.opaque_message)),
            ood_message=str(payload.get("ood_message", cls.ood_message)),
        )
        policy.validate()
        return policy


@dataclasses.dataclass(frozen=True)
class DenialContext:
    """Observed signals about one unauthorized denial, feeding the caliber adjudication."""

    auditor_id: str
    engagement_id: str
    query_ts: str
    requester_role: str | None
    has_active_grant: bool
    has_grant_history: bool
    denial_reason_codes: tuple[str, ...]
    prior_unauthorized_denial_count: int
    cross_engagement_reset: bool
    effective_max_clearance: str | None
    eligible_chunk_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class DisclosureRuling:
    """System adjudication of how much a security denial may disclose to the requester."""

    caliber: str
    rationale_codes: tuple[str, ...]
    probe_detected: bool
    elevation_guidance_offered: bool
    outward_code: str | None
    outward_message: str | None
    internal_code: str | None
    policy_mode: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "caliber": self.caliber,
            "rationale_codes": list(self.rationale_codes),
            "probe_detected": self.probe_detected,
            "elevation_guidance_offered": self.elevation_guidance_offered,
            "outward_code": self.outward_code,
            "outward_message": self.outward_message,
            "internal_code": self.internal_code,
            "policy_mode": self.policy_mode,
        }


@dataclasses.dataclass(frozen=True)
class ComplianceAnswerReport:
    """合规答复报告: governance artifact for one adjudicated denial (or grounded answer)."""

    report_id: str
    entry_id: str
    request_id: str | None
    deduplicated: bool
    auditor_id: str
    engagement_id: str
    query_ts: str
    ruling: DisclosureRuling
    internal_abstention_code: str | None
    blocked_unauthorized_count: int
    pruned_inactive_revision_count: int
    prior_unauthorized_denial_count: int
    cross_engagement_reset: bool
    leakage_passed: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "report_id": self.report_id,
            "entry_id": self.entry_id,
            "request_id": self.request_id,
            "deduplicated": self.deduplicated,
            "auditor_id": self.auditor_id,
            "engagement_id": self.engagement_id,
            "query_ts": self.query_ts,
            "ruling": self.ruling.to_dict(),
            "internal_abstention_code": self.internal_abstention_code,
            "blocked_unauthorized_count": self.blocked_unauthorized_count,
            "pruned_inactive_revision_count": self.pruned_inactive_revision_count,
            "prior_unauthorized_denial_count": self.prior_unauthorized_denial_count,
            "cross_engagement_reset": self.cross_engagement_reset,
            "leakage_passed": self.leakage_passed,
        }
