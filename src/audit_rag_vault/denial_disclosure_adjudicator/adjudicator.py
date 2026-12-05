"""Pure adjudication logic deciding the disclosure caliber (拒答披露口径) of security denials.

Trade-off being adjudicated:
- EXPLICIT_INTERCEPT_NOTICE: clearly states a clearance interception fired and offers an
  elevation path, which is convenient for legitimate auditors to apply for privilege
  escalation — but confirms the probed subject has classified workpapers (existence leak).
- OPAQUE_NO_MATCH: returns a uniform vague denial indistinguishable from a genuine
  no-match abstention, which kills existence probing oracles but slows legitimate
  collaboration (the auditor cannot tell a classified hit from an empty index).
"""

from __future__ import annotations

from .contracts import (
    CALIBER_EXPLICIT,
    CALIBER_NOT_REQUIRED,
    CALIBER_OPAQUE,
    UNTRUSTED_DENIAL_REASONS,
    DenialContext,
    DisclosurePolicy,
    DisclosureRuling,
)


def build_explicit_message(policy: DisclosurePolicy, effective_max_clearance: str | None) -> str:
    """Explicit intercept notice: offers an elevation path without naming subjects/revisions."""
    clearance_note = effective_max_clearance or "无有效授权"
    return (
        f"您的核查请求触发项目组密级权限拦截（当前有效最高密级：{clearance_note}）。"
        f"如需调阅更高密级底稿，请通过{policy.elevation_channel}申请提权后重试；"
        "本次拦截已记入合规台账。"
    )


def adjudicate_disclosure(
    context: DenialContext | None,
    policy: DisclosurePolicy,
    internal_code: str | None,
    internal_message: str | None,
) -> DisclosureRuling:
    """Rule how much one ABSTAIN_UNAUTHORIZED denial may reveal to the requester.

    Adaptive policy rationale:
    - Untrusted principals (revoked / no grant / cross-engagement) always get the opaque
      caliber: they have no legitimate elevation path via this entry, and confirming the
      existence of classified workpapers to them is the dominant risk.
    - Repeated unauthorized probing at or beyond probe_threshold forces the opaque caliber
      and flags probe_detected, so the entry cannot be abused as an existence oracle.
    - Vetted project members in good standing (active grant + elevation-eligible role) get
      the explicit caliber with elevation guidance: the bounded existence leak is accepted
      in exchange for collaboration efficiency.
    """
    prior_denials = context.prior_unauthorized_denial_count if context else 0
    probe_detected = prior_denials >= policy.probe_threshold

    if internal_code != "ABSTAIN_UNAUTHORIZED":
        return DisclosureRuling(
            caliber=CALIBER_NOT_REQUIRED,
            rationale_codes=("NOT_A_SECURITY_DENIAL",),
            probe_detected=probe_detected,
            elevation_guidance_offered=False,
            outward_code=internal_code,
            outward_message=internal_message,
            internal_code=internal_code,
            policy_mode=policy.mode,
        )

    rationale: list[str] = []
    if policy.mode == "explicit":
        caliber = CALIBER_EXPLICIT
        rationale.append("POLICY_FORCED_EXPLICIT")
    elif policy.mode == "opaque":
        caliber = CALIBER_OPAQUE
        rationale.append("POLICY_FORCED_OPAQUE")
    else:
        denial_reasons = set(context.denial_reason_codes) if context else set()
        untrusted = sorted(denial_reasons & UNTRUSTED_DENIAL_REASONS)
        has_active_grant = bool(context and context.has_active_grant)
        requester_role = context.requester_role if context else None
        if untrusted or context is None:
            caliber = CALIBER_OPAQUE
            rationale.append("PRINCIPAL_NOT_IN_GOOD_STANDING")
            rationale.extend(f"DENIAL_{code}" for code in untrusted)
        elif probe_detected:
            caliber = CALIBER_OPAQUE
            rationale.append("REPEATED_PROBE_PATTERN")
        elif has_active_grant and requester_role is not None and requester_role in policy.explicit_roles:
            caliber = CALIBER_EXPLICIT
            rationale.append("ELEVATION_PATH_AVAILABLE")
        else:
            caliber = CALIBER_OPAQUE
            rationale.append("NO_ELEVATION_PATH")

    if probe_detected and "REPEATED_PROBE_PATTERN" not in rationale:
        rationale.append("REPEATED_PROBE_PATTERN")

    if caliber == CALIBER_EXPLICIT:
        outward_code = internal_code
        clearance = context.effective_max_clearance if context else None
        outward_message = build_explicit_message(policy, clearance)
    else:
        # Opaque caliber mirrors the exact no-match shape this requester would observe:
        # with zero eligible chunks the genuine response is the empty-index refusal,
        # otherwise it is the calibrated OOD low-confidence refusal.
        outward_code = policy.opaque_code
        eligible = context.eligible_chunk_count if context else 0
        outward_message = policy.opaque_message if eligible == 0 else policy.ood_message

    return DisclosureRuling(
        caliber=caliber,
        rationale_codes=tuple(rationale),
        probe_detected=probe_detected,
        elevation_guidance_offered=(caliber == CALIBER_EXPLICIT),
        outward_code=outward_code,
        outward_message=outward_message,
        internal_code=internal_code,
        policy_mode=policy.mode,
    )
