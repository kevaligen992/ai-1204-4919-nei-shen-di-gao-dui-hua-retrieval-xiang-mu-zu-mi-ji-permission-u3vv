"""Public service facade for denial disclosure adjudication and clearance-scoped redaction."""

from __future__ import annotations

from typing import Any, Mapping, Sequence

from audit_rag_vault.audit_rag_journal.service import AuditRagJournalService
from audit_rag_vault.clearance_acl_gate.contracts import ClearanceCandidate
from audit_rag_vault.clearance_acl_gate.service import ClearanceAclGateService

from .adjudicator import adjudicate_disclosure
from .contracts import (
    DenialContext,
    DisclosurePolicy,
    DisclosureRuling,
)
from .redactor import (
    collect_entry_candidates,
    compute_authorized_revision_ids,
    redact_journal_entry_dict,
    redact_revision_records,
    scope_grants_for_requester,
)


class DenialDisclosureAdjudicatorService:
    """Adjudicates denial disclosure calibers and enforces 原文 redaction on read surfaces."""

    def __init__(
        self,
        acl_service: ClearanceAclGateService,
        journal_service: AuditRagJournalService,
        policy: DisclosurePolicy | None = None,
    ) -> None:
        self.acl_service = acl_service
        self.journal_service = journal_service
        self.policy = policy or DisclosurePolicy()
        self.policy.validate()

    def requester_role(self, requester_id: str, query_ts: str) -> str | None:
        """Resolve the highest-ranked active (non-revoked, in-window) role for a requester."""
        if not requester_id:
            return None
        active_roles = [
            grant.role
            for grant in self.acl_service.list_grants(auditor_id=requester_id)
            if self.acl_service.verify_window_membership(query_ts, grant)
        ]
        return max(active_roles, default=None)

    def is_privileged(self, requester_id: str, query_ts: str) -> bool:
        """Privileged roles may read full compliance answer reports (rulings, true codes)."""
        role = self.requester_role(requester_id, query_ts)
        return role is not None and role in self.policy.privileged_roles

    def count_prior_unauthorized_denials(self, auditor_id: str) -> int:
        """Probe history: prior journal entries internally adjudicated ABSTAIN_UNAUTHORIZED."""
        entries = self.journal_service.list_entries(auditor_id=auditor_id, limit=10000)
        return sum(1 for e in entries if e.abstained and e.abstention_code == "ABSTAIN_UNAUTHORIZED")

    def build_denial_context(
        self,
        auditor_id: str,
        engagement_id: str,
        query_ts: str,
        denial_reason_codes: Sequence[str],
        cross_engagement_reset: bool = False,
        eligible_chunk_count: int = 0,
    ) -> DenialContext:
        """Assemble adjudication signals from ACL grants and journal probe history."""
        grants = self.acl_service.list_grants(auditor_id=auditor_id, engagement_id=engagement_id)
        active = [
            grant
            for grant in grants
            if self.acl_service.verify_window_membership(query_ts, grant)
        ]
        best = max(active, key=lambda g: (g.rank(), g.grant_id), default=None)
        return DenialContext(
            auditor_id=auditor_id,
            engagement_id=engagement_id,
            query_ts=query_ts,
            requester_role=best.role if best else None,
            has_active_grant=bool(active),
            has_grant_history=bool(grants),
            denial_reason_codes=tuple(sorted(set(denial_reason_codes))),
            prior_unauthorized_denial_count=self.count_prior_unauthorized_denials(auditor_id),
            cross_engagement_reset=cross_engagement_reset,
            effective_max_clearance=best.max_clearance if best else None,
            eligible_chunk_count=eligible_chunk_count,
        )

    def adjudicate(
        self,
        context: DenialContext | None,
        internal_code: str | None,
        internal_message: str | None,
    ) -> DisclosureRuling:
        """Rule the disclosure caliber for one denial (see adjudicator for the trade-off)."""
        return adjudicate_disclosure(context, self.policy, internal_code, internal_message)

    def adjudicate_outcome(
        self,
        auditor_id: str,
        engagement_id: str,
        query_ts: str,
        denial_reason_codes: Sequence[str],
        cross_engagement_reset: bool,
        internal_code: str | None,
        internal_message: str | None,
        eligible_chunk_count: int = 0,
    ) -> tuple[DisclosureRuling, DenialContext | None]:
        """Build denial context only for security denials, then rule the caliber."""
        context: DenialContext | None = None
        if internal_code == "ABSTAIN_UNAUTHORIZED":
            context = self.build_denial_context(
                auditor_id=auditor_id,
                engagement_id=engagement_id,
                query_ts=query_ts,
                denial_reason_codes=denial_reason_codes,
                cross_engagement_reset=cross_engagement_reset,
                eligible_chunk_count=eligible_chunk_count,
            )
        ruling = self.adjudicate(context, internal_code, internal_message)
        return ruling, context

    def authorized_revision_ids(
        self,
        requester_id: str,
        query_ts: str,
        candidates: Sequence[ClearanceCandidate],
    ) -> frozenset[str]:
        return compute_authorized_revision_ids(
            self.acl_service, requester_id, query_ts, candidates
        )

    def redact_revisions(
        self,
        records: Sequence[Any],
        requester_id: str,
        query_ts: str,
    ) -> tuple[list[dict[str, Any]], int]:
        """回查底稿: strip original content from revisions beyond the requester's authority."""
        candidates = [
            ClearanceCandidate(
                revision_id=r.revision_id,
                workpaper_id=r.workpaper_id,
                engagement_id=r.engagement_id,
                clearance_level=r.clearance_level,
            )
            for r in records
        ]
        allowed = self.authorized_revision_ids(requester_id, query_ts, candidates)
        return redact_revision_records(records, allowed, self.policy.redaction_marker)

    def journal_redaction_scope(
        self,
        entry_dicts: Sequence[dict[str, Any]],
        revision_lookup: Mapping[str, tuple[str, str]],
        requester_id: str,
        query_ts: str,
    ) -> frozenset[str]:
        """Compute the requester's authorized revision set across a batch of entries once."""
        candidates = collect_entry_candidates(entry_dicts, revision_lookup)
        return self.authorized_revision_ids(requester_id, query_ts, candidates)

    def redact_entry_dict(
        self,
        entry_dict: dict[str, Any],
        allowed_revision_ids: frozenset[str],
    ) -> tuple[dict[str, Any], int]:
        """Redact 原文 spans in one entry dict against a precomputed authorized set."""
        return redact_journal_entry_dict(
            entry_dict, allowed_revision_ids, self.policy.redaction_marker
        )

    def redact_journal_entries(
        self,
        entry_dicts: list[dict[str, Any]],
        revision_lookup: Mapping[str, tuple[str, str]],
        requester_id: str,
        query_ts: str,
    ) -> tuple[list[dict[str, Any]], int]:
        """台账导出/回查: redact 原文 spans inside persisted entry payloads per requester."""
        allowed = self.journal_redaction_scope(
            entry_dicts, revision_lookup, requester_id, query_ts
        )
        total_redacted = 0
        redacted_entries: list[dict[str, Any]] = []
        for entry_dict in entry_dicts:
            redacted_dict, count = self.redact_entry_dict(entry_dict, allowed)
            redacted_entries.append(redacted_dict)
            total_redacted += count
        return redacted_entries, total_redacted

    def scope_grants(
        self,
        requester_id: str,
        query_ts: str,
        auditor_id: str | None = None,
        engagement_id: str | None = None,
    ) -> tuple[list[dict[str, Any]], str]:
        """授权回查: non-privileged requesters only ever see their own grant rows."""
        privileged = self.is_privileged(requester_id, query_ts)
        if privileged:
            grants = self.acl_service.list_grants(auditor_id=auditor_id, engagement_id=engagement_id)
        else:
            grants = self.acl_service.list_grants(auditor_id=requester_id or None)
        return scope_grants_for_requester(grants, requester_id, privileged)
