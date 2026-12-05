"""Clearance-scoped redaction for read-back surfaces: revisions, grants, and journal exports.

Original workpaper text (原文) is disclosed only when the requester holds an active,
non-revoked grant covering the revision's engagement and clearance tier at query time —
the exact same rule M3 enforces before retrieval. Anonymous or revoked requesters get
metadata only; every redacted span is replaced by the policy redaction marker.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping, Sequence

from audit_rag_vault.clearance_acl_gate.contracts import ClearanceCandidate
from audit_rag_vault.clearance_acl_gate.service import ClearanceAclGateService


def compute_authorized_revision_ids(
    acl_service: ClearanceAclGateService,
    requester_id: str,
    query_ts: str,
    candidates: Sequence[ClearanceCandidate],
) -> frozenset[str]:
    """Authorize candidates per engagement so cross-engagement spans stay isolated."""
    if not requester_id:
        return frozenset()
    by_engagement: dict[str, list[ClearanceCandidate]] = {}
    for cand in candidates:
        by_engagement.setdefault(cand.engagement_id, []).append(cand)
    allowed: set[str] = set()
    for engagement_id, group in by_engagement.items():
        summary = acl_service.authorize_candidates(
            auditor_id=requester_id,
            engagement_id=engagement_id,
            query_ts=query_ts,
            candidates=group,
        )
        allowed.update(summary.allowed_revision_ids)
    return frozenset(allowed)


def redact_revision_records(
    records: Sequence[Any],
    allowed_revision_ids: frozenset[str],
    marker: str,
) -> tuple[list[dict[str, Any]], int]:
    """Strip original content from revisions the requester may not read."""
    redacted_count = 0
    output: list[dict[str, Any]] = []
    for record in records:
        item = record.to_dict()
        if record.revision_id in allowed_revision_ids:
            item["content_redacted"] = False
        else:
            item.pop("content", None)
            item["content_redacted"] = True
            item["redaction_marker"] = marker
            redacted_count += 1
        output.append(item)
    return output, redacted_count


def _iter_payload_revision_ids(payload: Mapping[str, Any]) -> Iterable[str]:
    retrieval = payload.get("retrieval") or {}
    for hit in retrieval.get("hits") or []:
        rev = hit.get("revision_id")
        if rev:
            yield str(rev)
    verification = payload.get("verification") or {}
    for sentence in verification.get("sentences") or []:
        for citation in sentence.get("citations") or []:
            rev = citation.get("revision_id")
            if rev:
                yield str(rev)


def collect_entry_candidates(
    entry_dicts: Sequence[Mapping[str, Any]],
    revision_lookup: Mapping[str, tuple[str, str]],
) -> list[ClearanceCandidate]:
    """Build clearance candidates from journal payloads plus revision metadata lookup."""
    candidates: dict[str, ClearanceCandidate] = {}
    for entry in entry_dicts:
        payload = entry.get("report_payload") or {}
        retrieval = payload.get("retrieval") or {}
        for hit in retrieval.get("hits") or []:
            rev = str(hit.get("revision_id"))
            if rev and rev not in candidates:
                candidates[rev] = ClearanceCandidate(
                    revision_id=rev,
                    workpaper_id=str(hit.get("workpaper_id", "")),
                    engagement_id=str(hit.get("engagement_id", "")),
                    clearance_level=str(hit.get("clearance_level", "PUBLIC")),
                )
        for rev in _iter_payload_revision_ids(payload):
            if rev not in candidates and rev in revision_lookup:
                engagement_id, clearance_level = revision_lookup[rev]
                candidates[rev] = ClearanceCandidate(
                    revision_id=rev,
                    workpaper_id="",
                    engagement_id=engagement_id,
                    clearance_level=clearance_level,
                )
    return list(candidates.values())


def redact_journal_entry_dict(
    entry_dict: dict[str, Any],
    allowed_revision_ids: frozenset[str],
    marker: str,
) -> tuple[dict[str, Any], int]:
    """Redact 原文 spans (hit raw_text, citation quoted_raw, grounded sentence_text)."""
    redacted = 0
    payload = entry_dict.get("report_payload") or {}
    retrieval = payload.get("retrieval") or {}
    for hit in retrieval.get("hits") or []:
        if str(hit.get("revision_id")) not in allowed_revision_ids and hit.get("raw_text"):
            hit["raw_text"] = marker
            hit["redacted"] = True
            redacted += 1
    verification = payload.get("verification") or {}
    for sentence in verification.get("sentences") or []:
        citations = sentence.get("citations") or []
        sentence_revs = {str(c.get("revision_id")) for c in citations if c.get("revision_id")}
        unauthorized = bool(sentence_revs) and not sentence_revs <= allowed_revision_ids
        for citation in citations:
            if str(citation.get("revision_id")) not in allowed_revision_ids and citation.get(
                "quoted_raw"
            ):
                citation["quoted_raw"] = marker
                citation["redacted"] = True
                redacted += 1
        if unauthorized and sentence.get("sentence_text"):
            sentence["sentence_text"] = marker
            sentence["redacted"] = True
            redacted += 1
    return entry_dict, redacted


def scope_grants_for_requester(
    grants: Sequence[Any],
    requester_id: str,
    privileged: bool,
) -> tuple[list[dict[str, Any]], str]:
    """Scope grant visibility: privileged roles see all; others only their own grants."""
    if privileged:
        return [g.to_dict() for g in grants], "PRIVILEGED_FULL_VIEW"
    own = [g.to_dict() for g in grants if g.auditor_id == requester_id]
    return own, "OWN_GRANTS_ONLY"
