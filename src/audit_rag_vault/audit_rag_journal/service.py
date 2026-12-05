"""Public service facade for persisting verified compliance reports and atomic JSON exports."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable

from audit_rag_vault.citation_span_verifier.contracts import VerificationReport
from audit_rag_vault.core import VaultWalDB, compute_stable_digest
from audit_rag_vault.dual_evidence_retriever.contracts import RetrievalResponse
from audit_rag_vault.followup_intent_tracker.contracts import RewriteResult

from .compliance_ledger import ComplianceLedgerStore, evaluate_zero_leakage
from .contracts import (
    ComplianceJournalEntry,
    JournalExportResult,
    JournalRecordOutcome,
    JournalSummaryMetrics,
)


class AuditRagJournalService:
    """Records cross-module ACL/revision pruning and grounded citation reports into SQLite WAL."""

    def __init__(self, db: VaultWalDB) -> None:
        self._store = ComplianceLedgerStore(db)

    def record_interaction(
        self,
        session_id: str,
        rewrite: RewriteResult,
        retrieval: RetrievalResponse,
        verification: VerificationReport,
        enforce_zero_leakage: bool = True,
        request_id: str | None = None,
        disclosure: dict[str, Any] | None = None,
    ) -> JournalRecordOutcome:
        """Assemble, verify zero-leakage invariants, and persist a compliance journal entry.

        Idempotency: when request_id (the business ticket / 单号) is supplied, the
        entry_id is derived from it, so a same-order retry is recorded exactly once
        and the replayed call returns the original entry with deduplicated=True.
        """
        hit_revs = [hit.revision_id for hit in retrieval.hits]
        leakage = evaluate_zero_leakage(
            cited_revision_ids=verification.cited_revision_ids,
            returned_hit_revision_ids=hit_revs,
            blocked_revision_ids=retrieval.blocked_revision_ids,
            pruned_revision_ids=retrieval.pruned_revision_ids,
        )
        if request_id:
            entry_id = f"JRN-{compute_stable_digest({'request_id': request_id})[:14].upper()}"
        else:
            entry_seed = {
                "session_id": session_id,
                "auditor_id": retrieval.auditor_id,
                "query_ts": retrieval.query_ts,
                "original_query": rewrite.original_utterance,
                "rewritten_query": rewrite.rewritten_query,
                "acl_digest": retrieval.acl_digest,
                "lineage_digest": retrieval.lineage_digest,
                "turn_count": rewrite.updated_state.turn_count,
            }
            entry_id = f"JRN-{compute_stable_digest(entry_seed)[:14].upper()}"
        report_payload = {
            "rewrite": rewrite.to_dict(),
            "retrieval": retrieval.to_dict(),
            "verification": verification.to_dict(),
        }
        entry = ComplianceJournalEntry(
            entry_id=entry_id,
            session_id=session_id,
            auditor_id=retrieval.auditor_id,
            engagement_id=retrieval.engagement_id,
            query_ts=retrieval.query_ts,
            original_query=rewrite.original_utterance,
            rewritten_query=rewrite.rewritten_query,
            acl_digest=retrieval.acl_digest,
            lineage_digest=retrieval.lineage_digest,
            cache_hit=retrieval.cache_hit,
            blocked_unauthorized_count=retrieval.blocked_unauthorized_count,
            pruned_inactive_revision_count=retrieval.pruned_inactive_revision_count,
            abstained=verification.abstained,
            abstention_code=verification.abstention_code,
            overall_calibrated_prob=verification.overall_calibrated_prob,
            cited_revision_ids=verification.cited_revision_ids,
            leakage_check=leakage,
            report_payload=report_payload,
            request_id=request_id,
            disclosure=disclosure,
        )
        persisted, deduplicated = self._store.append_entry(
            entry, enforce_zero_leakage=enforce_zero_leakage
        )
        return JournalRecordOutcome(
            entry=persisted,
            deduplicated=deduplicated,
            request_id=request_id,
        )

    def get_entry(self, entry_id: str) -> ComplianceJournalEntry | None:
        return self._store.get_entry(entry_id)

    def list_entries(
        self,
        session_id: str | None = None,
        auditor_id: str | None = None,
        request_id: str | None = None,
        limit: int = 100,
    ) -> list[ComplianceJournalEntry]:
        return self._store.list_entries(
            session_id=session_id,
            auditor_id=auditor_id,
            request_id=request_id,
            limit=limit,
        )

    def summarize(self) -> JournalSummaryMetrics:
        return self._store.summarize()

    def export_json(
        self,
        export_path: str | Path,
        entry_transform: Callable[[dict], dict] | None = None,
    ) -> JournalExportResult:
        return self._store.export_atomic_json(export_path, entry_transform=entry_transform)
