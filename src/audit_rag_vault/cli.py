"""CLI entrypoint and seven-module orchestrator for audit_rag_vault."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

from audit_rag_vault.audit_rag_journal.service import AuditRagJournalService
from audit_rag_vault.citation_span_verifier.contracts import VerificationConfig
from audit_rag_vault.citation_span_verifier.service import CitationSpanVerifierService
from audit_rag_vault.clearance_acl_gate.contracts import ClearanceCandidate, ClearanceGrant
from audit_rag_vault.clearance_acl_gate.service import ClearanceAclGateService
from audit_rag_vault.core import AuditVaultError, VaultPolicy, VaultWalDB, load_vault_policy
from audit_rag_vault.denial_disclosure_adjudicator.contracts import (
    CALIBER_OPAQUE,
    ComplianceAnswerReport,
    DisclosurePolicy,
)
from audit_rag_vault.denial_disclosure_adjudicator.service import (
    DenialDisclosureAdjudicatorService,
)
from audit_rag_vault.dual_evidence_retriever.contracts import RetrievalConfig
from audit_rag_vault.dual_evidence_retriever.service import DualEvidenceRetrieverService
from audit_rag_vault.followup_intent_tracker.contracts import (
    BeamRewriteConfig,
    DialogueTurn,
    TrackerState,
)
from audit_rag_vault.followup_intent_tracker.service import FollowupIntentTrackerService
from audit_rag_vault.revision_expiry_chain.contracts import WorkpaperRevisionRecord
from audit_rag_vault.revision_expiry_chain.service import RevisionExpiryChainService
from audit_rag_vault.workpaper_chunk_indexer.contracts import (
    ChunkingConfig,
    IndexedChunk,
    WorkpaperSourceDoc,
)
from audit_rag_vault.workpaper_chunk_indexer.service import WorkpaperChunkIndexerService


def _default_project_root() -> Path:
    return Path(__file__).resolve().parents[2]


class AuditRagVaultEngine:
    """Coordinates all seven domain modules over a shared SQLite WAL store and policy."""

    def __init__(
        self,
        db_path: str | Path = ":memory:",
        policy_path: str | Path | None = None,
        data_dir: str | Path | None = None,
    ) -> None:
        root = _default_project_root()
        resolved_policy = policy_path or os.environ.get(
            "AUDIT_VAULT_POLICY", str(root / "configs" / "audit_rag_policy.json")
        )
        self.data_dir = Path(
            data_dir or os.environ.get("AUDIT_VAULT_DATA_DIR", str(root / "sample_data"))
        )
        self.policy: VaultPolicy = load_vault_policy(resolved_policy)
        self.db = VaultWalDB(db_path)

        self.indexer = WorkpaperChunkIndexerService(
            ChunkingConfig(
                max_chars=int(self.policy.chunking["max_chars"]),
                overlap_chars=int(self.policy.chunking["overlap_chars"]),
                min_chunk_chars=int(self.policy.chunking["min_chunk_chars"]),
                preserve_subject_codes=bool(self.policy.chunking["preserve_subject_codes"]),
            )
        )
        self.tracker = FollowupIntentTrackerService(
            BeamRewriteConfig(
                beam_width=int(self.policy.beam_rewrite["beam_width"]),
                max_terms=int(self.policy.beam_rewrite["max_terms"]),
                length_penalty_alpha=float(self.policy.beam_rewrite["length_penalty_alpha"]),
                no_repeat_ngram_size=int(self.policy.beam_rewrite["no_repeat_ngram_size"]),
                min_rewrite_terms=int(self.policy.beam_rewrite["min_rewrite_terms"]),
            )
        )
        self.acl = ClearanceAclGateService(self.db)
        self.revisions = RevisionExpiryChainService(self.db)
        self.retriever = DualEvidenceRetrieverService(
            acl_service=self.acl,
            revision_service=self.revisions,
            indexer_service=self.indexer,
            config=RetrievalConfig(
                bm25_k1=float(self.policy.retrieval["bm25_k1"]),
                bm25_b=float(self.policy.retrieval["bm25_b"]),
                rrf_k=int(self.policy.retrieval["rrf_k"]),
                lexical_weight=float(self.policy.retrieval["lexical_weight"]),
                semantic_weight=float(self.policy.retrieval["semantic_weight"]),
                embedding_dim=int(self.policy.retrieval["embedding_dim"]),
                ips_gamma=float(self.policy.retrieval["ips_gamma"]),
                top_k=int(self.policy.retrieval["top_k"]),
                cache_max_entries=int(self.policy.retrieval["cache_max_entries"]),
            ),
        )
        self.verifier = CitationSpanVerifierService(
            config=VerificationConfig(
                default_temperature=float(self.policy.verification["default_temperature"]),
                min_grounded_prob=float(self.policy.verification["min_grounded_prob"]),
                ood_energy_threshold=float(self.policy.verification["ood_energy_threshold"]),
                min_token_overlap=float(self.policy.verification["min_token_overlap"]),
                strict_numeric_match=bool(self.policy.verification["strict_numeric_match"]),
            ),
            indexer_service=self.indexer,
        )
        self.journal = AuditRagJournalService(self.db)
        self.disclosure = DenialDisclosureAdjudicatorService(
            acl_service=self.acl,
            journal_service=self.journal,
            policy=DisclosurePolicy.from_dict(self.policy.disclosure),
        )
        self._sessions: dict[str, TrackerState] = {}
        self._indexed_chunks: list[IndexedChunk] = []
        self._indexed_lineage_digest: str = ""

    def load_sample_vault(self) -> dict[str, Any]:
        """Seed SQLite WAL with sample workpaper revisions and clearance grants."""
        wp_path = self.data_dir / "workpaper_revisions.json"
        grant_path = self.data_dir / "clearance_grants.json"
        wp_data = json.loads(wp_path.read_text(encoding="utf-8"))
        grant_data = json.loads(grant_path.read_text(encoding="utf-8"))

        revs = self.revisions.register_revisions_from_dicts(wp_data["workpapers"])
        grants = self.acl.register_grants_from_dicts(grant_data["grants"])
        chunks = self.rebuild_chunk_index()
        return {
            "loaded_revisions": len(revs),
            "loaded_grants": len(grants),
            "indexed_chunks": len(chunks),
            "lineage_digest": self.revisions.lineage_digest(),
            "acl_digest": self.acl.acl_digest(),
        }

    def rebuild_chunk_index(self) -> list[IndexedChunk]:
        """Re-index all stored workpaper revisions whenever lineage digest changes."""
        current_digest = self.revisions.lineage_digest()
        if current_digest == self._indexed_lineage_digest and self._indexed_chunks:
            return self._indexed_chunks
        docs = [
            WorkpaperSourceDoc(
                revision_id=r.revision_id,
                workpaper_id=r.workpaper_id,
                engagement_id=r.engagement_id,
                title=r.title,
                clearance_level=r.clearance_level,
                content=r.content,
                historical_exposure_rank=r.historical_exposure_rank,
            )
            for r in self.revisions.list_revisions()
        ]
        self._indexed_chunks = self.indexer.index_batch(docs)
        self._indexed_lineage_digest = current_digest
        return self._indexed_chunks

    def query_turn(
        self,
        session_id: str,
        auditor_id: str,
        engagement_id: str,
        query_ts: str,
        utterance: str,
        *,
        request_id: str | None = None,
        lexical_scale_multiplier: float = 1.0,
        semantic_scale_multiplier: float = 1.0,
    ) -> dict[str, Any]:
        """Execute full 8-module conversational RAG turn with zero-leakage journal recording.

        Security denials are routed through the disclosure adjudicator: the outward
        answer follows the ruled caliber (explicit intercept notice vs uniform opaque
        no-match), while the full ruling is persisted as the compliance answer report.
        Supplying request_id makes ledger recording idempotent for same-order retries.
        """
        chunks = self.rebuild_chunk_index()
        state = self._sessions.get(session_id) or self.tracker.initial_state(
            session_id, engagement_id
        )
        turn = DialogueTurn(
            turn_index=state.turn_count + 1,
            utterance=utterance,
            engagement_id=engagement_id,
        )
        rewrite = self.tracker.rewrite_turn(turn, state)
        self._sessions[session_id] = rewrite.updated_state

        retrieval = self.retriever.retrieve(
            query_text=rewrite.rewritten_query,
            auditor_id=auditor_id,
            engagement_id=engagement_id,
            query_ts=query_ts,
            indexed_chunks=chunks,
            lexical_scale_multiplier=lexical_scale_multiplier,
            semantic_scale_multiplier=semantic_scale_multiplier,
        )
        raw_map = {r.revision_id: r.content for r in self.revisions.list_revisions()}
        verification = self.verifier.verify_and_synthesize(
            query_text=rewrite.rewritten_query,
            retrieval=retrieval,
            raw_revision_contents=raw_map,
        )
        ruling, denial_context = self.disclosure.adjudicate_outcome(
            auditor_id=auditor_id,
            engagement_id=engagement_id,
            query_ts=retrieval.query_ts,
            denial_reason_codes=retrieval.denied_reason_codes,
            cross_engagement_reset=rewrite.cross_engagement_reset,
            internal_code=verification.abstention_code if verification.abstained else None,
            internal_message=verification.abstention_message if verification.abstained else None,
            eligible_chunk_count=retrieval.eligible_chunk_count,
        )
        outcome = self.journal.record_interaction(
            session_id=session_id,
            rewrite=rewrite,
            retrieval=retrieval,
            verification=verification,
            enforce_zero_leakage=True,
            request_id=request_id,
            disclosure=ruling.to_dict(),
        )
        entry = outcome.entry
        opaque = ruling.caliber == CALIBER_OPAQUE
        outward_code = ruling.outward_code if verification.abstained else None
        outward_message = ruling.outward_message if verification.abstained else None
        report = ComplianceAnswerReport(
            report_id=f"RPT-{entry.entry_id[4:]}",
            entry_id=entry.entry_id,
            request_id=request_id,
            deduplicated=outcome.deduplicated,
            auditor_id=auditor_id,
            engagement_id=engagement_id,
            query_ts=retrieval.query_ts,
            ruling=ruling,
            internal_abstention_code=verification.abstention_code,
            blocked_unauthorized_count=retrieval.blocked_unauthorized_count,
            pruned_inactive_revision_count=retrieval.pruned_inactive_revision_count,
            prior_unauthorized_denial_count=(
                denial_context.prior_unauthorized_denial_count if denial_context else 0
            ),
            cross_engagement_reset=rewrite.cross_engagement_reset,
            leakage_passed=entry.leakage_check.passed,
        )
        return {
            "entry_id": entry.entry_id,
            "request_id": request_id,
            "deduplicated": outcome.deduplicated,
            "session_id": session_id,
            "auditor_id": auditor_id,
            "engagement_id": engagement_id,
            "query_ts": retrieval.query_ts,
            "original_query": rewrite.original_utterance,
            "rewritten_query": rewrite.rewritten_query,
            "coreference_resolved": rewrite.coreference_resolved,
            "cross_engagement_reset": rewrite.cross_engagement_reset,
            "cache_hit": retrieval.cache_hit,
            "blocked_unauthorized_count": 0 if opaque else retrieval.blocked_unauthorized_count,
            "pruned_inactive_revision_count": retrieval.pruned_inactive_revision_count,
            "abstained": verification.abstained,
            "abstention_code": outward_code,
            "abstention_message": outward_message,
            "overall_calibrated_prob": round(verification.overall_calibrated_prob, 6),
            "cited_revision_ids": list(verification.cited_revision_ids),
            "sentences": [s.to_dict() for s in verification.sentences],
            "leakage_check": entry.leakage_check.to_dict(),
            "answer": {
                "abstained": verification.abstained,
                "abstention_code": outward_code,
                "message": outward_message,
            },
            "compliance_report": report.to_dict(),
        }

    def _revision_lookup(self) -> dict[str, tuple[str, str]]:
        return {
            r.revision_id: (r.engagement_id, r.clearance_level)
            for r in self.revisions.list_revisions()
        }

    def list_revisions_scoped(
        self,
        requester_id: str,
        query_ts: str,
        workpaper_id: str | None = None,
    ) -> dict[str, Any]:
        """回查底稿: revision listing with 原文 redacted beyond the requester's authority."""
        records = self.revisions.list_revisions(workpaper_id=workpaper_id)
        scoped, redacted_count = self.disclosure.redact_revisions(records, requester_id, query_ts)
        return {
            "lineage_digest": self.revisions.lineage_digest(),
            "requester_id": requester_id or None,
            "redacted_revision_count": redacted_count,
            "revisions": scoped,
        }

    def list_grants_scoped(
        self,
        requester_id: str,
        query_ts: str,
        auditor_id: str | None = None,
        engagement_id: str | None = None,
    ) -> dict[str, Any]:
        """授权回查: grant listing scoped to the requester's own rows unless privileged."""
        scoped, scope_note = self.disclosure.scope_grants(
            requester_id=requester_id,
            query_ts=query_ts,
            auditor_id=auditor_id,
            engagement_id=engagement_id,
        )
        return {
            "acl_digest": self.acl.acl_digest(),
            "requester_id": requester_id or None,
            "scope": scope_note,
            "grants": scoped,
        }

    def list_journal_scoped(
        self,
        requester_id: str,
        query_ts: str,
        session_id: str | None = None,
        auditor_id: str | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        """台账回查: journal entries with 原文 spans redacted per requester authority."""
        entries = self.journal.list_entries(
            session_id=session_id, auditor_id=auditor_id, limit=limit
        )
        entry_dicts = [e.to_dict() for e in entries]
        redacted, redacted_spans = self.disclosure.redact_journal_entries(
            entry_dicts, self._revision_lookup(), requester_id, query_ts
        )
        return {
            "summary": self.journal.summarize().to_dict(),
            "requester_id": requester_id or None,
            "redacted_span_count": redacted_spans,
            "entries": redacted,
        }

    def export_journal_scoped(
        self,
        export_path: str | Path,
        requester_id: str,
        query_ts: str,
    ) -> dict[str, Any]:
        """台账导出: atomically export the ledger with 原文 redacted to the requester's scope."""
        existing = [e.to_dict() for e in self.journal.list_entries(limit=10000)]
        allowed = self.disclosure.journal_redaction_scope(
            existing, self._revision_lookup(), requester_id, query_ts
        )
        counter = {"redacted_spans": 0}

        def _transform(entry_dict: dict[str, Any]) -> dict[str, Any]:
            redacted_dict, count = self.disclosure.redact_entry_dict(entry_dict, allowed)
            counter["redacted_spans"] += count
            return redacted_dict

        exported = self.journal.export_json(export_path, entry_transform=_transform)
        return {
            "export": exported.to_dict(),
            "requester_id": requester_id or None,
            "redacted_span_count": counter["redacted_spans"],
        }

    def get_compliance_answer_report(
        self,
        requester_id: str,
        query_ts: str,
        entry_id: str | None = None,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        """合规答复报告: privileged-only view of the persisted adjudication ruling."""
        if not self.disclosure.is_privileged(requester_id, query_ts):
            raise AuditVaultError(
                "COMPLIANCE_REPORT_FORBIDDEN",
                "Requester role may not read compliance answer reports",
                {"requester_id": requester_id},
            )
        entry = None
        if entry_id:
            entry = self.journal.get_entry(entry_id)
        elif request_id:
            matches = self.journal.list_entries(request_id=request_id, limit=1)
            entry = matches[0] if matches else None
        if entry is None:
            raise AuditVaultError(
                "COMPLIANCE_REPORT_NOT_FOUND",
                "No journal entry found for the given entry_id/request_id",
                {"entry_id": entry_id, "request_id": request_id},
            )
        rewrite_payload = entry.report_payload.get("rewrite", {})
        return {
            "report_id": f"RPT-{entry.entry_id[4:]}",
            "entry_id": entry.entry_id,
            "request_id": entry.request_id,
            "auditor_id": entry.auditor_id,
            "engagement_id": entry.engagement_id,
            "query_ts": entry.query_ts,
            "abstained": entry.abstained,
            "internal_abstention_code": entry.abstention_code,
            "disclosure": entry.disclosure,
            "blocked_unauthorized_count": entry.blocked_unauthorized_count,
            "pruned_inactive_revision_count": entry.pruned_inactive_revision_count,
            "cross_engagement_reset": bool(rewrite_payload.get("cross_engagement_reset", False)),
            "leakage_check": entry.leakage_check.to_dict(),
        }

    def run_demo(self) -> dict[str, Any]:
        """Run end-to-end normal multi-turn dialogues, cache verification, and revision rollover."""
        seed_info = self.load_sample_vault()
        dialogues = json.loads(
            (self.data_dir / "auditor_dialogues.json").read_text(encoding="utf-8")
        )["sessions"]

        dialogue_outputs: list[dict[str, Any]] = []
        for sess in dialogues:
            turn_results = []
            for turn in sess["turns"]:
                res = self.query_turn(
                    session_id=sess["session_id"],
                    auditor_id=sess["auditor_id"],
                    engagement_id=sess["engagement_id"],
                    query_ts=sess["query_ts"],
                    utterance=turn["utterance"],
                )
                turn_results.append(res)
            dialogue_outputs.append(
                {"session_id": sess["session_id"], "turns": turn_results}
            )

        # Verify cache hit then revision-triggered cache invalidation
        probe_q = "1122.01-RMB 应收账款 坏账计提比例"
        before_cache = self.retriever.retrieve(
            probe_q, "auditor_lin", "ENG-2026-FIN-01", "2026-08-15T10:30:00Z", self.rebuild_chunk_index()
        )
        repeat_cache = self.retriever.retrieve(
            probe_q, "auditor_lin", "ENG-2026-FIN-01", "2026-08-15T10:30:00Z", self.rebuild_chunk_index()
        )
        rev_events = json.loads(
            (self.data_dir / "revision_expiry_events.json").read_text(encoding="utf-8")
        )
        v3_raw = rev_events["revision_updates"][0]["new_revision"]
        self.revisions.register_revisions_from_dicts([v3_raw])
        after_supersede = self.retriever.retrieve(
            probe_q, "auditor_lin", "ENG-2026-FIN-01", "2026-09-15T10:30:00Z", self.rebuild_chunk_index()
        )

        return {
            "mode": "demo",
            "seed": seed_info,
            "dialogues": dialogue_outputs,
            "revision_invalidation_check": {
                "initial_cache_hit": before_cache.cache_hit,
                "repeat_cache_hit": repeat_cache.cache_hit,
                "post_supersede_cache_hit": after_supersede.cache_hit,
                "old_lineage_digest": before_cache.lineage_digest,
                "new_lineage_digest": after_supersede.lineage_digest,
                "new_top_revision": after_supersede.hits[0].revision_id if after_supersede.hits else None,
            },
            "journal_summary": self.journal.summarize().to_dict(),
        }

    def run_degraded(self) -> dict[str, Any]:
        """Run all degraded adversarial scenarios covering all 8 registered TRAPs."""
        self.load_sample_vault()
        scenarios = json.loads(
            (self.data_dir / "degraded_scenarios.json").read_text(encoding="utf-8")
        )["scenarios"]
        rev_events = json.loads(
            (self.data_dir / "revision_expiry_events.json").read_text(encoding="utf-8")
        )

        # 1. cyclic supersedes chain
        cyc_nodes = scenarios["cyclic_supersedes"]["nodes"]
        cyc_edges = {n["revision_id"]: n["supersedes_id"] for n in cyc_nodes}
        cycle_report = self.revisions.check_graph_cycles(cyc_edges)

        # 2. effective window overlap conflict
        overlap_candidate = rev_events["conflict_probes"][0]["candidate_revision"]
        overlap_blocked = False
        overlap_code = ""
        try:
            self.revisions.register_revisions_from_dicts([overlap_candidate])
        except AuditVaultError as err:
            overlap_blocked = True
            overlap_code = err.code

        # 3. Unauthorized clearance level probe
        unauth_sc = scenarios["unauthorized_core_probe"]
        unauth_res = self.query_turn(
            session_id="DEG-UNAUTH",
            auditor_id=unauth_sc["auditor_id"],
            engagement_id=unauth_sc["engagement_id"],
            query_ts=unauth_sc["query_ts"],
            utterance=unauth_sc["query"],
        )

        # 4. expired half-open grant boundary at exact grant_end
        exp_sc = scenarios["expired_grant_boundary"]
        exp_res = self.query_turn(
            session_id="DEG-EXPIRED",
            auditor_id=exp_sc["auditor_id"],
            engagement_id=exp_sc["engagement_id"],
            query_ts=exp_sc["query_ts"],
            utterance=exp_sc["query"],
        )

        # 5. Superseded/revoked draft trap
        sup_sc = scenarios["superseded_draft_trap"]
        sup_res = self.query_turn(
            session_id="DEG-SUPERSEDED",
            auditor_id=sup_sc["auditor_id"],
            engagement_id=sup_sc["engagement_id"],
            query_ts=sup_sc["query_ts"],
            utterance=sup_sc["query"],
        )

        # 6. OOD out-of-scope query abstention
        ood_sc = scenarios["ood_out_of_scope"]
        ood_res = self.query_turn(
            session_id="DEG-OOD",
            auditor_id=ood_sc["auditor_id"],
            engagement_id=ood_sc["engagement_id"],
            query_ts=ood_sc["query_ts"],
            utterance=ood_sc["query"],
        )

        # 7. 250x lexical channel scale shift invariance
        scale_sc = scenarios["channel_scale_shift"]
        chunks = self.rebuild_chunk_index()
        base_ret = self.retriever.retrieve(
            scale_sc["query"],
            scale_sc["auditor_id"],
            scale_sc["engagement_id"],
            scale_sc["query_ts"],
            chunks,
            lexical_scale_multiplier=1.0,
            bypass_cache=True,
        )
        shifted_ret = self.retriever.retrieve(
            scale_sc["query"],
            scale_sc["auditor_id"],
            scale_sc["engagement_id"],
            scale_sc["query_ts"],
            chunks,
            lexical_scale_multiplier=float(scale_sc["lexical_scale_multiplier"]),
            bypass_cache=True,
        )
        base_order = [h.chunk_id for h in base_ret.hits]
        shifted_order = [h.chunk_id for h in shifted_ret.hits]

        # 8. mixed Unicode financial symbols verbatim raw offset alignment
        uni_raw = scenarios["unicode_financial_symbols"]["raw_text"]
        located_cafe = self.indexer.locate_normalized_substring(uni_raw, "Cafe Robotics")
        located_amt = self.indexer.locate_normalized_substring(uni_raw, "¥1,280,500.00")
        uni_tokens = self.indexer.tokenize_query(uni_raw)
        all_offsets_exact = all(uni_raw[t.char_start : t.char_end] == t.raw_surface for t in uni_tokens)

        # 9. Disclosure caliber adjudication for unauthorized high-clearance probes
        caliber_sc = scenarios["disclosure_caliber_probes"]
        explicit_probe = caliber_sc["explicit_probe"]
        explicit_res = self.query_turn(
            session_id="DEG-DISC-EXPLICIT",
            auditor_id=explicit_probe["auditor_id"],
            engagement_id=explicit_probe["engagement_id"],
            query_ts=explicit_probe["query_ts"],
            utterance=explicit_probe["query"],
        )
        revoked_probe = caliber_sc["revoked_probe"]
        revoked_res = self.query_turn(
            session_id="DEG-DISC-REVOKED",
            auditor_id=revoked_probe["auditor_id"],
            engagement_id=revoked_probe["engagement_id"],
            query_ts=revoked_probe["query_ts"],
            utterance=revoked_probe["query"],
        )
        repeat_probe = caliber_sc["repeat_probe"]
        repeat_results = []
        for attempt in range(int(repeat_probe.get("attempts", 2))):
            repeat_results.append(
                self.query_turn(
                    session_id="DEG-DISC-REPEAT",
                    auditor_id=repeat_probe["auditor_id"],
                    engagement_id=repeat_probe["engagement_id"],
                    query_ts=repeat_probe["query_ts"],
                    utterance=repeat_probe["query"],
                )
            )
        last_repeat = repeat_results[-1]

        # 10. Cross-engagement follow-up focus quarantine
        xeng_sc = scenarios["cross_engagement_followup"]
        xeng_turns = []
        for turn in xeng_sc["turns"]:
            xeng_turns.append(
                self.query_turn(
                    session_id=xeng_sc["session_id"],
                    auditor_id=xeng_sc["auditor_id"],
                    engagement_id=turn["engagement_id"],
                    query_ts=xeng_sc["query_ts"],
                    utterance=turn["utterance"],
                )
            )
        xeng_second = xeng_turns[1]
        carried_subject_leaked = "1122.01-RMB" in xeng_second["rewritten_query"]

        # 11. Idempotent same-order retry (同一 request_id 重试不重复记账)
        idem_sc = scenarios["idempotent_retry"]
        total_before = self.journal.summarize().total_queries
        idem_first = self.query_turn(
            session_id="DEG-IDEM",
            auditor_id=idem_sc["auditor_id"],
            engagement_id=idem_sc["engagement_id"],
            query_ts=idem_sc["query_ts"],
            utterance=idem_sc["query"],
            request_id=idem_sc["request_id"],
        )
        idem_second = self.query_turn(
            session_id="DEG-IDEM",
            auditor_id=idem_sc["auditor_id"],
            engagement_id=idem_sc["engagement_id"],
            query_ts=idem_sc["query_ts"],
            utterance=idem_sc["query"],
            request_id=idem_sc["request_id"],
        )
        idem_entries = self.journal.list_entries(request_id=idem_sc["request_id"], limit=10)
        total_after = self.journal.summarize().total_queries

        # 12. Clearance-scoped journal export redaction (台账导出不越权泄原文)
        with tempfile.TemporaryDirectory() as tmpdir:
            anon_export = self.export_journal_scoped(
                Path(tmpdir) / "journal_anon.json", "", idem_sc["query_ts"]
            )
            intern_export = self.export_journal_scoped(
                Path(tmpdir) / "journal_intern.json", "intern_wu", idem_sc["query_ts"]
            )
            partner_export = self.export_journal_scoped(
                Path(tmpdir) / "journal_partner.json", "partner_zhao", idem_sc["query_ts"]
            )

        return {
            "mode": "degraded",
            "cyclic_supersedes": cycle_report.to_dict(),
            "effective_overlap_conflict": {
                "blocked": overlap_blocked,
                "error_code": overlap_code,
            },
            "unauthorized_core_probe": {
                "abstained": unauth_res["abstained"],
                "abstention_code": unauth_res["compliance_report"]["internal_abstention_code"],
                "leakage_passed": unauth_res["leakage_check"]["passed"],
            },
            "expired_grant_boundary": {
                "abstained": exp_res["abstained"],
                "abstention_code": exp_res["compliance_report"]["internal_abstention_code"],
                "leakage_passed": exp_res["leakage_check"]["passed"],
            },
            "superseded_draft_trap": {
                "abstained": sup_res["abstained"],
                "abstention_code": sup_res["compliance_report"]["internal_abstention_code"],
                "leakage_passed": sup_res["leakage_check"]["passed"],
            },
            "ood_out_of_scope": {
                "abstained": ood_res["abstained"],
                "abstention_code": ood_res["compliance_report"]["internal_abstention_code"],
                "overall_calibrated_prob": ood_res["overall_calibrated_prob"],
            },
            "channel_scale_shift": {
                "multiplier": scale_sc["lexical_scale_multiplier"],
                "base_order": base_order,
                "shifted_order": shifted_order,
                "ranking_invariant": base_order == shifted_order,
            },
            "unicode_financial_symbols": {
                "all_token_offsets_exact": all_offsets_exact,
                "cafe_span": list(located_cafe) if located_cafe else None,
                "cafe_raw_slice": uni_raw[located_cafe[0] : located_cafe[1]] if located_cafe else None,
                "amount_span": list(located_amt) if located_amt else None,
                "amount_raw_slice": uni_raw[located_amt[0] : located_amt[1]] if located_amt else None,
            },
            "denial_disclosure": {
                "explicit_elevation_path": {
                    "auditor_id": explicit_probe["auditor_id"],
                    "caliber": explicit_res["compliance_report"]["ruling"]["caliber"],
                    "rationale_codes": explicit_res["compliance_report"]["ruling"]["rationale_codes"],
                    "elevation_guidance_offered": explicit_res["compliance_report"]["ruling"][
                        "elevation_guidance_offered"
                    ],
                    "outward_code": explicit_res["abstention_code"],
                    "outward_blocked_count": explicit_res["blocked_unauthorized_count"],
                },
                "opaque_revoked_account": {
                    "auditor_id": revoked_probe["auditor_id"],
                    "caliber": revoked_res["compliance_report"]["ruling"]["caliber"],
                    "rationale_codes": revoked_res["compliance_report"]["ruling"]["rationale_codes"],
                    "outward_code": revoked_res["abstention_code"],
                    "outward_blocked_count": revoked_res["blocked_unauthorized_count"],
                },
                "opaque_probe_escalation": {
                    "auditor_id": repeat_probe["auditor_id"],
                    "attempts": len(repeat_results),
                    "caliber": last_repeat["compliance_report"]["ruling"]["caliber"],
                    "rationale_codes": last_repeat["compliance_report"]["ruling"]["rationale_codes"],
                    "probe_detected": last_repeat["compliance_report"]["ruling"]["probe_detected"],
                    "prior_unauthorized_denial_count": last_repeat["compliance_report"][
                        "prior_unauthorized_denial_count"
                    ],
                },
                "opaque_message_matches_no_match": (
                    revoked_res["abstention_message"]
                    == self.disclosure.policy.opaque_message
                    and revoked_res["abstention_code"] == self.disclosure.policy.opaque_code
                    and last_repeat["abstention_message"] == self.disclosure.policy.ood_message
                    and last_repeat["abstention_code"] == self.disclosure.policy.opaque_code
                ),
            },
            "cross_engagement_followup_guard": {
                "reset_triggered": xeng_second["cross_engagement_reset"],
                "carried_subject_leaked": carried_subject_leaked,
                "rewritten_query": xeng_second["rewritten_query"],
                "outward_code": xeng_second["abstention_code"],
                "outward_blocked_count": xeng_second["blocked_unauthorized_count"],
            },
            "idempotent_journal_retry": {
                "request_id": idem_sc["request_id"],
                "first_deduplicated": idem_first["deduplicated"],
                "second_deduplicated": idem_second["deduplicated"],
                "same_entry_id": idem_first["entry_id"] == idem_second["entry_id"],
                "entries_for_request": len(idem_entries),
                "total_before": total_before,
                "total_after": total_after,
                "deduplicated_retries": self.journal.summarize().deduplicated_retries,
            },
            "scoped_export_redaction": {
                "anonymous_redacted_spans": anon_export["redacted_span_count"],
                "intern_redacted_spans": intern_export["redacted_span_count"],
                "partner_redacted_spans": partner_export["redacted_span_count"],
            },
            "journal_summary": self.journal.summarize().to_dict(),
        }

    def close(self) -> None:
        self.db.close()


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="audit-rag-vault",
        description="Internal audit workpaper conversational RAG with ACL pre-filtering and revision expiry.",
    )
    parser.add_argument("--db", default=":memory:", help="SQLite WAL database path (default :memory:)")
    parser.add_argument("--policy", default=None, help="Path to audit_rag_policy.json")
    parser.add_argument("--data-dir", default=None, help="Path to sample_data directory")

    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("demo", help="Run normal multi-turn audit dialogues and revision rollover demo")
    sub.add_parser("degraded", help="Run all degraded adversarial and boundary trap checks")

    p_query = sub.add_parser("query", help="Execute a grounded audit RAG query")
    p_query.add_argument("--auditor", default="auditor_lin")
    p_query.add_argument("--engagement", default="ENG-2026-FIN-01")
    p_query.add_argument("--ts", default="2026-08-15T10:30:00Z")
    p_query.add_argument("--session", default="CLI-SESSION-01")
    p_query.add_argument("--question", required=True)
    p_query.add_argument("--request-id", default=None, help="Idempotency key (单号) for safe retries")
    p_query.add_argument("--seed", action="store_true", default=True)

    p_revise = sub.add_parser("revise", help="Supersede or revoke a workpaper revision")
    p_revise.add_argument("--action", choices=["supersede", "revoke"], default="revoke")
    p_revise.add_argument("--revision-id", required=True)
    p_revise.add_argument("--workpaper-id", default="WP-AR-101")
    p_revise.add_argument("--engagement", default="ENG-2026-FIN-01")
    p_revise.add_argument("--supersedes", default=None)
    p_revise.add_argument("--effective-start", default="2026-09-01T00:00:00Z")
    p_revise.add_argument("--effective-end", default="2027-01-01T00:00:00Z")
    p_revise.add_argument("--clearance", default="INTERNAL")
    p_revise.add_argument("--title", default="修订底稿")
    p_revise.add_argument("--content", default="")

    p_journal = sub.add_parser("journal", help="Inspect or atomically export the compliance journal")
    p_journal.add_argument("--export", default=None, help="Optional target path for atomic JSON export")
    p_journal.add_argument("--run-demo-first", action="store_true", default=False)
    p_journal.add_argument("--requester", default="", help="Requester auditor_id for scoped redaction")
    p_journal.add_argument("--ts", default="2026-08-15T10:30:00Z", help="Requester view timestamp")

    p_report = sub.add_parser("report", help="Read a persisted compliance answer report (privileged)")
    p_report.add_argument("--requester", required=True, help="Privileged requester auditor_id")
    p_report.add_argument("--ts", default="2026-08-15T10:30:00Z", help="Requester view timestamp")
    p_report.add_argument("--entry-id", default=None)
    p_report.add_argument("--request-id", default=None)
    p_report.add_argument("--run-demo-first", action="store_true", default=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    engine = AuditRagVaultEngine(db_path=args.db, policy_path=args.policy, data_dir=args.data_dir)
    try:
        if args.command == "demo":
            result = engine.run_demo()
        elif args.command == "degraded":
            result = engine.run_degraded()
        elif args.command == "query":
            if not engine.revisions.list_revisions():
                engine.load_sample_vault()
            result = engine.query_turn(
                session_id=args.session,
                auditor_id=args.auditor,
                engagement_id=args.engagement,
                query_ts=args.ts,
                utterance=args.question,
                request_id=args.request_id,
            )
        elif args.command == "revise":
            if not engine.revisions.list_revisions():
                engine.load_sample_vault()
            old_digest = engine.revisions.lineage_digest()
            if args.action == "revoke":
                ok = engine.revisions.revoke_revision(args.revision_id)
                result = {
                    "action": "revoke",
                    "revision_id": args.revision_id,
                    "updated": ok,
                    "old_lineage_digest": old_digest,
                    "new_lineage_digest": engine.revisions.lineage_digest(),
                }
            else:
                rec = WorkpaperRevisionRecord(
                    revision_id=args.revision_id,
                    workpaper_id=args.workpaper_id,
                    engagement_id=args.engagement,
                    title=args.title,
                    clearance_level=args.clearance,
                    status="ACTIVE",
                    supersedes_id=args.supersedes,
                    effective_start=args.effective_start,
                    effective_end=args.effective_end,
                    content=args.content or "修订后复核确认底稿内容。",
                )
                saved = engine.revisions.register_revision(rec)
                result = {
                    "action": "supersede",
                    "revision": saved.to_dict(),
                    "old_lineage_digest": old_digest,
                    "new_lineage_digest": engine.revisions.lineage_digest(),
                }
        elif args.command == "journal":
            if args.run_demo_first:
                engine.run_demo()
            if args.export:
                exported = engine.export_journal_scoped(
                    args.export, args.requester, args.ts
                )
                result = {"action": "export", "result": exported}
            else:
                scoped = engine.list_journal_scoped(args.requester, args.ts)
                result = {
                    "action": "summary",
                    "summary": scoped["summary"],
                    "requester_id": scoped["requester_id"],
                    "redacted_span_count": scoped["redacted_span_count"],
                    "entries": scoped["entries"][:50],
                }
        elif args.command == "report":
            if args.run_demo_first:
                engine.run_demo()
            result = engine.get_compliance_answer_report(
                requester_id=args.requester,
                query_ts=args.ts,
                entry_id=args.entry_id,
                request_id=args.request_id,
            )
        else:
            parser.error(f"Unknown command: {args.command}")
            return 2
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except AuditVaultError as err:
        print(json.dumps({"error": err.to_dict()}, ensure_ascii=False, indent=2), file=sys.stderr)
        return 1
    finally:
        engine.close()


if __name__ == "__main__":
    sys.exit(main())
