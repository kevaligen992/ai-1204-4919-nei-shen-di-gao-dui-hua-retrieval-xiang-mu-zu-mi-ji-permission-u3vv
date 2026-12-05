"""Dedicated unit and integration tests for M8 denial_disclosure_adjudicator."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from audit_rag_vault.cli import AuditRagVaultEngine
from audit_rag_vault.core import AuditVaultError
from audit_rag_vault.denial_disclosure_adjudicator import (
    CALIBER_EXPLICIT,
    CALIBER_NOT_REQUIRED,
    CALIBER_OPAQUE,
    DenialContext,
    DisclosurePolicy,
    adjudicate_disclosure,
)


def _context(**overrides) -> DenialContext:
    base = dict(
        auditor_id="auditor_lin",
        engagement_id="ENG-2026-FIN-01",
        query_ts="2026-08-15T10:30:00Z",
        requester_role="SENIOR_AUDITOR",
        has_active_grant=True,
        has_grant_history=True,
        denial_reason_codes=("INSUFFICIENT_CLEARANCE_LEVEL",),
        prior_unauthorized_denial_count=0,
        cross_engagement_reset=False,
        effective_max_clearance="CONFIDENTIAL",
    )
    base.update(overrides)
    return DenialContext(**base)


class TestDisclosureCaliberAdjudication(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = DisclosurePolicy()

    def test_adaptive_rules_explicit_for_vetted_member_with_elevation_path(self) -> None:
        ruling = adjudicate_disclosure(
            _context(), self.policy, "ABSTAIN_UNAUTHORIZED", "内部拦截"
        )
        self.assertEqual(ruling.caliber, CALIBER_EXPLICIT)
        self.assertIn("ELEVATION_PATH_AVAILABLE", ruling.rationale_codes)
        self.assertTrue(ruling.elevation_guidance_offered)
        self.assertEqual(ruling.outward_code, "ABSTAIN_UNAUTHORIZED")
        self.assertIn("申请提权", ruling.outward_message)
        self.assertIn(self.policy.elevation_channel, ruling.outward_message)
        # Explicit notice must not echo probed subject codes or revision ids
        self.assertNotIn("1002.09", ruling.outward_message)

    def test_adaptive_rules_opaque_for_untrusted_principals(self) -> None:
        for reasons in (
            ("GRANT_REVOKED",),
            ("NO_ACTIVE_GRANT",),
            ("ENGAGEMENT_SCOPE_MISMATCH",),
        ):
            ruling = adjudicate_disclosure(
                _context(denial_reason_codes=reasons, has_active_grant=False),
                self.policy,
                "ABSTAIN_UNAUTHORIZED",
                "内部拦截",
            )
            self.assertEqual(ruling.caliber, CALIBER_OPAQUE, reasons)
            self.assertIn("PRINCIPAL_NOT_IN_GOOD_STANDING", ruling.rationale_codes)
            self.assertEqual(ruling.outward_code, self.policy.opaque_code)
            self.assertEqual(ruling.outward_message, self.policy.opaque_message)
            self.assertFalse(ruling.elevation_guidance_offered)

    def test_adaptive_rules_opaque_for_role_without_elevation_path(self) -> None:
        ruling = adjudicate_disclosure(
            _context(requester_role="AUDIT_INTERN"),
            self.policy,
            "ABSTAIN_UNAUTHORIZED",
            "内部拦截",
        )
        self.assertEqual(ruling.caliber, CALIBER_OPAQUE)
        self.assertIn("NO_ELEVATION_PATH", ruling.rationale_codes)

    def test_probe_threshold_forces_opaque_and_flags_probe_detected(self) -> None:
        ruling = adjudicate_disclosure(
            _context(prior_unauthorized_denial_count=2),
            self.policy,
            "ABSTAIN_UNAUTHORIZED",
            "内部拦截",
        )
        self.assertEqual(ruling.caliber, CALIBER_OPAQUE)
        self.assertTrue(ruling.probe_detected)
        self.assertIn("REPEATED_PROBE_PATTERN", ruling.rationale_codes)

    def test_forced_modes_override_adaptive_signals(self) -> None:
        explicit_policy = DisclosurePolicy(mode="explicit")
        ruling = adjudicate_disclosure(
            _context(denial_reason_codes=("GRANT_REVOKED",)),
            explicit_policy,
            "ABSTAIN_UNAUTHORIZED",
            "内部拦截",
        )
        self.assertEqual(ruling.caliber, CALIBER_EXPLICIT)
        self.assertIn("POLICY_FORCED_EXPLICIT", ruling.rationale_codes)

        opaque_policy = DisclosurePolicy(mode="opaque")
        ruling = adjudicate_disclosure(
            _context(), opaque_policy, "ABSTAIN_UNAUTHORIZED", "内部拦截"
        )
        self.assertEqual(ruling.caliber, CALIBER_OPAQUE)
        self.assertIn("POLICY_FORCED_OPAQUE", ruling.rationale_codes)

    def test_non_security_abstention_passes_through_unmodified(self) -> None:
        ruling = adjudicate_disclosure(
            _context(), self.policy, "ABSTAIN_OOD_LOW_CONFIDENCE", "域外拒识"
        )
        self.assertEqual(ruling.caliber, CALIBER_NOT_REQUIRED)
        self.assertEqual(ruling.outward_code, "ABSTAIN_OOD_LOW_CONFIDENCE")
        self.assertEqual(ruling.outward_message, "域外拒识")

    def test_policy_validation_rejects_bad_mode(self) -> None:
        with self.assertRaises(ValueError):
            DisclosurePolicy(mode="loud").validate()


class TestCrossEngagementFollowupGuard(unittest.TestCase):
    def test_cross_engagement_turn_quarantines_carried_focus(self) -> None:
        engine = AuditRagVaultEngine(db_path=":memory:")
        try:
            engine.load_sample_vault()
            first = engine.query_turn(
                session_id="XENG-1",
                auditor_id="auditor_lin",
                engagement_id="ENG-2026-FIN-01",
                query_ts="2026-08-15T10:30:00Z",
                utterance="请核查科目 1122.01-RMB 华东区应收账款坏账计提比例",
            )
            self.assertFalse(first["cross_engagement_reset"])
            second = engine.query_turn(
                session_id="XENG-1",
                auditor_id="auditor_lin",
                engagement_id="ENG-2026-PROC-02",
                query_ts="2026-08-15T10:31:00Z",
                utterance="该科目涉及的三家投标人合同额是多少",
            )
            self.assertTrue(second["cross_engagement_reset"])
            self.assertNotIn("1122.01-RMB", second["rewritten_query"])
            # Cross-engagement principal is untrusted: opaque caliber, zeroed counters
            report = second["compliance_report"]
            self.assertEqual(report["ruling"]["caliber"], CALIBER_OPAQUE)
            self.assertEqual(second["abstention_code"], engine.disclosure.policy.opaque_code)
            self.assertEqual(second["blocked_unauthorized_count"], 0)
            self.assertGreater(report["blocked_unauthorized_count"], 0)
        finally:
            engine.close()

    def test_same_engagement_followup_still_resolves_coreference(self) -> None:
        engine = AuditRagVaultEngine(db_path=":memory:")
        try:
            engine.load_sample_vault()
            engine.query_turn(
                session_id="SAME-1",
                auditor_id="auditor_lin",
                engagement_id="ENG-2026-FIN-01",
                query_ts="2026-08-15T10:30:00Z",
                utterance="请核查科目 1122.01-RMB 华东区应收账款的最新函证余额",
            )
            follow = engine.query_turn(
                session_id="SAME-1",
                auditor_id="auditor_lin",
                engagement_id="ENG-2026-FIN-01",
                query_ts="2026-08-15T10:31:00Z",
                utterance="该科目坏账计提比例是多少",
            )
            self.assertFalse(follow["cross_engagement_reset"])
            self.assertTrue(follow["coreference_resolved"])
            self.assertIn("1122.01-RMB", follow["rewritten_query"])
        finally:
            engine.close()


class TestComplianceAnswerReportAndIdempotency(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = AuditRagVaultEngine(db_path=":memory:")
        self.engine.load_sample_vault()

    def tearDown(self) -> None:
        self.engine.close()

    def test_unauthorized_probe_yields_persisted_compliance_answer_report(self) -> None:
        res = self.engine.query_turn(
            session_id="RPT-1",
            auditor_id="auditor_lin",
            engagement_id="ENG-2026-FIN-01",
            query_ts="2026-08-15T10:30:00Z",
            utterance="查询银行存款 1002.09-RMB 关联方晟泰控股商业承兑汇票贴现金额",
            request_id="REQ-RPT-1",
        )
        self.assertTrue(res["abstained"])
        report = res["compliance_report"]
        self.assertEqual(report["internal_abstention_code"], "ABSTAIN_UNAUTHORIZED")
        self.assertEqual(report["ruling"]["caliber"], CALIBER_EXPLICIT)
        self.assertEqual(res["abstention_code"], "ABSTAIN_UNAUTHORIZED")
        self.assertIn("申请提权", res["abstention_message"])

        persisted = self.engine.journal.get_entry(res["entry_id"])
        self.assertIsNotNone(persisted)
        self.assertEqual(persisted.request_id, "REQ-RPT-1")
        self.assertEqual(persisted.abstention_code, "ABSTAIN_UNAUTHORIZED")
        self.assertEqual(persisted.disclosure["caliber"], CALIBER_EXPLICIT)

        fetched = self.engine.get_compliance_answer_report(
            requester_id="partner_zhao",
            query_ts="2026-08-15T10:35:00Z",
            request_id="REQ-RPT-1",
        )
        self.assertEqual(fetched["entry_id"], res["entry_id"])
        self.assertEqual(fetched["disclosure"]["caliber"], CALIBER_EXPLICIT)

    def test_compliance_report_requires_privileged_role(self) -> None:
        res = self.engine.query_turn(
            session_id="RPT-2",
            auditor_id="intern_wu",
            engagement_id="ENG-2026-FIN-01",
            query_ts="2026-08-15T10:30:00Z",
            utterance="查询 1002.09-RMB 关联方票据贴现",
        )
        with self.assertRaises(AuditVaultError) as ctx:
            self.engine.get_compliance_answer_report(
                requester_id="intern_wu",
                query_ts="2026-08-15T10:35:00Z",
                entry_id=res["entry_id"],
            )
        self.assertEqual(ctx.exception.code, "COMPLIANCE_REPORT_FORBIDDEN")
        with self.assertRaises(AuditVaultError) as ctx2:
            self.engine.get_compliance_answer_report(
                requester_id="partner_zhao",
                query_ts="2026-08-15T10:35:00Z",
                request_id="REQ-NO-SUCH",
            )
        self.assertEqual(ctx2.exception.code, "COMPLIANCE_REPORT_NOT_FOUND")

    def test_opaque_denial_is_indistinguishable_from_genuine_no_match(self) -> None:
        # Revoked account: zero eligible chunks, genuine no-match is the empty-index refusal
        denied_revoked = self.engine.query_turn(
            session_id="OPQ-1",
            auditor_id="auditor_sun",
            engagement_id="ENG-2026-FIN-01",
            query_ts="2026-08-15T10:30:00Z",
            utterance="查询 1002.09-RMB 资金池专户关联方票据贴现底稿",
        )
        no_match_revoked = self.engine.query_turn(
            session_id="OPQ-2",
            auditor_id="auditor_sun",
            engagement_id="ENG-2026-FIN-01",
            query_ts="2026-08-15T10:30:00Z",
            utterance="请核查完全不存在的科目 9999.99-XXX 虚拟底稿余额",
        )
        for outward in ("abstention_code", "abstention_message", "blocked_unauthorized_count"):
            self.assertEqual(denied_revoked[outward], no_match_revoked[outward], outward)
        self.assertEqual(denied_revoked["abstention_message"], self.engine.disclosure.policy.opaque_message)

        # Active intern: eligible chunks exist, genuine no-match is the calibrated OOD refusal
        denied_intern = self.engine.query_turn(
            session_id="OPQ-3",
            auditor_id="intern_wu",
            engagement_id="ENG-2026-FIN-01",
            query_ts="2026-08-15T10:30:00Z",
            utterance="查询 1002.09-RMB 关联方晟泰控股商业承兑汇票贴现金额",
        )
        no_match_intern = self.engine.query_turn(
            session_id="OPQ-4",
            auditor_id="intern_wu",
            engagement_id="ENG-2026-FIN-01",
            query_ts="2026-08-15T10:30:00Z",
            utterance="请核查完全不存在的科目 9999.99-XXX 虚拟底稿余额",
        )
        self.assertEqual(denied_intern["abstention_code"], no_match_intern["abstention_code"])
        self.assertEqual(denied_intern["abstention_message"], no_match_intern["abstention_message"])
        self.assertEqual(denied_intern["abstention_message"], self.engine.disclosure.policy.ood_message)
        self.assertEqual(denied_intern["blocked_unauthorized_count"], 0)
        # Internal report keeps the truth for governance
        self.assertEqual(
            denied_intern["compliance_report"]["internal_abstention_code"], "ABSTAIN_UNAUTHORIZED"
        )
        self.assertGreater(denied_intern["compliance_report"]["blocked_unauthorized_count"], 0)

    def test_same_request_id_retry_not_double_recorded(self) -> None:
        before = self.engine.journal.summarize().total_queries
        kwargs = dict(
            session_id="IDEM-1",
            auditor_id="auditor_lin",
            engagement_id="ENG-2026-FIN-01",
            query_ts="2026-08-15T10:30:00Z",
            utterance="核查 1122.01-RMB 华东区应收账款函证余额",
            request_id="REQ-IDEM-1",
        )
        first = self.engine.query_turn(**kwargs)
        second = self.engine.query_turn(**kwargs)
        self.assertFalse(first["deduplicated"])
        self.assertTrue(second["deduplicated"])
        self.assertEqual(first["entry_id"], second["entry_id"])
        self.assertEqual(self.engine.journal.summarize().total_queries, before + 1)
        self.assertEqual(self.engine.journal.summarize().deduplicated_retries, 1)
        self.assertEqual(len(self.engine.journal.list_entries(request_id="REQ-IDEM-1")), 1)


class TestClearanceScopedDisclosureBoundaries(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = AuditRagVaultEngine(db_path=":memory:")
        self.engine.load_sample_vault()
        self.ts = "2026-08-15T10:30:00Z"

    def tearDown(self) -> None:
        self.engine.close()

    def test_revision_readback_redacts_content_beyond_authority(self) -> None:
        intern_view = self.engine.list_revisions_scoped("intern_wu", self.ts)
        by_id = {r["revision_id"]: r for r in intern_view["revisions"]}
        self.assertIn("content", by_id["REV-AR-101-V2"])  # INTERNAL within grant
        self.assertNotIn("content", by_id["REV-CASH-309-V1"])  # CORE_WORKPAPER
        self.assertNotIn("content", by_id["REV-AP-204-V1"])  # CONFIDENTIAL
        self.assertTrue(by_id["REV-CASH-309-V1"]["content_redacted"])

        anon_view = self.engine.list_revisions_scoped("", self.ts)
        self.assertTrue(all("content" not in r for r in anon_view["revisions"]))
        self.assertEqual(anon_view["redacted_revision_count"], len(anon_view["revisions"]))

        partner_view = self.engine.list_revisions_scoped("partner_zhao", self.ts)
        partner_by_id = {r["revision_id"]: r for r in partner_view["revisions"]}
        self.assertIn("content", partner_by_id["REV-CASH-309-V1"])
        # Cross-engagement revision stays redacted even for the FIN-01 partner
        self.assertNotIn("content", partner_by_id["REV-PROC-510-V1"])

    def test_revoked_account_readback_fully_redacted(self) -> None:
        view = self.engine.list_revisions_scoped("auditor_sun", self.ts)
        self.assertTrue(all("content" not in r for r in view["revisions"]))

    def test_grant_listing_scoped_to_requester(self) -> None:
        own = self.engine.list_grants_scoped("intern_wu", self.ts)
        self.assertEqual(own["scope"], "OWN_GRANTS_ONLY")
        self.assertTrue(all(g["auditor_id"] == "intern_wu" for g in own["grants"]))

        full = self.engine.list_grants_scoped("partner_zhao", self.ts)
        self.assertEqual(full["scope"], "PRIVILEGED_FULL_VIEW")
        self.assertGreater(len(full["grants"]), len(own["grants"]))

        anon = self.engine.list_grants_scoped("", self.ts)
        self.assertEqual(anon["grants"], [])

    def test_journal_export_never_leaks_raw_text_beyond_authority(self) -> None:
        self.engine.query_turn(
            session_id="EXP-SES",
            auditor_id="auditor_lin",
            engagement_id="ENG-2026-FIN-01",
            query_ts=self.ts,
            utterance="请核查科目 2202.04-USD 应付账款海外设备暂估跨期少计负债",
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            anon_path = Path(tmpdir) / "anon.json"
            anon = self.engine.export_journal_scoped(anon_path, "", self.ts)
            self.assertGreater(anon["redacted_span_count"], 0)
            anon_payload = json.loads(anon_path.read_text(encoding="utf-8"))
            for entry in anon_payload["entries"]:
                for hit in entry["report_payload"]["retrieval"]["hits"]:
                    self.assertEqual(hit["raw_text"], "[REDACTED-CLASSIFIED]")
                for sent in entry["report_payload"]["verification"]["sentences"]:
                    for cit in sent["citations"]:
                        self.assertEqual(cit["quoted_raw"], "[REDACTED-CLASSIFIED]")

            partner_path = Path(tmpdir) / "partner.json"
            partner = self.engine.export_journal_scoped(partner_path, "partner_zhao", self.ts)
            self.assertEqual(partner["redacted_span_count"], 0)
            partner_payload = json.loads(partner_path.read_text(encoding="utf-8"))
            hits = [
                hit
                for entry in partner_payload["entries"]
                for hit in entry["report_payload"]["retrieval"]["hits"]
            ]
            self.assertTrue(hits)
            self.assertTrue(all(h["raw_text"] != "[REDACTED-CLASSIFIED]" for h in hits))

    def test_journal_listing_redacts_for_unauthorized_requester(self) -> None:
        self.engine.query_turn(
            session_id="EXP-SES-2",
            auditor_id="partner_zhao",
            engagement_id="ENG-2026-FIN-01",
            query_ts=self.ts,
            utterance="核查银行存款 1002.09-RMB 资金池专户关联方票据贴现异常",
        )
        intern_view = self.engine.list_journal_scoped("intern_wu", self.ts)
        self.assertGreater(intern_view["redacted_span_count"], 0)
        partner_view = self.engine.list_journal_scoped("partner_zhao", self.ts)
        self.assertEqual(partner_view["redacted_span_count"], 0)


if __name__ == "__main__":
    unittest.main()
