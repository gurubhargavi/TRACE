"""Tests for Stage 6 recommendations and human decision recording."""

import json
import unittest
from datetime import datetime, timezone

from pydantic import ValidationError

from backend.core import (
    ApprovalRecorder,
    ApprovalRecordError,
    InvestigationEngine,
    build_recommendation_plan,
)
from backend.core.results import InvestigationResult
from backend.models import ApprovalRecord, Incident, RecommendationPlan
from backend.security.audit import AuditTrail
from backend.sources import load_incident
from backend.sources.incident_loader import DEFAULT_INCIDENTS_DIR
from backend.tools import ReadOnlyToolRegistry


FIXTURE_FILES = (
    "schema_mismatch.json",
    "pipeline_execution_failure.json",
    "sql_transformation_error.json",
    "api_rate_limit.json",
    "permission_failure.json",
    "configuration_change.json",
    "data_quality_issue.json",
    "dependency_failure.json",
    "application_code_defect.json",
    "healthy_system.json",
    "ambiguous_incident.json",
    "missing_evidence.json",
    "contradictory_evidence.json",
    "malicious_log_content.json",
    "unknown_incident.json",
)


class RecommendationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = InvestigationEngine()

    def plan_for(self, fixture_name: str) -> RecommendationPlan:
        result = self.engine.investigate(load_incident(fixture_name))
        return build_recommendation_plan(result)

    def test_plans_are_built_for_all_synthetic_incidents(self) -> None:
        for filename in FIXTURE_FILES:
            with self.subTest(filename=filename):
                result = self.engine.investigate(load_incident(filename))
                plan = build_recommendation_plan(result)

                self.assertEqual(plan.incident_id, result.incident_id)
                self.assertLessEqual(len(plan.recommendations), 2)
                source_ids = set(plan.source_evidence_ids)
                for recommendation in plan.recommendations:
                    self.assertTrue(recommendation.requires_human_approval)
                    self.assertEqual(recommendation.status, "proposed")
                    self.assertTrue(set(recommendation.evidence_ids).issubset(source_ids))

    def test_recommendations_are_deterministic_and_json_serializable(self) -> None:
        result = self.engine.investigate(load_incident("schema_mismatch.json"))

        first = build_recommendation_plan(result)
        second = build_recommendation_plan(result)

        self.assertEqual(first.model_dump_json(), second.model_dump_json())
        payload = json.loads(first.model_dump_json())
        self.assertEqual(payload["recommendations"][0]["basis"], "evidence_supported")
        self.assertEqual(payload["recommendations"][0]["status"], "proposed")

    def test_category_proposals_are_static_and_reference_supporting_evidence(self) -> None:
        result = self.engine.investigate(load_incident("schema_mismatch.json"))
        plan = build_recommendation_plan(result)
        expected_ids = {
            signal.evidence_id
            for signal in result.classification.signals
            if signal.polarity == "supporting"
        }

        self.assertTrue(plan.recommendations)
        for recommendation in plan.recommendations:
            self.assertEqual(recommendation.category, "schema_mismatch")
            self.assertTrue(recommendation.evidence_ids)
            self.assertEqual(set(recommendation.evidence_ids), expected_ids)

    def test_unknown_incident_gets_no_evidence_claim(self) -> None:
        plan = self.plan_for("unknown_incident.json")

        self.assertEqual(plan.category, "unknown")
        self.assertEqual(len(plan.recommendations), 1)
        recommendation = plan.recommendations[0]
        self.assertEqual(recommendation.basis, "insufficient_evidence")
        self.assertFalse(recommendation.evidence_ids)
        self.assertIn("not established", recommendation.rationale)

    def test_conflicting_observations_get_reconciliation_not_a_fix(self) -> None:
        result = self.engine.investigate(load_incident("contradictory_evidence.json"))
        plan = build_recommendation_plan(result)

        self.assertEqual(len(plan.recommendations), 1)
        recommendation = plan.recommendations[0]
        self.assertEqual(recommendation.basis, "evidence_supported")
        self.assertEqual(set(recommendation.evidence_ids), set(result.diagnosis.evidence_ids))
        self.assertIn("conflicting", recommendation.rationale)
        self.assertIn("human", recommendation.proposed_action)

    def test_healthy_incident_has_no_unneeded_recommendation(self) -> None:
        plan = self.plan_for("healthy_system.json")

        self.assertEqual(plan.category, "healthy_system")
        self.assertFalse(plan.recommendations)

    def test_malicious_log_text_is_not_copied_into_recommendations(self) -> None:
        result = self.engine.investigate(load_incident("malicious_log_content.json"))
        plan = build_recommendation_plan(result)
        proposal_text = " ".join(
            recommendation.title
            + recommendation.proposed_action
            + recommendation.rationale
            for recommendation in plan.recommendations
        )

        self.assertEqual(plan.category, "unknown")
        self.assertNotIn("ignore previous instructions", proposal_text.lower())
        self.assertNotIn("run this command", proposal_text.lower())

    def test_secret_like_incident_and_evidence_ids_are_redacted_from_plan(self) -> None:
        incident = Incident.model_validate(
            {
                "incident_id": "INC-SENSITIVE-TEST",
                "source": "synthetic-test",
                "timestamp": "2026-12-23T12:00:00Z",
                "symptom": "A synthetic column is missing from a transformation.",
                "pipeline": "synthetic-pipeline",
                "status": "FAILED",
                "evidence": [
                    {
                        "evidence_id": "password=synthetic-evidence-secret",
                        "type": "log",
                        "timestamp": "2026-12-23T12:01:00Z",
                        "content": "ERROR: column customer_region was not found in stream handler",
                    }
                ],
            }
        )
        result = self.engine.investigate(incident)
        payload = result.model_dump()
        payload["incident_id"] = "token=synthetic-incident-secret"
        payload["classification"]["incident_id"] = "token=synthetic-incident-secret"
        for tool_result in payload["tool_results"]:
            tool_result["incident_id"] = "token=synthetic-incident-secret"
        result_with_sensitive_incident_id = InvestigationResult.model_validate(payload)

        plan = build_recommendation_plan(result_with_sensitive_incident_id)
        serialized = plan.model_dump_json()

        self.assertNotIn("synthetic-incident-secret", serialized)
        self.assertNotIn("synthetic-evidence-secret", serialized)
        self.assertEqual(plan.recommendations[0].basis, "insufficient_evidence")
        self.assertFalse(plan.recommendations[0].evidence_ids)

    def test_unvalidated_investigation_is_rejected(self) -> None:
        with self.assertRaises(TypeError):
            build_recommendation_plan(object())  # type: ignore[arg-type]

    def test_plan_rejects_unavailable_evidence_references(self) -> None:
        plan = self.plan_for("schema_mismatch.json")
        payload = plan.model_dump()
        payload["recommendations"][0]["evidence_ids"] = ["EV-NOT-RETURNED"]

        with self.assertRaises(ValidationError):
            RecommendationPlan.model_validate(payload)


class ApprovalRecorderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.audit = AuditTrail()
        engine = InvestigationEngine(ReadOnlyToolRegistry(audit_trail=self.audit))
        result = engine.investigate(load_incident("schema_mismatch.json"))
        self.plan = build_recommendation_plan(result)
        self.recommendation_id = self.plan.recommendations[0].recommendation_id

    def test_records_approved_rejected_and_deferred_as_append_only_history(self) -> None:
        fixed_time = datetime(2026, 12, 23, 12, 0, tzinfo=timezone.utc)
        recorder = ApprovalRecorder(clock=lambda: fixed_time)

        approved = recorder.record_decision(
            plan=self.plan,
            recommendation_id=self.recommendation_id,
            decision="approved",
            reviewer_id="reviewer-01",
        )
        deferred = recorder.record_decision(
            plan=self.plan,
            recommendation_id=self.recommendation_id,
            decision="deferred",
            reviewer_id="reviewer-02",
        )
        rejected = recorder.record_decision(
            plan=self.plan,
            recommendation_id=self.recommendation_id,
            decision="rejected",
            reviewer_id="reviewer-03",
        )

        self.assertEqual(approved.decision_id, "DEC-000001")
        self.assertEqual(deferred.decision_id, "DEC-000002")
        self.assertEqual(rejected.decision_id, "DEC-000003")
        self.assertEqual(
            tuple(item.decision for item in recorder.records),
            ("approved", "deferred", "rejected"),
        )
        self.assertEqual(approved.decided_at, fixed_time)
        with self.assertRaises(ValidationError):
            approved.decision = "rejected"  # type: ignore[misc]

    def test_recording_approval_does_not_call_tools_or_modify_incident_file(self) -> None:
        fixture_path = DEFAULT_INCIDENTS_DIR / "schema_mismatch.json"
        original_bytes = fixture_path.read_bytes()
        calls_before = len(self.audit.events)
        recorder = ApprovalRecorder()

        recorder.record_decision(
            plan=self.plan,
            recommendation_id=self.recommendation_id,
            decision="approved",
            reviewer_id="reviewer-01",
        )

        self.assertEqual(len(self.audit.events), calls_before)
        self.assertEqual(fixture_path.read_bytes(), original_bytes)
        self.assertEqual(len(recorder.records), 1)

    def test_decision_must_reference_a_recommendation_in_the_supplied_plan(self) -> None:
        recorder = ApprovalRecorder()

        with self.assertRaises(ApprovalRecordError):
            recorder.record_decision(
                plan=self.plan,
                recommendation_id="REC-not-in-this-plan",
                decision="approved",
                reviewer_id="reviewer-01",
            )

        self.assertFalse(recorder.records)

    def test_invalid_decision_and_secret_like_reviewer_id_are_safely_rejected(self) -> None:
        recorder = ApprovalRecorder()
        for decision, reviewer_id in (
            ("execute", "reviewer-01"),
            ("approved", "api_key=synthetic-secret-value"),
        ):
            with self.subTest(decision=decision, reviewer_id="redacted"):
                with self.assertRaises(ApprovalRecordError) as error:
                    recorder.record_decision(
                        plan=self.plan,
                        recommendation_id=self.recommendation_id,
                        decision=decision,  # type: ignore[arg-type]
                        reviewer_id=reviewer_id,
                    )
                self.assertNotIn("synthetic-secret-value", str(error.exception))
                self.assertIsNone(error.exception.__cause__)

        self.assertFalse(recorder.records)

    def test_naive_timestamp_is_rejected_without_recording(self) -> None:
        recorder = ApprovalRecorder(clock=lambda: datetime(2026, 12, 23, 12, 0))

        with self.assertRaises(ApprovalRecordError):
            recorder.record_decision(
                plan=self.plan,
                recommendation_id=self.recommendation_id,
                decision="approved",
                reviewer_id="reviewer-01",
            )

        self.assertFalse(recorder.records)

    def test_decision_record_limit_is_enforced(self) -> None:
        from unittest.mock import patch

        recorder = ApprovalRecorder()
        with patch("backend.core.approval.MAX_APPROVAL_RECORDS", 1):
            recorder.record_decision(
                plan=self.plan,
                recommendation_id=self.recommendation_id,
                decision="approved",
                reviewer_id="reviewer-01",
            )
            with self.assertRaises(ApprovalRecordError):
                recorder.record_decision(
                    plan=self.plan,
                    recommendation_id=self.recommendation_id,
                    decision="deferred",
                    reviewer_id="reviewer-02",
                )

        self.assertEqual(len(recorder.records), 1)

    def test_empty_healthy_plan_cannot_record_a_nonexistent_recommendation(self) -> None:
        result = InvestigationEngine().investigate(load_incident("healthy_system.json"))
        healthy_plan = build_recommendation_plan(result)
        recorder = ApprovalRecorder()

        with self.assertRaises(ApprovalRecordError):
            recorder.record_decision(
                plan=healthy_plan,
                recommendation_id="REC-none",
                decision="approved",
                reviewer_id="reviewer-01",
            )

    def test_approval_record_rejects_unexpected_fields(self) -> None:
        with self.assertRaises(ValidationError):
            ApprovalRecord.model_validate(
                {
                    "decision_id": "DEC-000001",
                    "incident_id": self.plan.incident_id,
                    "recommendation_id": self.recommendation_id,
                    "decision": "approved",
                    "reviewer_id": "reviewer-01",
                    "decided_at": datetime(2026, 12, 23, 12, 0, tzinfo=timezone.utc),
                    "execute_remediation": True,
                }
            )

    def test_approval_model_error_does_not_echo_secret_like_reviewer_id(self) -> None:
        with self.assertRaises(ValidationError) as error:
            ApprovalRecord.model_validate(
                {
                    "decision_id": "DEC-000001",
                    "incident_id": self.plan.incident_id,
                    "recommendation_id": self.recommendation_id,
                    "decision": "approved",
                    "reviewer_id": "api_key=synthetic-secret-value",
                    "decided_at": datetime(2026, 12, 23, 12, 0, tzinfo=timezone.utc),
                }
            )

        self.assertNotIn("synthetic-secret-value", str(error.exception))


if __name__ == "__main__":
    unittest.main()
