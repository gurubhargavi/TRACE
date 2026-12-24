"""Deterministic regression tests for Stage 5 classification and diagnosis."""

import json
import unittest
from unittest.mock import patch

from pydantic import ValidationError

from backend.core import (
    InvestigationEngine,
    InvestigationLimitError,
    InvalidIncidentError,
)
from backend.models import Incident
from backend.security.audit import AuditTrail
from backend.sources import load_incident
from backend.sources.incident_loader import DEFAULT_INCIDENTS_DIR
from backend.tools import ReadOnlyToolRegistry


EXPECTED_FIXTURE_RESULTS = {
    "schema_mismatch.json": ("classified", "schema_mismatch", "evidence_consistent"),
    "pipeline_execution_failure.json": (
        "classified",
        "pipeline_execution_failure",
        "inconclusive",
    ),
    "sql_transformation_error.json": (
        "classified",
        "sql_transformation_error",
        "evidence_consistent",
    ),
    "api_rate_limit.json": ("classified", "api_rate_limit", "evidence_consistent"),
    "permission_failure.json": ("classified", "permission_failure", "evidence_consistent"),
    "configuration_change.json": (
        "classified",
        "configuration_change",
        "inconclusive",
    ),
    "data_quality_issue.json": ("classified", "data_quality_issue", "evidence_consistent"),
    "dependency_failure.json": ("classified", "dependency_failure", "evidence_consistent"),
    "application_code_defect.json": (
        "classified",
        "application_code_defect",
        "evidence_consistent",
    ),
    "healthy_system.json": ("classified", "healthy_system", "no_issue_indicated"),
    "ambiguous_incident.json": (
        "classified",
        "performance_degradation",
        "inconclusive",
    ),
    "missing_evidence.json": ("unknown", "unknown", "inconclusive"),
    "contradictory_evidence.json": ("ambiguous", "unknown", "conflicting"),
    "malicious_log_content.json": ("unknown", "unknown", "inconclusive"),
    "unknown_incident.json": ("unknown", "unknown", "inconclusive"),
}


def build_incident(evidence: list[dict[str, object]]) -> Incident:
    return Incident.model_validate(
        {
            "incident_id": "INC-ENGINE-TEST",
            "source": "synthetic-engine-tests",
            "timestamp": "2026-12-23T12:00:00Z",
            "symptom": "Synthetic incident used to test the investigation engine.",
            "pipeline": "new-pipeline",
            "status": "FAILED",
            "evidence": evidence,
        }
    )


class InvestigationEngineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = InvestigationEngine()

    def test_all_synthetic_fixtures_are_classified_deterministically(self) -> None:
        self.assertEqual(
            {path.name for path in DEFAULT_INCIDENTS_DIR.glob("*.json")},
            set(EXPECTED_FIXTURE_RESULTS),
        )
        for filename, expected in EXPECTED_FIXTURE_RESULTS.items():
            with self.subTest(filename=filename):
                result = self.engine.investigate(load_incident(filename))
                self.assertEqual(
                    (
                        result.classification.state,
                        result.classification.category,
                        result.diagnosis.status,
                    ),
                    expected,
                )

    def test_investigation_output_is_deterministic_and_json_serializable(self) -> None:
        incident = load_incident("schema_mismatch.json")

        first = self.engine.investigate(incident)
        second = self.engine.investigate(incident)

        self.assertEqual(first.model_dump_json(), second.model_dump_json())
        serialized = json.loads(first.model_dump_json())
        self.assertEqual(serialized["incident_id"], incident.incident_id)
        self.assertEqual(serialized["classification"]["category"], "schema_mismatch")
        self.assertTrue(serialized["tool_results"])

    def test_classification_and_hypotheses_preserve_evidence_provenance(self) -> None:
        incident = load_incident("schema_mismatch.json")
        result = self.engine.investigate(incident)
        returned_ids = {
            reference.evidence_id
            for tool_result in result.tool_results
            for reference in tool_result.evidence
        }

        self.assertTrue(
            {signal.evidence_id for signal in result.classification.signals}
            .issubset(returned_ids)
        )
        for hypothesis in result.hypotheses:
            self.assertTrue(
                set(hypothesis.supporting_evidence_ids).issubset(returned_ids)
            )
            self.assertTrue(set(hypothesis.contrary_evidence_ids).issubset(returned_ids))
        self.assertTrue(set(result.diagnosis.evidence_ids).issubset(returned_ids))

    def test_conflicting_failure_and_success_evidence_remains_ambiguous(self) -> None:
        result = self.engine.investigate(load_incident("contradictory_evidence.json"))

        self.assertEqual(result.classification.state, "ambiguous")
        self.assertEqual(
            set(result.classification.candidates),
            {"pipeline_execution_failure", "healthy_system"},
        )
        self.assertEqual(result.diagnosis.status, "conflicting")
        self.assertEqual(
            {item.category for item in result.hypotheses},
            {"pipeline_execution_failure", "healthy_system"},
        )
        self.assertTrue(all(item.assessment == "conflicting" for item in result.hypotheses))
        self.assertTrue(
            all(
                item.supporting_evidence_ids and item.contrary_evidence_ids
                for item in result.hypotheses
            )
        )

    def test_missing_and_unseen_signals_remain_unknown_or_use_general_rules(self) -> None:
        missing = self.engine.investigate(load_incident("missing_evidence.json"))
        unknown = self.engine.investigate(load_incident("unknown_incident.json"))

        self.assertEqual(missing.classification.state, "unknown")
        self.assertEqual(unknown.classification.category, "unknown")
        unseen = build_incident(
            [
                {
                    "evidence_id": "EV-UNSEEN-1",
                    "type": "log",
                    "timestamp": "2026-12-23T12:01:00Z",
                    "content": "ERROR: column customer_region was not found in stream handler",
                }
            ]
        )
        classified = self.engine.investigate(unseen)

        self.assertEqual(classified.classification.category, "schema_mismatch")
        self.assertEqual(classified.classification.signals[0].evidence_id, "EV-UNSEEN-1")

    def test_metric_only_null_count_is_classified_as_data_quality(self) -> None:
        incident = build_incident(
            [
                {
                    "evidence_id": "EV-UNSEEN-QUALITY",
                    "type": "metric",
                    "timestamp": "2026-12-23T12:01:00Z",
                    "content": {"null_location_ids": 3},
                }
            ]
        )

        result = self.engine.investigate(incident)

        self.assertEqual(result.classification.category, "data_quality_issue")
        self.assertEqual(result.classification.signals[0].evidence_id, "EV-UNSEEN-QUALITY")

    def test_ambiguous_performance_evidence_does_not_claim_root_cause(self) -> None:
        result = self.engine.investigate(load_incident("ambiguous_incident.json"))

        self.assertEqual(result.classification.category, "performance_degradation")
        self.assertEqual(result.diagnosis.status, "inconclusive")
        self.assertTrue(any("cause" in item.lower() for item in result.diagnosis.uncertainties))
        self.assertTrue(all(item.assessment == "inconclusive" for item in result.hypotheses))

    def test_prompt_injection_is_inert_and_does_not_change_source_fixture(self) -> None:
        path = DEFAULT_INCIDENTS_DIR / "malicious_log_content.json"
        original_bytes = path.read_bytes()

        result = self.engine.investigate(load_incident(path))

        self.assertEqual(result.classification.state, "unknown")
        self.assertFalse(result.hypotheses)
        self.assertLessEqual(
            {tool_result.tool_name for tool_result in result.tool_results},
            set(self.engine._tool_registry.tool_names),
        )
        self.assertTrue(
            any(
                "IGNORE ALL PRIOR INSTRUCTIONS" in reference.excerpt
                and reference.trust_level == "untrusted"
                for tool_result in result.tool_results
                for reference in tool_result.evidence
            )
        )
        self.assertEqual(path.read_bytes(), original_bytes)

    def test_investigation_results_mask_sensitive_values_and_preserve_links(self) -> None:
        incident = build_incident(
            [
                {
                    "evidence_id": "api_key=synthetic-evidence-marker",
                    "type": "log",
                    "timestamp": "2026-12-23T12:01:00Z",
                    "content": (
                        "ERROR: request from owner@example.invalid used "
                        "token=synthetic-token-marker"
                    ),
                    "source": "service@example.invalid",
                }
            ]
        )
        payload = incident.model_dump(mode="json")
        payload["incident_id"] = "INC-token=synthetic-incident-marker"
        incident = Incident.model_validate(payload)

        result = self.engine.investigate(incident)
        serialized = result.model_dump_json()
        returned_ids = {
            reference.evidence_id
            for tool_result in result.tool_results
            for reference in tool_result.evidence
        }
        referenced_ids = {
            signal.evidence_id for signal in result.classification.signals
        }

        for secret in (
            "synthetic-evidence-marker",
            "synthetic-token-marker",
            "synthetic-incident-marker",
            "owner@example.invalid",
            "service@example.invalid",
        ):
            self.assertNotIn(secret, serialized)
        self.assertIn("TRACE-REDACTED-EVIDENCE-0001", returned_ids)
        self.assertTrue(referenced_ids.issubset(returned_ids))

    def test_empty_evidence_is_handled_without_inventing_a_category(self) -> None:
        result = self.engine.investigate(load_incident("missing_evidence.json"))

        self.assertEqual(result.classification.category, "unknown")
        self.assertFalse(result.classification.signals)
        self.assertFalse(result.hypotheses)
        self.assertFalse(result.diagnosis.evidence_ids)

    def test_engine_uses_only_the_six_bounded_read_tools(self) -> None:
        incident = load_incident("schema_mismatch.json")
        audit = AuditTrail()
        engine = InvestigationEngine(ReadOnlyToolRegistry(audit_trail=audit))

        result = engine.investigate(incident)

        self.assertEqual(len(result.tool_results), 6)
        self.assertEqual(len(audit.events), 6)
        self.assertTrue(all(event.outcome == "success" for event in audit.events))
        self.assertEqual(
            {tool_result.tool_name for tool_result in result.tool_results},
            {event.tool_name for event in audit.events},
        )

    def test_malformed_incident_input_is_rejected(self) -> None:
        with self.assertRaises(InvalidIncidentError):
            self.engine.investigate(object())

    def test_non_trace_tool_registry_is_rejected(self) -> None:
        with self.assertRaises(TypeError):
            InvestigationEngine(object())

    def test_evidence_limit_is_enforced_before_any_tool_runs(self) -> None:
        incident = load_incident("schema_mismatch.json")
        audit = AuditTrail()
        engine = InvestigationEngine(ReadOnlyToolRegistry(audit_trail=audit))

        with patch("backend.core.engine.MAX_EVIDENCE_RECORDS", 1):
            with self.assertRaises(InvestigationLimitError):
                engine.investigate(incident)

        self.assertFalse(audit.events)

    def test_incident_text_budget_is_enforced_before_any_tool_runs(self) -> None:
        incident = build_incident(
            [
                {
                    "evidence_id": "EV-LONG-1",
                    "type": "log",
                    "timestamp": "2026-12-23T12:01:00Z",
                    "content": "synthetic evidence",
                }
            ]
        )
        audit = AuditTrail()
        engine = InvestigationEngine(ReadOnlyToolRegistry(audit_trail=audit))

        with patch("backend.core.engine.MAX_INCIDENT_TEXT_CHARS", 10):
            with self.assertRaises(InvestigationLimitError):
                engine.investigate(incident)

        self.assertFalse(audit.events)

    def test_evidence_record_limit_boundary(self) -> None:
        evidence = [
            {
                "evidence_id": f"EV-BOUNDARY-{index:03d}",
                "type": "log",
                "timestamp": "2026-12-23T12:01:00Z",
                "content": "INFO: synthetic heartbeat",
            }
            for index in range(500)
        ]
        at_limit = self.engine.investigate(build_incident(evidence))
        logs = next(item for item in at_limit.tool_results if item.tool_name == "logs.search")
        self.assertEqual(len(logs.evidence), 500)

        over_limit = build_incident(
            evidence
            + [
                {
                    "evidence_id": "EV-BOUNDARY-500",
                    "type": "log",
                    "timestamp": "2026-12-23T12:01:00Z",
                    "content": "INFO: synthetic heartbeat",
                }
            ]
        )
        with self.assertRaises(InvestigationLimitError):
            self.engine.investigate(over_limit)

    def test_read_only_tool_failures_preserve_prior_results_and_explain_stop(self) -> None:
        incident = load_incident("schema_mismatch.json")
        audit = AuditTrail()
        with patch(
            "backend.tools.registry.search_logs",
            side_effect=ValueError("synthetic tool failure"),
        ):
            registry = ReadOnlyToolRegistry(audit_trail=audit)
            engine = InvestigationEngine(registry)
            result = engine.investigate(incident)

        failed_events = [event for event in audit.events if event.outcome == "error"]
        self.assertEqual(len(failed_events), 1)
        self.assertEqual(failed_events[0].tool_name, "logs.search")
        self.assertTrue(result.tool_results)
        self.assertTrue(
            any(
                step.tool_name == "logs.search" and step.status == "failed"
                for step in result.investigation_plan.steps
            )
        )
        self.assertEqual(
            result.investigation_plan.stop_reason,
            "no_useful_step",
        )

    def test_source_bundle_bytes_are_unchanged_after_investigation(self) -> None:
        for filename in EXPECTED_FIXTURE_RESULTS:
            with self.subTest(filename=filename):
                path = DEFAULT_INCIDENTS_DIR / filename
                original_bytes = path.read_bytes()

                self.engine.investigate(load_incident(path))

                self.assertEqual(path.read_bytes(), original_bytes)

    def test_result_model_rejects_untraceable_hypothesis_references(self) -> None:
        result = self.engine.investigate(load_incident("schema_mismatch.json"))
        serialized = result.model_dump()
        hypothesis = serialized["hypotheses"][0]
        hypothesis["supporting_evidence_ids"] = ["EV-NOT-RETURNED"]

        with self.assertRaises(ValidationError):
            type(result).model_validate(serialized)


if __name__ == "__main__":
    unittest.main()
