"""Phase 1 Level 01 detection, severity, confidence, and evidence-quality tests."""

import unittest

from backend.core import InvestigationEngine
from backend.models import Incident
from backend.sources import load_incident


class Phase1Level1Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = InvestigationEngine()

    def test_healthy_fixture_is_normal_with_informational_severity(self) -> None:
        result = self.engine.investigate(load_incident("healthy_system.json"))

        self.assertEqual(result.detection.status, "normal")
        self.assertEqual(result.severity.level, "INFORMATIONAL")
        self.assertEqual(result.detection_confidence.band, "high")
        self.assertEqual(result.classification_confidence.band, "high")
        self.assertGreater(result.evidence_quality.overall_score, 0)

    def test_missing_evidence_is_insufficient_and_low_confidence(self) -> None:
        result = self.engine.investigate(load_incident("missing_evidence.json"))

        self.assertEqual(result.detection.status, "insufficient_evidence")
        self.assertTrue(result.detection.missing_evidence)
        self.assertEqual(result.severity.level, "SEV-4")
        self.assertEqual(result.detection_confidence.band, "low")
        self.assertEqual(result.root_cause_confidence.band, "low")
        self.assertEqual(result.evidence_quality.overall_level, "low")

    def test_contradictory_evidence_is_not_confirmed(self) -> None:
        result = self.engine.investigate(load_incident("contradictory_evidence.json"))

        self.assertEqual(result.detection.status, "insufficient_evidence")
        self.assertIn("contradictory", result.detection.explanation.lower())
        self.assertLess(result.root_cause_confidence.score, 40)

    def test_single_performance_deviation_is_potential_not_confirmed(self) -> None:
        result = self.engine.investigate(load_incident("ambiguous_incident.json"))

        self.assertEqual(result.detection.status, "potential_incident")
        self.assertTrue(result.detection.signals)
        self.assertEqual(result.detection.signals[0].status, "isolated_anomaly")
        self.assertGreaterEqual(result.detection.signals[0].deviation_percent, 20)
        self.assertTrue(result.detection.missing_evidence)

    def test_api_throttling_is_detected_from_a_metric_counter(self) -> None:
        result = self.engine.investigate(load_incident("api_rate_limit.json"))

        throttling = [
            signal
            for signal in result.detection.signals
            if signal.metric_or_marker == "throttled_requests"
        ]
        self.assertTrue(throttling)
        self.assertEqual(throttling[0].status, "corroborated_anomaly")
        self.assertIn(result.detection.status, {"potential_incident", "confirmed_incident"})

    def test_unrelated_second_record_does_not_confirm_one_error_signal(self) -> None:
        incident = Incident.model_validate(
            {
                "incident_id": "INC-SINGLE-SIGNAL",
                "source": "synthetic-test",
                "timestamp": "2026-12-23T12:00:00Z",
                "symptom": "One error record and an unrelated metric.",
                "pipeline": "single-signal",
                "status": "FAILED",
                "evidence": [
                    {
                        "evidence_id": "EV-ERROR",
                        "type": "log",
                        "timestamp": "2026-12-23T12:00:01Z",
                        "content": "ERROR: one task failed",
                    },
                    {
                        "evidence_id": "EV-UNRELATED",
                        "type": "metric",
                        "timestamp": "2026-12-23T12:00:02Z",
                        "content": {"records_processed": 100},
                    },
                ],
            }
        )

        result = self.engine.investigate(incident)

        self.assertEqual(result.detection.status, "potential_incident")
        self.assertTrue(result.detection.missing_evidence)

    def test_unknown_fixture_returns_missing_evidence_and_low_classification_confidence(self) -> None:
        result = self.engine.investigate(load_incident("unknown_incident.json"))

        self.assertEqual(result.detection.status, "insufficient_evidence")
        self.assertEqual(result.classification.category, "unknown")
        self.assertTrue(result.detection.missing_evidence)
        self.assertEqual(result.classification_confidence.band, "low")
        self.assertEqual(result.root_cause_confidence.band, "low")

    def test_confidence_is_separate_for_all_three_conclusions(self) -> None:
        result = self.engine.investigate(load_incident("schema_mismatch.json"))

        self.assertNotEqual(
            result.detection_confidence.methodology,
            result.classification_confidence.methodology,
        )
        self.assertNotEqual(
            result.classification_confidence.methodology,
            result.root_cause_confidence.methodology,
        )
        self.assertIn("not calibrated", result.root_cause_confidence.methodology)

    def test_evidence_quality_assessments_reference_returned_evidence(self) -> None:
        result = self.engine.investigate(load_incident("schema_mismatch.json"))
        returned = {
            reference.evidence_id
            for tool_result in result.tool_results
            for reference in tool_result.evidence
        }

        quality_ids = {
            assessment.evidence_id
            for assessment in result.evidence_quality.assessments
        }
        self.assertTrue(quality_ids.issubset(returned))

    def test_phase_one_fields_serialize_and_validate_in_json_report(self) -> None:
        result = self.engine.investigate(load_incident("pipeline_execution_failure.json"))
        payload = result.model_dump(mode="json")

        self.assertIn("detection", payload)
        self.assertIn("severity", payload)
        self.assertIn("detection_confidence", payload)
        self.assertIn("classification_confidence", payload)
        self.assertIn("root_cause_confidence", payload)
        self.assertIn("evidence_quality", payload)

        self.assertEqual(
            type(result).model_validate(payload).model_dump_json(),
            result.model_dump_json(),
        )


if __name__ == "__main__":
    unittest.main()
