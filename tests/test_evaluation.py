"""Reproducible evaluation tests for known and held-out synthetic incidents."""

import json
import unittest
from contextlib import redirect_stdout
from io import StringIO

from backend.evaluation import evaluate, main


class EvaluationTests(unittest.TestCase):
    def test_known_and_held_out_suites_cover_required_scenario_types(self) -> None:
        report = evaluate()

        self.assertEqual(report["scenario_count"], 24)
        self.assertEqual(
            report["held_out_diagnosis_outcomes"],
            {
                "scenario_count": 7,
                "correct": 5,
                "incorrect": 0,
                "inconclusive": 2,
            },
        )
        self.assertEqual(
            set(report["scenario_type_counts"]),
            {
                "ambiguous",
                "contradictory_evidence",
                "false_positive",
                "genuine_incident",
                "healthy",
                "missing_evidence",
                "monitoring_source_failure",
                "tool_failure",
                "unseen",
            },
        )

    def test_metrics_distinguish_zero_from_unavailable_measurements(self) -> None:
        report = evaluate()
        metrics = {metric["name"]: metric for metric in report["metrics"]}

        self.assertEqual(metrics["detection_accuracy"]["value"], 0.8947)
        self.assertEqual(metrics["false_positive_rate"]["value"], 0.0)
        self.assertIsNone(metrics["root_cause_accuracy"]["value"])
        self.assertIsNotNone(metrics["root_cause_accuracy"]["unavailable_reason"])
        self.assertIsNone(metrics["confidence_calibration"]["value"])
        self.assertEqual(metrics["evidence_provenance_completeness"]["value"], 1.0)

    def test_failure_scenarios_are_explicit_and_never_reported_as_live(self) -> None:
        report = evaluate()
        scenarios = {item["scenario_id"]: item for item in report["scenarios"]}

        monitoring = scenarios["known-monitoring-unavailable"]["observed"]
        self.assertEqual(monitoring["monitoring_status"], "unavailable")
        self.assertEqual(monitoring["monitoring_mode"], "SYNTHETIC")
        tool_failure = scenarios["known-tool-failure"]["observed"]
        self.assertEqual(tool_failure["stop_reason"], "all_tools_failed")
        self.assertGreater(tool_failure["tool_failures"], 0)

    def test_held_out_command_emits_structured_json(self) -> None:
        output = StringIO()
        with redirect_stdout(output):
            exit_code = main(["--suite", "held-out"])

        report = json.loads(output.getvalue())

        self.assertEqual(exit_code, 0)
        self.assertEqual(report["suite"], "held-out")
        self.assertEqual(report["scenario_count"], 7)


if __name__ == "__main__":
    unittest.main()
