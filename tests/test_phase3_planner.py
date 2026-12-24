"""Focused tests for adaptive, bounded Phase 3 investigation planning."""

import unittest

from backend.core import InvestigationEngine, InvestigationLimitError, InvestigationLimits
from backend.security.audit import AuditTrail
from backend.sources import load_incident
from backend.tools import ReadOnlyToolRegistry


class Phase3PlannerTests(unittest.TestCase):
    def test_initial_hypotheses_drive_tool_selection_and_record_reasons(self) -> None:
        result = InvestigationEngine().investigate(load_incident("schema_mismatch.json"))

        self.assertTrue(result.investigation_plan.initial_hypotheses)
        self.assertEqual(
            result.investigation_plan.initial_hypotheses[0].category,
            "schema_mismatch",
        )
        self.assertEqual(
            result.investigation_plan.steps[0].tool_name,
            "metadata.compare",
        )
        self.assertTrue(
            all(step.selection_reason.strip() for step in result.investigation_plan.steps)
        )
        self.assertTrue(
            any(step.hypothesis_updates for step in result.investigation_plan.steps)
        )
        self.assertIn(
            result.investigation_plan.stop_reason,
            {"evidence_sufficient", "no_useful_step"},
        )

    def test_tool_selection_changes_with_incident_hypothesis(self) -> None:
        engine = InvestigationEngine()
        schema = engine.investigate(load_incident("schema_mismatch.json"))
        throttling = engine.investigate(load_incident("api_rate_limit.json"))

        self.assertEqual(schema.investigation_plan.steps[0].tool_name, "metadata.compare")
        self.assertEqual(throttling.investigation_plan.steps[0].tool_name, "logs.search")

    def test_step_and_tool_call_limits_are_reported(self) -> None:
        audit = AuditTrail()
        engine = InvestigationEngine(
            ReadOnlyToolRegistry(audit_trail=audit),
            limits=InvestigationLimits(max_steps=1, max_tool_calls=6),
        )

        result = engine.investigate(load_incident("schema_mismatch.json"))

        self.assertEqual(len(result.investigation_plan.steps), 1)
        self.assertEqual(len(audit.events), 1)
        self.assertEqual(result.investigation_plan.stop_reason, "limits_reached")
        self.assertIn("step limit", result.investigation_plan.stop_detail)
        self.assertTrue(result.tool_results)

    def test_tool_call_limit_is_reported_independently_of_step_limit(self) -> None:
        audit = AuditTrail()
        engine = InvestigationEngine(
            ReadOnlyToolRegistry(audit_trail=audit),
            limits=InvestigationLimits(max_steps=6, max_tool_calls=1),
        )

        result = engine.investigate(load_incident("schema_mismatch.json"))

        self.assertEqual(len(result.investigation_plan.steps), 1)
        self.assertEqual(len(audit.events), 1)
        self.assertEqual(result.investigation_plan.stop_reason, "limits_reached")
        self.assertIn("tool-call limit", result.investigation_plan.stop_detail)

    def test_time_budget_can_stop_before_a_tool_call(self) -> None:
        audit = AuditTrail()
        engine = InvestigationEngine(
            ReadOnlyToolRegistry(audit_trail=audit),
            limits=InvestigationLimits(max_execution_seconds=0.0000001),
        )

        result = engine.investigate(load_incident("schema_mismatch.json"))

        self.assertEqual(result.investigation_plan.stop_reason, "time_budget_exhausted")
        self.assertFalse(result.investigation_plan.steps)
        self.assertFalse(audit.events)

    def test_evidence_size_limit_is_enforced_before_tools_run(self) -> None:
        audit = AuditTrail()
        engine = InvestigationEngine(
            ReadOnlyToolRegistry(audit_trail=audit),
            limits=InvestigationLimits(max_evidence_bytes=1),
        )

        with self.assertRaises(InvestigationLimitError):
            engine.investigate(load_incident("schema_mismatch.json"))

        self.assertFalse(audit.events)

    def test_no_useful_step_is_recorded_for_empty_evidence(self) -> None:
        result = InvestigationEngine().investigate(load_incident("missing_evidence.json"))

        self.assertFalse(result.tool_results)
        self.assertEqual(result.investigation_plan.stop_reason, "no_useful_step")
        self.assertTrue(result.investigation_plan.stop_detail)
        self.assertTrue(result.investigation_plan.remaining_evidence_gaps)


if __name__ == "__main__":
    unittest.main()
