"""Focused tests for evidence-grounded causal and timeline analysis."""

import unittest
from datetime import datetime, timezone

from backend.core import InvestigationEngine
from backend.core.reporting import build_report
from backend.models import Incident
from backend.sources import load_incident
from backend.tools import ReadOnlyToolRegistry


class Phase4CausalAnalysisTests(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = InvestigationEngine()

    def test_schema_root_cause_timeline_and_causal_link_use_source_evidence(self) -> None:
        incident = load_incident("schema_mismatch.json")
        result = self.engine.investigate(incident)
        causal = result.causal_analysis
        self.assertIsNotNone(causal)
        assert causal is not None

        self.assertEqual(causal.root_cause.category, "schema_mismatch")
        self.assertEqual(causal.root_cause.assessment, "probable")
        self.assertEqual(
            set(causal.root_cause.supporting_evidence_ids),
            {"EV-SCHEMA-001", "EV-SCHEMA-002"},
        )
        self.assertEqual(
            causal.timeline[0].timestamp,
            datetime(2026, 12, 23, 8, 55, tzinfo=timezone.utc),
        )
        self.assertEqual(causal.timeline[0].evidence_ids, ("EV-SCHEMA-002",))
        self.assertEqual(causal.timeline[-1].evidence_ids, ("EV-SCHEMA-001",))
        self.assertEqual(len(causal.causal_chain), 1)
        self.assertEqual(causal.causal_chain[0].assessment, "probable")
        self.assertIn("do not prove causation", causal.causal_chain[0].explanation)
        self.assertEqual(result.root_cause_confidence.band, "medium")
        report = build_report(result)
        self.assertEqual(
            report.investigation.causal_analysis.root_cause.category,
            "schema_mismatch",
        )

    def test_dependency_edges_are_evidence_backed_and_transitive_paths_are_labeled(self) -> None:
        incident = Incident.model_validate(
            {
                "incident_id": "INC-CAUSAL-DEPENDENCIES",
                "source": "synthetic-test",
                "timestamp": "2026-12-24T10:00:00Z",
                "symptom": "The worker cannot retrieve upstream data.",
                "pipeline": "worker",
                "status": "FAILED",
                "evidence": [
                    {
                        "evidence_id": "EV-CAUSE-LOG",
                        "type": "log",
                        "timestamp": "2026-12-24T09:59:00Z",
                        "content": "ERROR: upstream source timed out",
                    },
                    {
                        "evidence_id": "EV-EDGE-1",
                        "type": "metadata",
                        "timestamp": "2026-12-24T09:50:00Z",
                        "content": {"upstream": "source", "downstream": "worker"},
                    },
                    {
                        "evidence_id": "EV-EDGE-2",
                        "type": "metadata",
                        "timestamp": "2026-12-24T09:51:00Z",
                        "content": {"upstream": "worker", "downstream": "report"},
                    },
                    {
                        "evidence_id": "EV-UNRELATED-EDGE",
                        "type": "metadata",
                        "timestamp": "2026-12-24T09:52:00Z",
                        "content": {"upstream": "other", "downstream": "elsewhere"},
                    },
                ],
            }
        )

        result = self.engine.investigate(incident)
        causal = result.causal_analysis
        self.assertIsNotNone(causal)
        assert causal is not None

        inferred = [
            item
            for item in causal.dependency_relationships
            if item.assessment == "inferred_transitive"
        ]
        self.assertEqual(len(inferred), 1)
        self.assertEqual(
            (inferred[0].upstream_component, inferred[0].downstream_component),
            ("source", "report"),
        )
        self.assertEqual(set(inferred[0].evidence_ids), {"EV-EDGE-1", "EV-EDGE-2"})
        self.assertNotIn(
            ("other", "elsewhere"),
            {
                (item.upstream_component, item.downstream_component)
                for item in causal.dependency_relationships
                if item.assessment == "inferred_transitive"
            },
        )
        self.assertEqual(
            {
                component.component
                for component in causal.affected_components
                if component.impact == "potential"
            },
            {"source", "report"},
        )

    def test_healthy_evidence_does_not_create_a_failure_root_cause(self) -> None:
        result = self.engine.investigate(load_incident("healthy_system.json"))

        self.assertEqual(
            result.causal_analysis.root_cause.assessment,
            "inconclusive",
        )
        self.assertIn("no incident root cause", result.causal_analysis.root_cause.description)
        self.assertFalse(result.causal_analysis.causal_chain)

    def test_no_explicit_dependency_records_means_no_invented_edges(self) -> None:
        result = self.engine.investigate(load_incident("dependency_failure.json"))

        self.assertFalse(result.causal_analysis.dependency_relationships)
        self.assertTrue(
            any(
                "No explicit dependency edges" in item
                for item in result.causal_analysis.uncertainties
            )
        )
        self.assertEqual(
            {
                item.role
                for item in result.causal_analysis.affected_components
            },
            {"reported_incident_component"},
        )

    def test_conflicting_and_missing_evidence_do_not_claim_a_root_cause(self) -> None:
        contradictory = self.engine.investigate(
            load_incident("contradictory_evidence.json")
        )
        missing = self.engine.investigate(load_incident("missing_evidence.json"))

        self.assertEqual(
            contradictory.causal_analysis.root_cause.assessment,
            "inconclusive",
        )
        self.assertTrue(
            contradictory.causal_analysis.root_cause.contradictory_evidence_ids
        )
        self.assertEqual(missing.causal_analysis.root_cause.category, "unknown")
        self.assertEqual(missing.causal_analysis.root_cause.assessment, "inconclusive")
        self.assertFalse(missing.causal_analysis.timeline)

    def test_missing_timestamps_are_reported_and_excluded_from_time_filtered_queries(self) -> None:
        incident = Incident.model_validate(
            {
                "incident_id": "INC-MISSING-TIMESTAMP",
                "source": "synthetic-test",
                "timestamp": "2026-12-24T10:00:00Z",
                "symptom": "A failure record has no source timestamp.",
                "pipeline": "worker",
                "status": "FAILED",
                "evidence": [
                    {
                        "evidence_id": "EV-UNDATED-ERROR",
                        "type": "log",
                        "content": "ERROR: worker execution failed",
                    }
                ],
            }
        )

        result = self.engine.investigate(incident)
        timeline = result.causal_analysis.timeline
        self.assertEqual(len(timeline), 1)
        self.assertIsNone(timeline[0].timestamp)
        self.assertEqual(timeline[0].timestamp_status, "missing")
        self.assertTrue(
            any("timestamps are missing" in item for item in result.causal_analysis.uncertainties)
        )

        filtered = ReadOnlyToolRegistry().invoke(
            "logs.search",
            incident,
            {"start_time": "2026-12-24T09:00:00Z"},
        )
        self.assertFalse(filtered.evidence)


if __name__ == "__main__":
    unittest.main()
