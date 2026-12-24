"""CLI and structured report tests for Stage 7."""

import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from pydantic import ValidationError

from backend.cli import main
from backend.core import ApprovalRecorder, InvestigationEngine, build_recommendation_plan
from backend.core.reporting import ReportBuildError, build_report
from backend.core.results import InvestigationResult
from backend.monitoring import snapshot_to_incident
from backend.models import ApprovalRecord, Incident, InvestigationReport
from backend.models.monitoring import MonitoringSignal, MonitoringSnapshot
from backend.sources import load_incident
from backend.sources.incident_loader import DEFAULT_INCIDENTS_DIR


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


class TraceCliTests(unittest.TestCase):
    def invoke_cli(self, *arguments: str) -> tuple[int, str, str]:
        stdout = StringIO()
        stderr = StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            exit_code = main(arguments)
        return exit_code, stdout.getvalue(), stderr.getvalue()

    def test_investigate_emits_a_structured_json_report(self) -> None:
        exit_code, stdout, stderr = self.invoke_cli(
            "investigate",
            "schema_mismatch.json",
        )

        report = json.loads(stdout)
        self.assertEqual(exit_code, 0)
        self.assertFalse(stderr)
        self.assertEqual(report["report_version"], "1.1")
        self.assertTrue(report["investigation_id"].startswith("TRACE-INV-"))
        self.assertEqual(report["data_mode"], "SYNTHETIC")
        self.assertEqual(report["monitoring_source"], "synthetic-hackathon-data")
        self.assertIsNone(report["collection_timestamp"])
        self.assertEqual(report["validation_status"], "validated")
        self.assertEqual(report["incident_id"], "INC-SCHEMA-001")
        self.assertEqual(
            report["investigation"]["classification"]["category"],
            "schema_mismatch",
        )
        self.assertTrue(report["recommendation_plan"]["recommendations"])
        self.assertEqual(report["approval_records"], [])

    def test_all_fifteen_synthetic_bundles_run_through_the_cli(self) -> None:
        original_files = {
            filename: (DEFAULT_INCIDENTS_DIR / filename).read_bytes()
            for filename in FIXTURE_FILES
        }

        for filename in FIXTURE_FILES:
            with self.subTest(filename=filename):
                exit_code, stdout, stderr = self.invoke_cli("investigate", filename)
                self.assertEqual(exit_code, 0, stderr)
                report = json.loads(stdout)
                self.assertEqual(
                    report["investigation"]["incident_id"],
                    load_incident(filename).incident_id,
                )

        for filename, original_bytes in original_files.items():
            self.assertEqual((DEFAULT_INCIDENTS_DIR / filename).read_bytes(), original_bytes)

    def test_cli_json_output_is_deterministic(self) -> None:
        first = self.invoke_cli("investigate", "contradictory_evidence.json")
        second = self.invoke_cli("investigate", "contradictory_evidence.json")

        self.assertEqual(first[0], 0)
        self.assertEqual(second[0], 0)
        self.assertEqual(first[1], second[1])
        report = json.loads(first[1])
        self.assertEqual(report["investigation"]["diagnosis"]["status"], "conflicting")

    def test_output_file_is_created_only_under_outputs_and_not_overwritten(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            project = Path(temporary_directory) / "project"
            project.mkdir()
            outputs = project / "outputs"
            outputs.mkdir()
            with (
                patch("backend.cli.PROJECT_ROOT", project),
                patch("backend.cli.OUTPUTS_DIR", outputs),
            ):
                first = self.invoke_cli(
                    "investigate",
                    "schema_mismatch.json",
                    "--output",
                    "schema-report.json",
                )
                destination = outputs / "schema-report.json"
                original_bytes = destination.read_bytes()
                second = self.invoke_cli(
                    "investigate",
                    "unknown_incident.json",
                    "--output",
                    "schema-report.json",
                )

            self.assertEqual(first[0], 0)
            self.assertIn("outputs/schema-report.json", first[1])
            self.assertEqual(json.loads(original_bytes)["incident_id"], "INC-SCHEMA-001")
            self.assertEqual(second[0], 2)
            self.assertIn("already exists", second[2])
            self.assertEqual(destination.read_bytes(), original_bytes)

    def test_invalid_output_paths_are_rejected_without_writing(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            project = Path(temporary_directory) / "project"
            project.mkdir()
            outputs = project / "outputs"
            outputs.mkdir()
            with (
                patch("backend.cli.PROJECT_ROOT", project),
                patch("backend.cli.OUTPUTS_DIR", outputs),
            ):
                for filename in (
                    "..\\outside.json",
                    "nested\\report.json",
                    "report.txt",
                    "report\ninjected.json",
                ):
                    with self.subTest(filename=filename):
                        exit_code, stdout, stderr = self.invoke_cli(
                            "investigate",
                            "schema_mismatch.json",
                            "--output",
                            filename,
                        )
                        self.assertEqual(exit_code, 2)
                        self.assertFalse(stdout)
                        self.assertIn("output", stderr)
                self.assertFalse(list(Path(temporary_directory).glob("*.json")))

    def test_missing_and_malformed_incident_files_fail_safely(self) -> None:
        exit_code, stdout, stderr = self.invoke_cli(
            "investigate",
            "does-not-exist.json",
        )
        self.assertEqual(exit_code, 2)
        self.assertFalse(stdout)
        self.assertIn("TRACE error:", stderr)

        with tempfile.TemporaryDirectory() as temporary_directory:
            incidents = Path(temporary_directory) / "incidents"
            incidents.mkdir()
            (incidents / "malformed.json").write_text(
                '{"incident_id":"INC-X","symptom":"SYNTHETIC-UNTRUSTED-DATA"',
                encoding="utf-8",
            )
            with patch("backend.cli.INCIDENTS_DIR", incidents):
                malformed = self.invoke_cli("investigate", "malformed.json")

        self.assertEqual(malformed[0], 2)
        self.assertFalse(malformed[1])
        self.assertNotIn("SYNTHETIC-UNTRUSTED-DATA", malformed[2])

    def test_incident_path_traversal_is_rejected(self) -> None:
        exit_code, stdout, stderr = self.invoke_cli(
            "investigate",
            "..\\README.md",
        )

        self.assertEqual(exit_code, 2)
        self.assertFalse(stdout)
        self.assertNotIn("README.md", stderr)

    def test_cli_report_keeps_unknown_and_healthy_outcomes_honest(self) -> None:
        unknown = json.loads(self.invoke_cli("investigate", "missing_evidence.json")[1])
        healthy = json.loads(self.invoke_cli("investigate", "healthy_system.json")[1])

        self.assertEqual(unknown["investigation"]["classification"]["state"], "unknown")
        self.assertEqual(
            unknown["recommendation_plan"]["recommendations"][0]["basis"],
            "insufficient_evidence",
        )
        self.assertFalse(healthy["recommendation_plan"]["recommendations"])

    def test_capture_replay_requires_live_mode_and_writes_exclusively(self) -> None:
        collected_at = datetime(2026, 12, 24, 8, 15, tzinfo=timezone.utc)
        live_snapshot = MonitoringSnapshot(
            mode="LIVE",
            status="connected",
            source="Prometheus http://127.0.0.1:9090",
            collected_at=collected_at,
            signals=(
                MonitoringSignal(
                    metric_name="queue_depth",
                    value=3,
                    labels={"instance": "demo-service:8000"},
                    timestamp=collected_at,
                    collected_at=collected_at,
                    source="Prometheus http://127.0.0.1:9090",
                    mode="LIVE",
                ),
            ),
            queries_attempted=7,
        )
        fake_client = type("FakeClient", (), {"collect": lambda self: live_snapshot})()
        with tempfile.TemporaryDirectory() as temporary_directory:
            project = Path(temporary_directory) / "project"
            outputs = project / "outputs"
            outputs.mkdir(parents=True)
            with (
                patch("backend.cli.PROJECT_ROOT", project),
                patch("backend.cli.OUTPUTS_DIR", outputs),
                patch("backend.cli.PrometheusClient", return_value=fake_client) as client,
                patch.dict(
                    "os.environ",
                    {
                        "TRACE_PROMETHEUS_MODE": "LIVE",
                        "TRACE_PROMETHEUS_URL": "http://127.0.0.1:9090",
                    },
                    clear=True,
                ),
            ):
                first = self.invoke_cli(
                    "capture-replay",
                    "--output",
                    "captured.json",
                )
                content = (outputs / "captured.json").read_bytes()
                second = self.invoke_cli(
                    "capture-replay",
                    "--output",
                    "captured.json",
                )

            captured = MonitoringSnapshot.model_validate_json(content)
            self.assertEqual(first[0], 0)
            self.assertEqual(captured.mode, "REPLAY")
            self.assertTrue(all(item.mode == "REPLAY" for item in captured.signals))
            self.assertEqual(captured.source, live_snapshot.source)
            self.assertEqual(captured.collected_at, live_snapshot.collected_at)
            self.assertEqual(captured.signals[0].timestamp, live_snapshot.signals[0].timestamp)
            self.assertEqual(captured.signals[0].value, live_snapshot.signals[0].value)
            self.assertEqual(second[0], 2)
            self.assertIn("already exists", second[2])
            self.assertEqual((outputs / "captured.json").read_bytes(), content)
            self.assertEqual(client.call_count, 2)

    def test_capture_replay_does_not_assume_live_mode(self) -> None:
        with patch.dict("os.environ", {}, clear=True):
            with patch("backend.cli.PrometheusClient") as client:
                exit_code, stdout, stderr = self.invoke_cli(
                    "capture-replay",
                    "--output",
                    "captured.json",
                )

        self.assertEqual(exit_code, 2)
        self.assertFalse(stdout)
        self.assertIn("TRACE_PROMETHEUS_MODE=LIVE", stderr)
        client.assert_not_called()

    def test_capture_replay_rejects_unsafe_prometheus_destinations_safely(self) -> None:
        with patch.dict(
            "os.environ",
            {
                "TRACE_PROMETHEUS_MODE": "LIVE",
                "TRACE_PROMETHEUS_URL": "http://example.invalid:9090",
            },
            clear=True,
        ):
            exit_code, stdout, stderr = self.invoke_cli(
                "capture-replay",
                "--output",
                "captured.json",
            )

        self.assertEqual(exit_code, 2)
        self.assertFalse(stdout)
        self.assertIn("Prometheus configuration is invalid", stderr)
        self.assertNotIn("example.invalid", stderr)


class ReportModelTests(unittest.TestCase):
    def test_report_provenance_fields_must_match_the_investigation(self) -> None:
        investigation = InvestigationEngine().investigate(
            load_incident("schema_mismatch.json")
        )
        report = build_report(investigation)
        invalid = report.model_dump()
        invalid["monitoring_source"] = "different-source"

        with self.assertRaises(ValidationError):
            InvestigationReport.model_validate(invalid)

        self.assertEqual(
            report.investigation_id,
            build_report(investigation).investigation_id,
        )

    def test_legacy_report_restores_monitoring_provenance_from_snapshot(self) -> None:
        collected_at = datetime(2026, 12, 24, 8, 15, tzinfo=timezone.utc)
        snapshot = MonitoringSnapshot(
            mode="LIVE",
            status="connected",
            source="Prometheus http://127.0.0.1:9090",
            collected_at=collected_at,
            signals=(
                MonitoringSignal(
                    metric_name="queue_depth",
                    value=1,
                    timestamp=collected_at,
                    collected_at=collected_at,
                    source="Prometheus http://127.0.0.1:9090",
                    mode="LIVE",
                ),
            ),
            queries_attempted=1,
        )
        result = InvestigationEngine().investigate(
            snapshot_to_incident(snapshot),
            monitoring_snapshot=snapshot,
        )
        payload = build_report(result).model_dump(mode="json")
        payload["report_version"] = "1.0"
        for field in (
            "investigation_id",
            "data_mode",
            "monitoring_source",
            "collection_timestamp",
            "validation_status",
        ):
            payload.pop(field, None)
        payload["investigation"].pop("data_mode")
        payload["investigation"].pop("source")

        legacy_report = InvestigationReport.model_validate(payload)

        self.assertEqual(legacy_report.investigation.data_mode, "LIVE")
        self.assertEqual(
            legacy_report.investigation.source,
            snapshot.source,
        )

    def test_builder_includes_valid_stage_six_decisions(self) -> None:
        investigation = InvestigationEngine().investigate(load_incident("schema_mismatch.json"))
        plan = build_recommendation_plan(investigation)
        recorder = ApprovalRecorder(clock=lambda: datetime(2026, 12, 23, tzinfo=timezone.utc))
        decision = recorder.record_decision(
            plan=plan,
            recommendation_id=plan.recommendations[0].recommendation_id,
            decision="approved",
            reviewer_id="reviewer-01",
        )

        report = build_report(investigation, approval_records=(decision,))

        self.assertEqual(report.approval_records, (decision,))
        self.assertEqual(
            json.loads(report.model_dump_json())["approval_records"][0]["decision"],
            "approved",
        )

    def test_report_sanitizes_sensitive_identifiers_and_preserves_links(self) -> None:
        incident = Incident.model_validate(
            {
                "incident_id": "INC-REPORT-TEST",
                "source": "synthetic-report-test",
                "timestamp": "2026-12-23T12:00:00Z",
                "symptom": "A synthetic column is missing.",
                "pipeline": "report-test",
                "status": "FAILED",
                "evidence": [
                    {
                        "evidence_id": "api_key=synthetic-secret-marker",
                        "type": "log",
                        "timestamp": "2026-12-23T12:01:00Z",
                        "content": "ERROR: column current_state was not found",
                    }
                ],
            }
        )
        investigation = InvestigationEngine().investigate(incident)
        payload = investigation.model_dump()
        payload["incident_id"] = "token=synthetic-incident-marker"
        payload["classification"]["incident_id"] = "token=synthetic-incident-marker"
        for tool_result in payload["tool_results"]:
            tool_result["incident_id"] = "token=synthetic-incident-marker"
        sensitive_result = InvestigationResult.model_validate(payload)
        report = build_report(sensitive_result)
        serialized = report.model_dump_json()
        returned_ids = {
            reference.evidence_id
            for result in report.investigation.tool_results
            for reference in result.evidence
        }
        referenced_ids = {
            signal.evidence_id for signal in report.investigation.classification.signals
        }

        self.assertNotIn("synthetic-secret-marker", serialized)
        self.assertNotIn("synthetic-incident-marker", serialized)
        self.assertIn("TRACE-REDACTED-EVIDENCE-0001", returned_ids)
        self.assertTrue(referenced_ids.issubset(returned_ids))
        self.assertTrue(
            set(report.recommendation_plan.source_evidence_ids).issubset(returned_ids)
        )

    def test_report_rejects_mismatched_recommendation_and_approval_data(self) -> None:
        investigation = InvestigationEngine().investigate(load_incident("schema_mismatch.json"))
        report = build_report(investigation)
        payload = report.model_dump()
        payload["recommendation_plan"]["incident_id"] = "INC-OTHER"

        with self.assertRaises(ValidationError):
            InvestigationReport.model_validate(payload)

        unrelated_record = ApprovalRecord(
            decision_id="DEC-000001",
            incident_id=report.incident_id,
            recommendation_id="REC-not-in-report",
            decision="approved",
            reviewer_id="reviewer-01",
            decided_at=datetime(2026, 12, 23, tzinfo=timezone.utc),
        )
        with self.assertRaises(ReportBuildError):
            build_report(investigation, approval_records=(unrelated_record,))


if __name__ == "__main__":
    unittest.main()
