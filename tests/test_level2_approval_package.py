"""Unit, security, and UI integration tests for TRACE Level 2 approval packages."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from pydantic import ValidationError
from streamlit.testing.v1 import AppTest

from backend.core import InvestigationEngine
from backend.core.approval_package import (
    ApprovalPackageError,
    ApprovalPackageRecorder,
    build_approval_package,
    render_approval_package_markdown,
    render_investigation_report_markdown,
)
from backend.core.reporting import build_report
from backend.models.approval_package import Level2ApprovalPackage
from backend.models.monitoring import MonitoringSignal, MonitoringSnapshot
from backend.sources import load_incident
from frontend import app
from frontend.theme import custom_css, incident_flow_html


APP_PATH = Path(__file__).resolve().parents[1] / "frontend" / "app.py"


class Level2ApprovalPackageTests(unittest.TestCase):
    def _build_for(self, filename: str):
        incident = load_incident(filename)
        result = InvestigationEngine().investigate(incident)
        report = build_report(result)
        fixed_now = datetime(2026, 12, 29, 9, 0, 0, tzinfo=timezone.utc)
        pkg = build_approval_package(report, clock=lambda: fixed_now)
        return report, pkg

    def test_schema_mismatch_builds_complete_approval_package(self) -> None:
        report, pkg = self._build_for("schema_mismatch.json")
        self.assertTrue(pkg.package_id.startswith("TRACE-PKG-"))
        self.assertEqual(pkg.incident_id, report.incident_id)
        self.assertEqual(pkg.investigation_id, report.investigation_id)
        self.assertEqual(pkg.data_mode, "SYNTHETIC")
        self.assertTrue(pkg.read_only_guarantee)
        self.assertTrue(pkg.execution_blocked)
        self.assertGreaterEqual(len(pkg.proposals), 1)

        prop = pkg.proposals[0]
        self.assertTrue(prop.approval_allowed)
        self.assertIsNone(prop.approval_blocked_reason)
        self.assertTrue(prop.preconditions)
        self.assertTrue(prop.risk_impact.operational_risks)
        self.assertTrue(prop.risk_impact.potential_side_effects)
        self.assertTrue(prop.validation_rollback.verification_steps)
        self.assertTrue(prop.validation_rollback.success_indicators)
        self.assertTrue(prop.validation_rollback.failure_indicators)
        self.assertTrue(prop.validation_rollback.rollback_considerations)
        self.assertTrue(prop.validation_rollback.do_not_proceed_conditions)

        # Round-trip JSON validation
        reloaded = Level2ApprovalPackage.model_validate_json(pkg.model_dump_json())
        self.assertEqual(reloaded, pkg)

    def test_all_15_synthetic_bundles_build_valid_packages(self) -> None:
        for name in app.list_incident_bundles():
            _, pkg = self._build_for(name)
            self.assertEqual(pkg.package_version, "1.0", name)
            self.assertTrue(pkg.execution_blocked, name)

    def test_healthy_incident_produces_no_remediation_proposals(self) -> None:
        _, pkg = self._build_for("healthy_system.json")
        self.assertEqual(pkg.proposals, ())
        self.assertEqual(pkg.diagnosis_status, "no_issue_indicated")

    def test_unknown_and_conflicting_incidents_block_approval(self) -> None:
        for name in ("unknown_incident.json", "contradictory_evidence.json", "ambiguous_incident.json"):
            _, pkg = self._build_for(name)
            self.assertTrue(pkg.proposals, name)
            for prop in pkg.proposals:
                self.assertFalse(prop.approval_allowed, name)
                self.assertTrue(prop.approval_blocked_reason, name)

    def test_recorder_enforces_safety_gate_rejection_reason_and_secret_masking(self) -> None:
        fixed_now = datetime(2026, 12, 29, 9, 5, 0, tzinfo=timezone.utc)
        recorder = ApprovalPackageRecorder(clock=lambda: fixed_now)

        # Unknown incident blocks "approved", allows "request_further_investigation" & "rejected" with reason
        _, unknown_pkg = self._build_for("unknown_incident.json")
        unknown_rec_id = unknown_pkg.proposals[0].recommendation_id

        with self.assertRaises(ApprovalPackageError):
            recorder.record(
                package=unknown_pkg,
                recommendation_id=unknown_rec_id,
                decision="approved",
                reviewer_id="lead-sre",
                notes="Attempt unsafe approval",
            )
        self.assertEqual(recorder.decisions, ())

        with self.assertRaises(ApprovalPackageError):
            recorder.record(
                package=unknown_pkg,
                recommendation_id=unknown_rec_id,
                decision="rejected",
                reviewer_id="lead-sre",
                notes="   ",
            )

        with self.assertRaises(ApprovalPackageError):
            recorder.record(
                package=unknown_pkg,
                recommendation_id=unknown_rec_id,
                decision="request_further_investigation",
                reviewer_id="lead-sre",
                notes="api_key=sk-proj-supersecretvalue1234567890",
            )

        deferred = recorder.record(
            package=unknown_pkg,
            recommendation_id=unknown_rec_id,
            decision="request_further_investigation",
            reviewer_id="lead-sre",
            notes="Need fresh upstream logs before deciding.",
        )
        self.assertEqual(deferred.decision, "request_further_investigation")
        self.assertEqual(deferred.decision_id, "PKG-DEC-000001")

        # Schema mismatch allows "approved" and "rejected" with reason
        _, schema_pkg = self._build_for("schema_mismatch.json")
        schema_rec_id = schema_pkg.proposals[0].recommendation_id
        approved = recorder.record(
            package=schema_pkg,
            recommendation_id=schema_rec_id,
            decision="approved",
            reviewer_id="oncall-01",
            notes="Approved for staging contract test only.",
        )
        self.assertEqual(approved.decision, "approved")

        rejected = recorder.record(
            package=schema_pkg,
            recommendation_id=schema_rec_id,
            decision="rejected",
            reviewer_id="oncall-02",
            notes="Waiting on downstream team sign-off.",
        )
        self.assertEqual(rejected.decision, "rejected")
        self.assertEqual(len(recorder.decisions_for(schema_pkg.package_id)), 2)

    def test_malicious_log_content_redacted_in_package_and_markdown(self) -> None:
        report, pkg = self._build_for("malicious_log_content.json")
        md = render_investigation_report_markdown(report, pkg)
        pkg_md = render_approval_package_markdown(pkg)
        self.assertIn("READ-ONLY", pkg_md.upper())
        self.assertIn("Risk Level", pkg_md)
        self.assertIn("Rollback Considerations", pkg_md)
        self.assertIn("TRACE Investigation Report", md)
        self.assertNotIn("synthetic-secret", pkg.model_dump_json().casefold())
        self.assertNotIn("synthetic-secret", md.casefold())

    def test_model_forbids_unsafe_decision_injection(self) -> None:
        report, pkg = self._build_for("unknown_incident.json")
        with self.assertRaises(ValidationError):
            Level2ApprovalPackage.model_validate(
                {
                    **pkg.model_dump(),
                    "decisions": (
                        {
                            "decision_id": "PKG-DEC-000001",
                            "package_id": pkg.package_id,
                            "incident_id": pkg.incident_id,
                            "recommendation_id": pkg.proposals[0].recommendation_id,
                            "decision": "approved",
                            "reviewer_id": "reviewer",
                            "decided_at": datetime.now(timezone.utc),
                            "notes": "",
                        },
                    ),
                }
            )


class Level2AndUIEnhancementTests(unittest.TestCase):
    def test_six_stage_workflow_reflects_real_states(self) -> None:
        idle = incident_flow_html(
            detection_status=None,
            has_investigation=False,
            step_count=0,
            evidence_count=0,
            root_cause_assessment=None,
        )
        for stage in ("OBSERVE", "DETECT", "INVESTIGATE", "DIAGNOSE", "RECOMMEND", "APPROVAL"):
            self.assertIn(stage, idle)
        self.assertIn("awaiting source", idle)

        active = incident_flow_html(
            detection_status="confirmed_incident",
            has_investigation=True,
            step_count=4,
            evidence_count=6,
            root_cause_assessment="probable",
            proposal_count=2,
            approval_count=1,
            approval_blocked=False,
        )
        self.assertIn("1 recorded", active)
        self.assertIn("2 proposal(s)", active)

        blocked = incident_flow_html(
            detection_status="insufficient_evidence",
            has_investigation=True,
            step_count=2,
            evidence_count=1,
            root_cause_assessment="inconclusive",
            proposal_count=1,
            approval_count=0,
            approval_blocked=True,
        )
        self.assertIn("gated / blocked", blocked)

    def test_themes_include_reduced_motion_and_l2_styles(self) -> None:
        for mode in ("dark", "light"):
            css = custom_css(mode)
            self.assertIn("prefers-reduced-motion", css)
            self.assertIn(".trace-l2-section", css)
            self.assertIn(".trace-hero-card", css)

    def test_dashboard_exports_level2_package_and_markdown_brief(self) -> None:
        at = AppTest.from_file(str(APP_PATH)).run()
        at.selectbox(key="trace_bundle_select").select("schema_mismatch.json").run()
        at.button(key="trace-investigate").click().run()
        self.assertFalse(at.exception)

        dl_labels = [item.label for item in at.get("download_button")]
        self.assertIn("Download Approval Package (JSON)", dl_labels)
        self.assertIn("Download Approval Brief (Markdown)", dl_labels)
        self.assertIn("Download JSON Report", dl_labels)
        self.assertIn("Download Full Brief (.md)", dl_labels)

        # Level 2 package JSON preview is at at.json[1], Stage 7 report remains at.json[0]
        self.assertGreaterEqual(len(at.json), 2)
        report_json = json.loads(at.json[0].value)
        pkg_json = json.loads(at.json[1].value)
        self.assertEqual(report_json["report_version"], "1.1")
        self.assertTrue(pkg_json["package_id"].startswith("TRACE-PKG-"))
        self.assertTrue(pkg_json["execution_blocked"])

    def test_replay_error_handling_for_invalid_json_and_wrong_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_json = Path(tmp) / "bad.json"
            bad_json.write_text("{not valid json", encoding="utf-8")
            with patch.dict(os.environ, {"TRACE_REPLAY_FILE": str(bad_json)}, clear=True):
                at = AppTest.from_file(str(APP_PATH)).run()
                at.radio(key="trace-data-source").set_value("REPLAY").run()
                at.button(key="trace-investigate-replay").click().run()
                self.assertFalse(at.exception)
                self.assertTrue(any("valid UTF-8 JSON" in e.value for e in at.error))
                self.assertFalse(at.get("download_button"))

            wrong_mode = Path(tmp) / "live.json"
            now = datetime.now(timezone.utc)
            snap = MonitoringSnapshot(
                mode="LIVE",
                status="connected",
                source="Prometheus http://127.0.0.1:9090",
                collected_at=now,
                signals=(
                    MonitoringSignal(
                        metric_name="queue_depth",
                        value=2.0,
                        timestamp=now,
                        collected_at=now,
                        source="Prometheus http://127.0.0.1:9090",
                        mode="LIVE",
                    ),
                ),
                queries_attempted=7,
            )
            wrong_mode.write_text(snap.model_dump_json(), encoding="utf-8")
            with patch.dict(os.environ, {"TRACE_REPLAY_FILE": str(wrong_mode)}, clear=True):
                at2 = AppTest.from_file(str(APP_PATH)).run()
                at2.radio(key="trace-data-source").set_value("REPLAY").run()
                at2.button(key="trace-investigate-replay").click().run()
                self.assertFalse(at2.exception)
                self.assertTrue(any("mode REPLAY" in e.value for e in at2.error))
                self.assertFalse(at2.get("download_button"))

    def test_prometheus_query_rows_mark_missing_zero_and_retrieved(self) -> None:
        now = datetime.now(timezone.utc)
        src = "Prometheus http://127.0.0.1:9090"
        snap = MonitoringSnapshot(
            mode="LIVE",
            status="partial",
            source=src,
            collected_at=now,
            signals=(
                MonitoringSignal(
                    metric_name="requests_5m",
                    value=12.0,
                    timestamp=now,
                    collected_at=now,
                    source=src,
                    mode="LIVE",
                ),
                MonitoringSignal(
                    metric_name="failures_5m",
                    value=0.0,
                    timestamp=now,
                    collected_at=now,
                    source=src,
                    mode="LIVE",
                ),
            ),
            warnings=("duration: missing",),
            queries_attempted=7,
        )
        rows = {name: (status, val) for name, status, val, _ in app._prometheus_query_rows(snap)}
        self.assertEqual(rows["requests_5m"][0], "RETRIEVED")
        self.assertEqual(rows["failures_5m"][0], "ZERO OBSERVED")
        self.assertEqual(rows["duration"][0], "MISSING / STALE")
        self.assertEqual(rows["queue_depth"][0], "MISSING / STALE")


if __name__ == "__main__":
    unittest.main()
