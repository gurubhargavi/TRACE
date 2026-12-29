"""Stage 8 Streamlit dashboard integration and safety tests."""

import json
import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import URLError
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

from backend.core import ApprovalRecordError, ApprovalRecorder, build_recommendation_plan
from backend.core import InvestigationEngine
from backend.core.reporting import ReportBuildError
from backend.models import ApprovalRecord, Incident
from backend.models.monitoring import (
    MonitoringConnectionStatus,
    MonitoringSignal,
    MonitoringSnapshot,
)
from backend.sources import IncidentLoadError, load_incident
from backend.sources.incident_loader import DEFAULT_INCIDENTS_DIR
from frontend import app
from frontend.theme import custom_css


APP_PATH = Path(__file__).resolve().parents[1] / "frontend" / "app.py"


class DashboardIntegrationTests(unittest.TestCase):
    def test_theme_styles_current_streamlit_tab_markup(self) -> None:
        light_css = custom_css("light")

        self.assertIn('.stTabs [data-testid="stTab"]', light_css)
        self.assertIn("color: #334155 !important;", light_css)
        self.assertIn("color: #0f172a !important;", light_css)

    def test_live_snapshot_runs_through_dashboard_investigation_and_report(self) -> None:
        collected_at = datetime.now(timezone.utc)
        source = "Prometheus http://127.0.0.1:9090"
        snapshot = MonitoringSnapshot(
            mode="LIVE",
            status="connected",
            source=source,
            collected_at=collected_at,
            signals=(
                MonitoringSignal(
                    metric_name="queue_depth",
                    value=0,
                    timestamp=collected_at,
                    collected_at=collected_at,
                    source=source,
                    mode="LIVE",
                ),
            ),
            queries_attempted=7,
        )
        connection = MonitoringConnectionStatus(
            mode="LIVE",
            connected=True,
            source=source,
            checked_at=collected_at,
            message="Prometheus is reachable.",
        )
        with (
            patch.dict(
                os.environ,
                {
                    "TRACE_PROMETHEUS_MODE": "LIVE",
                    "TRACE_PROMETHEUS_URL": "http://127.0.0.1:9090",
                },
            ),
            patch(
                "backend.monitoring.prometheus.PrometheusClient.check_connection",
                return_value=connection,
            ),
            patch(
                "backend.monitoring.prometheus.PrometheusClient.collect",
                return_value=snapshot,
            ),
        ):
            at = AppTest.from_file(str(APP_PATH)).run()
            at.radio(key="trace-data-source").set_value("PROMETHEUS").run(timeout=15)
            at.button(key="trace-investigate-live").click().run(timeout=15)

        self.assertFalse(at.exception)
        self.assertTrue(
            any("Read-only LIVE Prometheus investigation completed." in item.value for item in at.success)
        )
        report = json.loads(at.json[0].value)
        self.assertEqual(report["data_mode"], "LIVE")
        self.assertEqual(report["monitoring_source"], source)
        self.assertEqual(
            report["investigation"]["monitoring_snapshot"]["signals"][0]["value"],
            0,
        )
        rendered_status = " ".join(
            str(item.value) for item in (*at.markdown, *at.text, *at.caption)
        )
        self.assertIn("LIVE", rendered_status)
        self.assertIn("CONNECTED", rendered_status)
        self.assertTrue(any("Zero Observed" in item.value for item in at.markdown))
        self.assertTrue(any("Monitoring collection" in item.value for item in at.subheader))
        self.assertIn("queue_depth", str(at.dataframe[0].value))
        self.assertTrue(any("Root-cause analysis" in item.value for item in at.markdown))
        self.assertTrue(any("Adaptive investigation plan" in item.value for item in at.markdown))
        self.assertTrue(any("Incident timeline" in item.value for item in at.markdown))
        self.assertTrue(any("Evidence provenance" in item.value for item in at.markdown))
        self.assertTrue(at.get("download_button"))

    def test_partial_live_collection_is_displayed_and_investigated(self) -> None:
        collected_at = datetime.now(timezone.utc)
        source = "Prometheus http://127.0.0.1:9090"
        snapshot = MonitoringSnapshot(
            mode="LIVE",
            status="partial",
            source=source,
            collected_at=collected_at,
            signals=(
                MonitoringSignal(
                    metric_name="queue_depth",
                    value=0,
                    timestamp=collected_at,
                    collected_at=collected_at,
                    source=source,
                    mode="LIVE",
                ),
            ),
            warnings=("request_failures: metric is missing.",),
            queries_attempted=7,
        )
        connection = MonitoringConnectionStatus(
            mode="LIVE",
            connected=True,
            source=source,
            checked_at=collected_at,
            message="Prometheus is reachable.",
        )
        with (
            patch.dict(
                os.environ,
                {
                    "TRACE_PROMETHEUS_MODE": "LIVE",
                    "TRACE_PROMETHEUS_URL": "http://127.0.0.1:9090",
                },
            ),
            patch(
                "backend.monitoring.prometheus.PrometheusClient.check_connection",
                return_value=connection,
            ),
            patch(
                "backend.monitoring.prometheus.PrometheusClient.collect",
                return_value=snapshot,
            ),
        ):
            at = AppTest.from_file(str(APP_PATH)).run()
            at.radio(key="trace-data-source").set_value("PROMETHEUS").run(timeout=15)
            at.button(key="trace-investigate-live").click().run(timeout=15)

        self.assertFalse(at.exception)
        self.assertTrue(any("after partial metric collection" in item.value for item in at.success))
        self.assertTrue(
            any("request_failures: metric is missing." in item.value for item in at.warning)
        )
        report = json.loads(at.json[0].value)
        self.assertEqual(report["data_mode"], "LIVE")
        rendered_status = " ".join(
            str(item.value) for item in (*at.markdown, *at.text, *at.caption)
        )
        self.assertIn("PARTIAL", rendered_status)
        self.assertIn("queue_depth", str(at.dataframe[0].value))

    @unittest.skipUnless(
        os.environ.get("TRACE_TEST_PROMETHEUS_URL"),
        "set TRACE_TEST_PROMETHEUS_URL to run the demo dashboard integration check",
    )
    def test_configured_demo_dashboard_collects_and_reports_synthetic_metrics(self) -> None:
        with patch.dict(
            os.environ,
            {
                "TRACE_PROMETHEUS_MODE": "SYNTHETIC",
                "TRACE_PROMETHEUS_URL": os.environ["TRACE_TEST_PROMETHEUS_URL"],
            },
            clear=True,
        ):
            at = AppTest.from_file(str(APP_PATH)).run()
            at.radio(key="trace-data-source").set_value("PROMETHEUS").run(timeout=15)
            self.assertTrue(
                any(
                    "This does not confirm metric collection." in item.value
                    for item in at.info
                )
            )
            self.assertFalse(at.success)
            at.button(key="trace-investigate-live").click().run(timeout=15)

        self.assertFalse(at.exception)
        self.assertTrue(
            any("Prometheus investigation completed" in item.value for item in at.success)
        )
        report = json.loads(at.json[0].value)
        self.assertEqual(report["data_mode"], "SYNTHETIC")
        self.assertEqual(report["investigation"]["monitoring_snapshot"]["mode"], "SYNTHETIC")
        self.assertTrue(
            all(
                signal["mode"] == "SYNTHETIC"
                for signal in report["investigation"]["monitoring_snapshot"]["signals"]
            )
        )
        self.assertGreater(
            report["investigation"]["monitoring_snapshot"]["queries_attempted"],
            0,
        )

    def test_prometheus_mode_defaults_to_live_and_accepts_explicit_synthetic(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(app.prometheus_mode(), "LIVE")
        with patch.dict(os.environ, {"TRACE_PROMETHEUS_MODE": "SYNTHETIC"}, clear=True):
            self.assertEqual(app.prometheus_mode(), "SYNTHETIC")
        with patch.dict(os.environ, {"TRACE_PROMETHEUS_MODE": "REPLAY"}, clear=True):
            with self.assertRaises(app.DashboardError):
                app.prometheus_mode()

    def test_source_identity_changes_with_mode_and_source_configuration(self) -> None:
        with patch.dict(
            os.environ,
            {"TRACE_PROMETHEUS_URL": "http://127.0.0.1:9090"},
            clear=True,
        ):
            live_first = app._selection_identity("PROMETHEUS", "LIVE")
            synthetic = app._selection_identity("PROMETHEUS", "SYNTHETIC")
        with patch.dict(
            os.environ,
            {"TRACE_PROMETHEUS_URL": "http://127.0.0.1:9091"},
            clear=True,
        ):
            live_second = app._selection_identity("PROMETHEUS", "LIVE")

        self.assertNotEqual(live_first, synthetic)
        self.assertNotEqual(live_first, live_second)

    def test_prometheus_source_defaults_to_live_without_falling_back_on_failure(self) -> None:
        with patch.dict(
            os.environ,
            {"TRACE_PROMETHEUS_URL": "http://127.0.0.1:1"},
            clear=True,
        ):
            with patch(
                "backend.monitoring.prometheus._open_request",
                side_effect=URLError("connection refused"),
            ):
                at = AppTest.from_file(str(APP_PATH)).run()
                at.radio(key="trace-data-source").set_value("PROMETHEUS").run()
                rendered = " ".join(
                    str(item.value) for item in (*at.markdown, *at.text, *at.caption)
                )
                self.assertIn("MODE LIVE", rendered)
                live_button = at.button(key="trace-investigate-live")
                self.assertFalse(live_button.disabled)
                live_button.click().run()

        self.assertFalse(at.exception)
        self.assertTrue(any("unavailable" in item.value.casefold() for item in at.warning))
        self.assertTrue(any("no usable metrics" in item.value.casefold() for item in at.error))
        rendered_status = " ".join(
            str(item.value) for item in (*at.markdown, *at.text, *at.caption)
        )
        self.assertIn("UNAVAILABLE", rendered_status)
        self.assertTrue(any("Monitoring collection" in item.value for item in at.subheader))
        self.assertFalse(at.get("download_button"))

    def test_replay_path_defaults_to_project_snapshot_and_supports_custom_paths(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            default_path = app.replay_snapshot_path()
        self.assertEqual(default_path, app.DEFAULT_REPLAY_PATH.resolve())
        self.assertTrue(default_path.is_file())

        with patch.dict(
            os.environ,
            {"TRACE_REPLAY_FILE": "data/replay_snapshot.json"},
            clear=True,
        ):
            self.assertEqual(app.replay_snapshot_path(), default_path)

        with tempfile.TemporaryDirectory() as temporary_directory:
            custom_path = Path(temporary_directory) / "custom.json"
            with patch.dict(
                os.environ,
                {"TRACE_REPLAY_FILE": str(custom_path)},
                clear=True,
            ):
                self.assertEqual(app.replay_snapshot_path(), custom_path.resolve())

    def test_default_replay_snapshot_completes_dashboard_investigation(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            at = AppTest.from_file(str(APP_PATH)).run()
            at.radio(key="trace-data-source").set_value("REPLAY").run()
            self.assertTrue(
                any("REPLAY snapshot: replay_snapshot.json" in item.value for item in at.info)
            )
            at.button(key="trace-investigate-replay").click().run()

        self.assertFalse(at.exception)
        self.assertTrue(
            any("Read-only REPLAY investigation completed." in item.value for item in at.success)
        )
        report = json.loads(at.json[0].value)
        snapshot = report["investigation"]["monitoring_snapshot"]
        self.assertEqual(report["data_mode"], "REPLAY")
        self.assertEqual(snapshot["mode"], "REPLAY")
        self.assertEqual(len(snapshot["signals"]), 7)
        self.assertEqual(report["collection_timestamp"], snapshot["collected_at"])
        self.assertTrue(any("Monitoring collection" in item.value for item in at.subheader))
        self.assertIn("queue_depth", str(at.dataframe[0].value))
        self.assertTrue(any("Root-cause analysis" in item.value for item in at.markdown))
        self.assertTrue(any("Adaptive investigation plan" in item.value for item in at.markdown))
        self.assertTrue(any("Incident timeline" in item.value for item in at.markdown))
        self.assertTrue(any("Evidence provenance" in item.value for item in at.markdown))
        self.assertTrue(at.get("download_button"))

    @unittest.skipUnless(
        os.environ.get("TRACE_TEST_PROMETHEUS_URL"),
        "set TRACE_TEST_PROMETHEUS_URL to verify in-session source switching",
    )
    def test_switching_synthetic_prometheus_replay_synthetic_replay_prometheus(self) -> None:
        with patch.dict(
            os.environ,
            {
                "TRACE_PROMETHEUS_MODE": "SYNTHETIC",
                "TRACE_PROMETHEUS_URL": os.environ["TRACE_TEST_PROMETHEUS_URL"],
            },
            clear=True,
        ):
            at = AppTest.from_file(str(APP_PATH)).run()
            at.selectbox(key="trace_bundle_select").select("schema_mismatch.json").run()
            at.button(key="trace-investigate").click().run()
            synthetic_report = json.loads(at.json[0].value)
            self.assertEqual(synthetic_report["data_mode"], "SYNTHETIC")

            at.radio(key="trace-data-source").set_value("PROMETHEUS").run(timeout=15)
            self.assertFalse(at.get("download_button"))
            at.button(key="trace-investigate-live").click().run(timeout=15)
            prometheus_report = json.loads(at.json[0].value)
            self.assertEqual(prometheus_report["data_mode"], "SYNTHETIC")
            self.assertIn("Prometheus", prometheus_report["monitoring_source"])

            at.radio(key="trace-data-source").set_value("REPLAY").run()
            self.assertFalse(at.get("download_button"))
            at.button(key="trace-investigate-replay").click().run()
            replay_report = json.loads(at.json[0].value)
            self.assertEqual(replay_report["data_mode"], "REPLAY")
            self.assertEqual(len(replay_report["investigation"]["monitoring_snapshot"]["signals"]), 7)

            at.radio(key="trace-data-source").set_value("SYNTHETIC").run()
            self.assertFalse(at.get("download_button"))
            at.selectbox(key="trace_bundle_select").select("schema_mismatch.json").run()
            at.button(key="trace-investigate").click().run()
            second_synthetic_report = json.loads(at.json[0].value)
            self.assertEqual(second_synthetic_report["data_mode"], "SYNTHETIC")
            self.assertEqual(second_synthetic_report["incident_id"], synthetic_report["incident_id"])

            at.radio(key="trace-data-source").set_value("REPLAY").run()
            at.button(key="trace-investigate-replay").click().run()
            second_replay_report = json.loads(at.json[0].value)
            self.assertEqual(second_replay_report["data_mode"], "REPLAY")

            at.radio(key="trace-data-source").set_value("PROMETHEUS").run(timeout=15)
            at.button(key="trace-investigate-live").click().run(timeout=15)
            second_prometheus_report = json.loads(at.json[0].value)

        self.assertFalse(at.exception)
        self.assertEqual(second_prometheus_report["data_mode"], "SYNTHETIC")
        self.assertIn("Prometheus", second_prometheus_report["monitoring_source"])

    def test_switching_sources_clears_the_previous_investigation(self) -> None:
        at = AppTest.from_file(str(APP_PATH)).run()
        at.selectbox(key="trace_bundle_select").select("schema_mismatch.json").run()
        at.button(key="trace-investigate").click().run()
        self.assertTrue(at.get("download_button"))

        at.radio(key="trace-data-source").set_value("REPLAY").run()

        self.assertFalse(at.exception)
        self.assertFalse(at.get("download_button"))
        self.assertTrue(
            any("run an investigation to preview" in item.value.casefold() for item in at.info)
        )

    def test_replay_dashboard_uses_saved_snapshot_without_live_configuration(self) -> None:
        collected_at = datetime.now(timezone.utc)
        snapshot = MonitoringSnapshot(
            mode="REPLAY",
            status="connected",
            source="offline-prometheus-snapshot",
            collected_at=collected_at,
            signals=(
                MonitoringSignal(
                    metric_name="queue_depth",
                    value=4,
                    timestamp=collected_at,
                    collected_at=collected_at,
                    source="offline-prometheus-snapshot",
                    mode="REPLAY",
                ),
            ),
            queries_attempted=7,
        )
        with tempfile.TemporaryDirectory() as temporary_directory:
            replay_path = Path(temporary_directory) / "snapshot.json"
            replay_path.write_text(snapshot.model_dump_json(), encoding="utf-8")
            with patch.dict(
                os.environ,
                {"TRACE_REPLAY_FILE": str(replay_path)},
                clear=True,
            ):
                at = AppTest.from_file(str(APP_PATH)).run()
                at.radio(key="trace-data-source").set_value("REPLAY").run()
                at.button(key="trace-investigate-replay").click().run()

        self.assertFalse(at.exception)
        self.assertTrue(
            any("Read-only REPLAY investigation completed." in item.value for item in at.success)
        )
        report = json.loads(at.json[0].value)
        self.assertEqual(report["data_mode"], "REPLAY")
        self.assertEqual(report["monitoring_source"], snapshot.source)
        self.assertEqual(
            report["investigation"]["monitoring_snapshot"]["mode"],
            "REPLAY",
        )
        self.assertTrue(at.get("download_button"))

    def test_application_initializes_with_no_incident_selected(self) -> None:
        at = AppTest.from_file(str(APP_PATH)).run()

        self.assertFalse(at.exception)
        rendered_initial = " ".join(
            str(item.value) for item in (*at.markdown, *at.text, *at.caption)
        )
        self.assertIn("TRACE", rendered_initial)
        self.assertIn("Select a synthetic incident bundle", at.info[0].value)
        self.assertIn(
            "schema_mismatch.json",
            at.selectbox(key="trace_bundle_select").options,
        )

    def test_selecting_and_investigating_bundle_uses_existing_engine(self) -> None:
        at = AppTest.from_file(str(APP_PATH)).run()
        at.selectbox(key="trace_bundle_select").select("schema_mismatch.json").run()

        self.assertFalse(at.exception)
        self.assertTrue(any("INC-SCHEMA-001" in item.value for item in at.text))

        at.button(key="trace-investigate").click().run()

        self.assertFalse(at.exception)
        self.assertTrue(any("Read-only investigation completed." in item.value for item in at.success))
        self.assertTrue(any("schema_mismatch" in item.value for item in at.markdown))
        self.assertTrue(any("Evidence provenance" in item.value for item in at.markdown))
        self.assertTrue(any("Recommendations and human approval" in item.value for item in at.subheader))
        self.assertTrue(any("Download JSON Report" in item.label for item in at.get("download_button")))

    def test_bundle_selection_is_limited_to_listed_local_fixtures(self) -> None:
        self.assertEqual(
            len(app.list_incident_bundles()),
            15,
        )
        incident = app.load_selected_incident("schema_mismatch.json")
        self.assertEqual(incident.incident_id, "INC-SCHEMA-001")
        with self.assertRaises(app.DashboardError):
            app.load_selected_incident("..\\README.md")

    def test_investigation_helper_returns_engine_and_recommendation_results(self) -> None:
        incident, result, plan = app.investigate_bundle("schema_mismatch.json")

        self.assertEqual(incident.incident_id, result.incident_id)
        self.assertEqual(result.classification.category, "schema_mismatch")
        self.assertEqual(
            plan.model_dump_json(),
            build_recommendation_plan(result).model_dump_json(),
        )

    def test_invalid_bundle_content_is_handled_without_echoing_it(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            bad_bundle = root / "malformed.json"
            bad_bundle.write_text(
                '{"secret":"SYNTHETIC-DONT-LEAK"',
                encoding="utf-8",
            )
            with patch.object(app, "INCIDENTS_DIR", root):
                with self.assertRaises(IncidentLoadError) as error:
                    app.load_selected_incident("malformed.json")

        self.assertNotIn("SYNTHETIC-DONT-LEAK", str(error.exception))

    def test_decisions_are_recorded_once_and_invalid_decisions_are_rejected(self) -> None:
        result = InvestigationEngine().investigate(load_incident("schema_mismatch.json"))
        plan = build_recommendation_plan(result)
        recorder = ApprovalRecorder()
        recommendation_id = plan.recommendations[0].recommendation_id

        with self.assertRaises(ApprovalRecordError):
            app.record_decision_once(
                recorder=recorder,
                plan=plan,
                recommendation_id=recommendation_id,
                decision="execute",
                reviewer_id="reviewer-01",
            )
        self.assertFalse(recorder.records)

        record = app.record_decision_once(
            recorder=recorder,
            plan=plan,
            recommendation_id=recommendation_id,
            decision="approved",
            reviewer_id="reviewer-01",
        )
        self.assertEqual(record.decision, "approved")
        self.assertEqual(app.approvals_for_plan(recorder, plan), (record,))

        with self.assertRaises(ApprovalRecordError):
            app.record_decision_once(
                recorder=recorder,
                plan=plan,
                recommendation_id=recommendation_id,
                decision="deferred",
                reviewer_id="reviewer-02",
            )
        self.assertEqual(recorder.records, (record,))

    def test_dashboard_form_records_selected_human_decision(self) -> None:
        at = AppTest.from_file(str(APP_PATH)).run()
        at.selectbox(key="trace_bundle_select").select("schema_mismatch.json").run()
        at.button(key="trace-investigate").click().run()

        decision_button = next(
            item
            for item in at.button
            if item.key.startswith("FormSubmitter:approval-")
        )
        recommendation_id = decision_button.form_id.removeprefix("approval-")
        at.selectbox(key=f"decision-{recommendation_id}").select("rejected")
        at.text_input(key=f"reviewer-{recommendation_id}").set_value("reviewer-ui-test")
        decision_button_key = next(
            item.key
            for item in at.button
            if item.key.startswith(f"FormSubmitter:approval-{recommendation_id}-")
        )
        at.button(key=decision_button_key).click().run()

        self.assertFalse(at.exception)
        self.assertTrue(any("Decision recorded: rejected" in item.value for item in at.success))
        self.assertTrue(any("reviewer-ui-test" in item.value for item in at.text))

    def test_report_export_redacts_secret_patterns_and_aliases_evidence_ids(self) -> None:
        incident = Incident.model_validate(
            {
                "incident_id": "INC-DASHBOARD-SECRET-TEST",
                "source": "synthetic-dashboard-test",
                "timestamp": "2026-12-23T12:00:00Z",
                "symptom": "A synthetic column is missing.",
                "pipeline": "dashboard-test",
                "status": "FAILED",
                "evidence": [
                    {
                        "evidence_id": "api_key=synthetic-dashboard-secret",
                        "type": "log",
                        "timestamp": "2026-12-23T12:01:00Z",
                        "content": "ERROR: column current_state was not found",
                    }
                ],
            }
        )
        result = InvestigationEngine().investigate(incident)

        report, report_json = app.build_report_export(result, ())

        self.assertNotIn("synthetic-dashboard-secret", report_json)
        self.assertTrue(
            any(
                reference.evidence_id.startswith("TRACE-REDACTED-EVIDENCE-")
                for tool_result in report.investigation.tool_results
                for reference in tool_result.evidence
            )
        )

    def test_report_export_uses_validated_redacted_stage_seven_format(self) -> None:
        result = InvestigationEngine().investigate(load_incident("schema_mismatch.json"))
        plan = build_recommendation_plan(result)
        record = ApprovalRecorder().record_decision(
            plan=plan,
            recommendation_id=plan.recommendations[0].recommendation_id,
            decision="deferred",
            reviewer_id="reviewer-01",
        )

        report, report_json = app.build_report_export(result, (record,))
        decoded = json.loads(report_json)

        self.assertEqual(report.report_version, "1.1")
        self.assertEqual(report.data_mode, "SYNTHETIC")
        self.assertIsNone(report.collection_timestamp)
        self.assertEqual(decoded["investigation"]["incident_id"], report.incident_id)
        self.assertEqual(decoded["recommendation_plan"]["recommendations"][0]["status"], "proposed")
        self.assertEqual(decoded["approval_records"][0]["decision"], "deferred")
        self.assertEqual(
            report.approval_records[0].recommendation_id,
            report.recommendation_plan.recommendations[0].recommendation_id,
        )

    def test_report_export_rejects_unvalidated_investigation(self) -> None:
        with self.assertRaises(ReportBuildError):
            app.build_report_export(object(), ())

    def test_streamlit_displays_report_data_without_raw_secret_patterns(self) -> None:
        at = AppTest.from_file(str(APP_PATH)).run()
        at.selectbox(key="trace_bundle_select").select("malicious_log_content.json").run()
        at.button(key="trace-investigate").click().run()

        self.assertFalse(at.exception)
        rendered_text = " ".join(
            element.value
            for element in (*at.markdown, *at.text, *at.code)
            if isinstance(element.value, str)
        )
        self.assertNotIn("synthetic-secret", rendered_text.casefold())
        self.assertTrue(any("untrusted text" in item.value for item in at.caption))

    def test_report_approval_model_rejects_mismatched_decision(self) -> None:
        result = InvestigationEngine().investigate(load_incident("schema_mismatch.json"))
        plan = build_recommendation_plan(result)
        record = ApprovalRecorder().record_decision(
            plan=plan,
            recommendation_id=plan.recommendations[0].recommendation_id,
            decision="approved",
            reviewer_id="reviewer-01",
        )
        invalid_record = record.model_dump()
        invalid_record["recommendation_id"] = "REC-not-in-this-plan"

        with self.assertRaises(ReportBuildError):
            app.build_report_export(
                result,
                (ApprovalRecord.model_validate(invalid_record),),
            )

    def test_all_bundles_remain_read_only_when_opened_for_dashboard(self) -> None:
        for path in DEFAULT_INCIDENTS_DIR.glob("*.json"):
            before = path.read_bytes()
            app.load_selected_incident(path.name)
            self.assertEqual(path.read_bytes(), before, path.name)


if __name__ == "__main__":
    unittest.main()
