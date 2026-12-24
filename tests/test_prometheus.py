"""Prometheus adapter, demo service, replay, and Phase 1 integration tests."""

import json
import os
import socket
import tempfile
import threading
import time
import unittest
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from urllib.error import HTTPError
from urllib.request import urlopen
from unittest.mock import patch

from backend.core import InvestigationEngine
from backend.core.reporting import build_report
from backend.models.monitoring import MonitoringSignal, MonitoringSnapshot
from backend.monitoring import (
    PrometheusClient,
    PrometheusResponseError,
    load_replay_snapshot,
    replay_snapshot_from_live,
    snapshot_to_incident,
)
from backend.monitoring.replay import ReplayLoadError
from demo import service as demo_service


class MockPrometheus:
    def __init__(
        self,
        *,
        failure_value: str = "0",
        malformed: bool = False,
        missing_query: str | None = None,
        slow: bool = False,
        multi_series: bool = False,
        sensitive_labels: bool = False,
        redirect: bool = False,
    ) -> None:
        self.failure_value = failure_value
        self.malformed = malformed
        self.missing_query = missing_query
        self.slow = slow
        self.multi_series = multi_series
        self.sensitive_labels = sensitive_labels
        self.redirect = redirect
        self.queries: list[str] = []
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                parsed = urlsplit(self.path)
                if parsed.path == "/-/healthy":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"Prometheus Server is Healthy.\n")
                    return
                if parsed.path != "/api/v1/query":
                    self.send_error(404)
                    return
                query = parse_qs(parsed.query).get("query", [""])[0]
                owner.queries.append(query)
                if owner.redirect:
                    self.send_response(302)
                    self.send_header("Location", "http://127.0.0.1:1/redirected")
                    self.end_headers()
                    return
                if owner.slow:
                    time.sleep(0.3)
                if owner.malformed:
                    self._respond(b"not-json")
                    return
                if owner.missing_query and owner.missing_query in query:
                    result = []
                else:
                    value = "0"
                    if "failures" in query:
                        value = owner.failure_value
                    elif "pipeline_success" in query:
                        value = "0" if owner.failure_value != "0" else "1"
                    elif "duration_baseline" in query:
                        value = "0.1"
                    elif "duration_seconds" in query:
                        value = "1.0" if owner.failure_value != "0" else "0.05"
                    elif "requests_total" in query:
                        value = "4"
                    elif "records_processed_total" in query:
                        value = "400"
                    elif "queue_depth" in query:
                        value = "0"
                    labels = {"instance": "demo-service:8000"}
                    if owner.sensitive_labels:
                        labels.update(
                            {
                                "owner": "operator@example.invalid",
                                "api_token": "synthetic-prometheus-token",
                            }
                        )
                    result = [{"metric": labels, "value": [time.time(), value]}]
                    if owner.multi_series:
                        result.append(
                            {
                                "metric": {"instance": "demo-service-2:8000"},
                                "value": [time.time(), value],
                            }
                        )
                payload = json.dumps(
                    {"status": "success", "data": {"resultType": "vector", "result": result}}
                ).encode()
                self._respond(payload)

            def _respond(self, body: bytes) -> None:
                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except OSError:
                    return

            def log_message(self, format: str, *args: object) -> None:
                return

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


class PrometheusAdapterTests(unittest.TestCase):
    def test_collection_validates_samples_and_provenance(self) -> None:
        server = MockPrometheus()
        self.addCleanup(server.close)
        client = PrometheusClient(server.url, mode="LIVE")

        snapshot = client.collect()

        self.assertEqual(snapshot.status, "connected")
        self.assertEqual(snapshot.mode, "LIVE")
        self.assertEqual(snapshot.queries_attempted, 7)
        self.assertEqual(len(snapshot.signals), 7)
        self.assertEqual(
            next(signal.value for signal in snapshot.signals if signal.metric_name == "queue_depth"),
            0,
        )
        self.assertTrue(all(signal.source == client.source for signal in snapshot.signals))
        self.assertTrue(all(signal.collected_at == snapshot.collected_at for signal in snapshot.signals))
        self.assertTrue(client.check_connection().connected)

    def test_prometheus_configuration_rejects_non_loopback_destinations(self) -> None:
        for address in (
            "http://example.invalid:9090",
            "http://169.254.169.254",
            "http://127.0.0.1:9090/api/v1",
        ):
            with self.subTest(address=address):
                with self.assertRaisesRegex(ValueError, "loopback"):
                    PrometheusClient(address)

    def test_prometheus_label_pii_and_secret_fields_are_masked(self) -> None:
        server = MockPrometheus(sensitive_labels=True)
        self.addCleanup(server.close)

        snapshot = PrometheusClient(server.url).collect()

        self.assertTrue(
            all(
                signal.labels["owner"] == "[REDACTED_EMAIL]"
                and signal.labels["api_token"] == "[REDACTED]"
                for signal in snapshot.signals
            )
        )
        self.assertNotIn("operator@example.invalid", str(snapshot))
        self.assertNotIn("synthetic-prometheus-token", str(snapshot))

    def test_unavailable_prometheus_returns_explicit_unavailable_snapshot(self) -> None:
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        listener.close()
        client = PrometheusClient(f"http://127.0.0.1:{port}", timeout_seconds=0.1)

        snapshot = client.collect()

        self.assertEqual(snapshot.status, "unavailable")
        self.assertFalse(snapshot.signals)
        self.assertTrue(snapshot.warnings)
        self.assertFalse(client.check_connection().connected)

    def test_malformed_responses_are_reported_without_crashing(self) -> None:
        server = MockPrometheus(malformed=True)
        self.addCleanup(server.close)

        snapshot = PrometheusClient(server.url).collect()

        self.assertEqual(snapshot.status, "unavailable")
        self.assertEqual(len(snapshot.warnings), 7)
        self.assertTrue(all("malformed JSON" in warning for warning in snapshot.warnings))

    def test_prometheus_redirects_are_not_followed(self) -> None:
        server = MockPrometheus(redirect=True)
        self.addCleanup(server.close)

        snapshot = PrometheusClient(server.url).collect()

        self.assertEqual(snapshot.status, "unavailable")
        self.assertEqual(len(snapshot.warnings), 7)
        self.assertTrue(all("HTTP 302" in warning for warning in snapshot.warnings))

    def test_missing_metric_is_a_partial_snapshot_with_warning(self) -> None:
        server = MockPrometheus(missing_query="queue_depth")
        self.addCleanup(server.close)

        snapshot = PrometheusClient(server.url).collect()

        self.assertEqual(snapshot.status, "partial")
        self.assertEqual(len(snapshot.signals), 6)
        self.assertTrue(any("queue_depth" in warning for warning in snapshot.warnings))

    def test_collection_queries_exclude_stale_samples_and_preserve_missing_status(self) -> None:
        server = MockPrometheus(missing_query="queue_depth")
        self.addCleanup(server.close)

        snapshot = PrometheusClient(server.url).collect()
        incident = snapshot_to_incident(snapshot)

        self.assertEqual(len(server.queries), 7)
        self.assertTrue(
            all(
                f"timestamp({metric})" in query
                for metric, query in zip(
                    (
                        "trace_demo_requests_total",
                        "trace_demo_request_failures_total",
                        "trace_demo_request_duration_seconds",
                        "trace_demo_request_duration_baseline_seconds",
                        "trace_demo_pipeline_success",
                        "trace_demo_records_processed_total",
                        "trace_demo_queue_depth",
                    ),
                    server.queries,
                )
            )
        )
        self.assertEqual(snapshot.status, "partial")
        self.assertTrue(
            any("queue_depth: no fresh samples" in warning for warning in snapshot.warnings)
        )
        self.assertFalse(
            any(
                record.content.get("metric_name") == "trace_demo_queue_depth"
                for record in incident.evidence
            )
        )

    def test_timeout_is_bounded_and_reported(self) -> None:
        server = MockPrometheus(slow=True)
        self.addCleanup(server.close)
        started = time.monotonic()

        snapshot = PrometheusClient(server.url, timeout_seconds=0.1).collect()

        self.assertLess(time.monotonic() - started, 8.5)
        self.assertIn(snapshot.status, {"partial", "unavailable"})
        self.assertTrue(snapshot.warnings)

    def test_synthetic_mode_is_not_reported_as_live(self) -> None:
        server = MockPrometheus()
        self.addCleanup(server.close)

        snapshot = PrometheusClient(server.url, mode="SYNTHETIC").collect()

        self.assertEqual(snapshot.mode, "SYNTHETIC")
        self.assertTrue(all(signal.mode == "SYNTHETIC" for signal in snapshot.signals))

    def test_query_response_rejects_nonfinite_values(self) -> None:
        with self.assertRaises(PrometheusResponseError):
            PrometheusClient._parse_vector(
                {
                    "status": "success",
                    "data": {
                        "resultType": "vector",
                        "result": [
                            {
                                "metric": {},
                                "value": [time.time(), "NaN"],
                            }
                        ],
                    },
                },
                query_name="metric",
                collected_at=datetime.now(timezone.utc),
                source="unit-test",
                mode="LIVE",
            )

    def test_live_metric_snapshot_flows_through_detection_and_severity(self) -> None:
        server = MockPrometheus(failure_value="2")
        self.addCleanup(server.close)

        snapshot = PrometheusClient(server.url, mode="LIVE").collect()
        incident = snapshot_to_incident(snapshot)
        result = InvestigationEngine().investigate(
            incident,
            monitoring_snapshot=snapshot,
        )

        self.assertEqual(result.monitoring_snapshot.mode, "LIVE")
        self.assertEqual(result.detection.status, "confirmed_incident")
        self.assertEqual(result.severity.level, "SEV-2")
        self.assertTrue(result.detection.signals)
        report = build_report(result)
        self.assertEqual(report.investigation.monitoring_snapshot.mode, "LIVE")
        self.assertEqual(report.data_mode, "LIVE")
        self.assertEqual(report.monitoring_source, snapshot.source)
        self.assertEqual(report.collection_timestamp, snapshot.collected_at)
        self.assertTrue(report.investigation_id.startswith("TRACE-INV-"))
        self.assertEqual(
            report.investigation.monitoring_snapshot.source,
            snapshot.source,
        )

    @unittest.skipUnless(
        os.environ.get("TRACE_TEST_PROMETHEUS_URL"),
        "set TRACE_TEST_PROMETHEUS_URL to run the synthetic demo Prometheus integration check",
    )
    def test_configured_demo_prometheus_collects_and_investigates_synthetic_samples(self) -> None:
        client = PrometheusClient(
            os.environ["TRACE_TEST_PROMETHEUS_URL"],
            mode="SYNTHETIC",
        )
        self.assertTrue(client.check_connection().connected)
        snapshot = client.collect()

        self.assertNotEqual(snapshot.status, "unavailable")
        self.assertGreater(snapshot.queries_attempted, 0)
        self.assertTrue(snapshot.signals)
        self.assertTrue(all(signal.mode == "SYNTHETIC" for signal in snapshot.signals))
        investigation = InvestigationEngine().investigate(
            snapshot_to_incident(snapshot),
            monitoring_snapshot=snapshot,
        )
        report = build_report(investigation)
        self.assertEqual(investigation.data_mode, "SYNTHETIC")
        self.assertEqual(report.data_mode, "SYNTHETIC")
        self.assertEqual(report.collection_timestamp, snapshot.collected_at)

    def test_multiple_prometheus_series_are_preserved_with_distinct_evidence_ids(self) -> None:
        server = MockPrometheus(multi_series=True)
        self.addCleanup(server.close)

        snapshot = PrometheusClient(server.url).collect()
        incident = snapshot_to_incident(snapshot)
        result = InvestigationEngine().investigate(
            incident,
            monitoring_snapshot=snapshot,
        )
        failure_ids = {
            record.evidence_id
            for record in incident.evidence
            if record.evidence_id.startswith("PROM-failures-5m")
        }

        self.assertEqual(len(snapshot.signals), 14)
        self.assertEqual(len(failure_ids), 2)
        self.assertEqual(result.monitoring_snapshot.status, "connected")

    def test_replay_loader_requires_explicit_replay_mode(self) -> None:
        snapshot = MonitoringSnapshot(
            mode="REPLAY",
            status="connected",
            source="captured-prometheus.json",
            collected_at=datetime.now(timezone.utc),
            signals=(
                MonitoringSignal(
                    metric_name="queue_depth",
                    value=2,
                    timestamp=datetime.now(timezone.utc),
                    collected_at=datetime.now(timezone.utc),
                    source="captured-prometheus.json",
                    mode="REPLAY",
                ),
            ),
            queries_attempted=1,
        )
        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "snapshot.json"
            path.write_text(snapshot.model_dump_json(), encoding="utf-8")
            loaded = load_replay_snapshot(path)
            self.assertEqual(loaded.mode, "REPLAY")

            path.write_text(
                snapshot.model_copy(update={"mode": "LIVE"}).model_dump_json(),
                encoding="utf-8",
            )
            with self.assertRaises(ReplayLoadError):
                load_replay_snapshot(path)

    def test_replay_copy_preserves_live_samples_and_sets_every_signal_to_replay(self) -> None:
        collected_at = datetime.now(timezone.utc)
        live = MonitoringSnapshot(
            mode="LIVE",
            status="partial",
            source="Prometheus http://127.0.0.1:9090",
            collected_at=collected_at,
            signals=(
                MonitoringSignal(
                    metric_name="queue_depth",
                    value=8,
                    labels={"instance": "demo-service:8000"},
                    timestamp=collected_at,
                    collected_at=collected_at,
                    source="Prometheus http://127.0.0.1:9090",
                    mode="LIVE",
                ),
            ),
            warnings=("one query timed out",),
            queries_attempted=4,
        )

        replay = replay_snapshot_from_live(live)

        self.assertEqual(replay.mode, "REPLAY")
        self.assertEqual(replay.status, live.status)
        self.assertEqual(replay.source, live.source)
        self.assertEqual(replay.collected_at, live.collected_at)
        self.assertEqual(replay.queries_attempted, live.queries_attempted)
        self.assertEqual(replay.warnings, live.warnings)
        self.assertEqual(len(replay.signals), len(live.signals))
        self.assertEqual(replay.signals[0].metric_name, live.signals[0].metric_name)
        self.assertEqual(replay.signals[0].value, live.signals[0].value)
        self.assertEqual(replay.signals[0].labels, live.signals[0].labels)
        self.assertEqual(replay.signals[0].timestamp, live.signals[0].timestamp)
        self.assertEqual(replay.signals[0].collected_at, live.signals[0].collected_at)
        self.assertTrue(all(signal.mode == "REPLAY" for signal in replay.signals))

    def test_replay_investigation_works_without_prometheus_network_access(self) -> None:
        collected_at = datetime.now(timezone.utc)
        replay = MonitoringSnapshot(
            mode="REPLAY",
            status="connected",
            source="offline-prometheus-snapshot",
            collected_at=collected_at,
            signals=(
                MonitoringSignal(
                    metric_name="pipeline_success",
                    value=0,
                    timestamp=collected_at,
                    collected_at=collected_at,
                    source="offline-prometheus-snapshot",
                    mode="REPLAY",
                ),
            ),
            queries_attempted=7,
        )
        live = replay.model_copy(
            update={
                "mode": "LIVE",
                "signals": tuple(
                    signal.model_copy(update={"mode": "LIVE"})
                    for signal in replay.signals
                ),
            }
        )
        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "snapshot.json"
            path.write_text(replay.model_dump_json(), encoding="utf-8")
            with patch(
                "backend.monitoring.prometheus._open_request",
                side_effect=AssertionError("REPLAY must not contact Prometheus"),
            ):
                loaded = load_replay_snapshot(path)
                incident = snapshot_to_incident(loaded)
                result = InvestigationEngine().investigate(
                    incident,
                    monitoring_snapshot=loaded,
                )
                report = build_report(result)

        self.assertEqual(
            snapshot_to_incident(live).incident_id,
            snapshot_to_incident(replay).incident_id,
        )
        self.assertEqual(result.data_mode, "REPLAY")
        self.assertEqual(result.monitoring_snapshot.signals[0].value, 0)
        self.assertEqual(report.data_mode, "REPLAY")
        self.assertEqual(report.monitoring_source, replay.source)
        self.assertEqual(report.collection_timestamp, collected_at)

    def test_replay_loader_rejects_malformed_oversized_and_mismatched_snapshots(self) -> None:
        collected_at = datetime.now(timezone.utc)
        valid_payload = {
            "mode": "REPLAY",
            "status": "connected",
            "source": "offline-snapshot",
            "collected_at": collected_at.isoformat(),
            "signals": [
                {
                    "metric_name": "queue_depth",
                    "value": 2,
                    "labels": {},
                    "timestamp": collected_at.isoformat(),
                    "collected_at": collected_at.isoformat(),
                    "source": "offline-snapshot",
                    "mode": "REPLAY",
                }
            ],
            "queries_attempted": 1,
        }
        mismatch = json.loads(json.dumps(valid_payload))
        mismatch["signals"][0]["source"] = "different-source"
        invalid_mode = json.loads(json.dumps(valid_payload))
        invalid_mode["mode"] = "LIVE"

        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "snapshot.json"
            for name, content in (
                ("malformed", "{not-json"),
                ("invalid-schema", "{}"),
                ("wrong-mode", json.dumps(invalid_mode)),
                ("wrong-provenance", json.dumps(mismatch)),
                ("oversized", " " * (1_048_577)),
            ):
                with self.subTest(name=name):
                    path.write_text(content, encoding="utf-8")
                    with self.assertRaises(ReplayLoadError):
                        load_replay_snapshot(path)

            empty_payload = {
                "mode": "REPLAY",
                "status": "unavailable",
                "source": "offline-snapshot",
                "collected_at": collected_at.isoformat(),
                "signals": [],
                "warnings": ["No samples were collected."],
                "queries_attempted": 7,
            }
            path.write_text(json.dumps(empty_payload), encoding="utf-8")
            empty_snapshot = load_replay_snapshot(path)
            self.assertEqual(empty_snapshot.status, "unavailable")
            self.assertFalse(empty_snapshot.signals)
            with self.assertRaisesRegex(ValueError, "no usable metric"):
                from frontend.app import investigate_snapshot

                investigate_snapshot(empty_snapshot)

    def test_replay_loader_reports_missing_file_clearly(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            missing_path = Path(temporary_directory) / "missing.json"
            with self.assertRaisesRegex(ReplayLoadError, "file was not found"):
                load_replay_snapshot(missing_path)

    def test_replay_load_masks_sensitive_labels_before_returning_snapshot(self) -> None:
        collected_at = datetime.now(timezone.utc)
        payload = {
            "mode": "REPLAY",
            "status": "connected",
            "source": "Prometheus http://127.0.0.1:9090",
            "collected_at": collected_at.isoformat(),
            "signals": [
                {
                    "metric_name": "queue_depth",
                    "value": 2,
                    "labels": {
                        "api_token": "replay-secret-value",
                        "instance": "10.10.1.4:8000",
                    },
                    "timestamp": collected_at.isoformat(),
                    "collected_at": collected_at.isoformat(),
                    "source": "Prometheus http://127.0.0.1:9090",
                    "mode": "REPLAY",
                }
            ],
            "queries_attempted": 1,
        }
        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "snapshot.json"
            path.write_text(json.dumps(payload), encoding="utf-8")

            loaded = load_replay_snapshot(path)

        self.assertEqual(loaded.signals[0].labels["api_token"], "[REDACTED]")
        self.assertEqual(loaded.signals[0].labels["instance"], "[REDACTED_IP]:8000")
        self.assertNotIn("replay-secret-value", str(loaded))

    def test_partial_snapshot_does_not_become_a_healthy_incident(self) -> None:
        collected = datetime.now(timezone.utc)
        snapshot = MonitoringSnapshot(
            mode="LIVE",
            status="partial",
            source="Prometheus test source",
            collected_at=collected,
            signals=(
                MonitoringSignal(
                    metric_name="pipeline_success",
                    value=1,
                    timestamp=collected,
                    collected_at=collected,
                    source="Prometheus test source",
                    mode="LIVE",
                ),
            ),
            warnings=("failure metric was missing",),
            queries_attempted=7,
        )

        incident = snapshot_to_incident(snapshot)
        result = InvestigationEngine().investigate(
            incident,
            monitoring_snapshot=snapshot,
        )

        self.assertEqual(incident.status, "MONITORED")
        self.assertEqual(result.detection.status, "insufficient_evidence")


class DemoServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), demo_service.Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def _metrics(self) -> str:
        with urlopen(f"{self.base_url}/metrics", timeout=1) as response:
            return response.read().decode("utf-8")

    def test_metrics_reflect_successful_and_failed_runtime_requests(self) -> None:
        before = self._metrics()
        with urlopen(f"{self.base_url}/work?records=17", timeout=2) as response:
            self.assertEqual(response.status, 200)
        after_success = self._metrics()

        before_processed = int(
            next(
                line.split()[1]
                for line in before.splitlines()
                if line.startswith("trace_demo_records_processed_total ")
            )
        )
        processed = int(
            next(
                line.split()[1]
                for line in after_success.splitlines()
                if line.startswith("trace_demo_records_processed_total ")
            )
        )
        self.assertEqual(processed - before_processed, 17)

        try:
            urlopen(f"{self.base_url}/work?fail=1", timeout=2)
        except HTTPError as exc:
            self.assertEqual(exc.code, 500)
        after_failure = self._metrics()
        failures = int(
            next(
                line.split()[1]
                for line in after_failure.splitlines()
                if line.startswith("trace_demo_request_failures_total ")
            )
        )
        self.assertGreaterEqual(failures, 1)


if __name__ == "__main__":
    unittest.main()
