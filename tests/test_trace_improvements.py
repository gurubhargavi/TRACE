"""Targeted regression tests for TRACE typography, Prometheus diagnostics, and exports."""

from __future__ import annotations

import json
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import URLError
from urllib.parse import urlsplit
from unittest.mock import patch

from backend.monitoring.prometheus import PrometheusClient
from frontend.theme import custom_css, hero_masthead_html


class _DiagnosticMockPrometheus:
    """Minimal loopback Prometheus stub supporting health, targets, labels, and range queries."""

    def __init__(self) -> None:
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                parsed = urlsplit(self.path)
                if parsed.path == "/-/healthy":
                    self._send(200, b"Prometheus Server is Healthy.\n", "text/plain")
                    return
                if parsed.path == "/api/v1/targets":
                    body = json.dumps(
                        {
                            "status": "success",
                            "data": {
                                "activeTargets": [
                                    {
                                        "labels": {"job": "trace-demo", "instance": "demo-service:8000"},
                                        "health": "up",
                                        "lastScrape": "2026-12-29T10:00:00Z",
                                        "lastError": "",
                                    }
                                ]
                            },
                        }
                    ).encode()
                    self._send(200, body, "application/json")
                    return
                if parsed.path == "/api/v1/label/__name__/values":
                    body = json.dumps(
                        {
                            "status": "success",
                            "data": [
                                "trace_demo_requests_total",
                                "trace_demo_request_failures_total",
                                "trace_demo_pipeline_success",
                                "trace_demo_queue_depth",
                            ],
                        }
                    ).encode()
                    self._send(200, body, "application/json")
                    return
                if parsed.path == "/api/v1/query_range":
                    now = time.time()
                    body = json.dumps(
                        {
                            "status": "success",
                            "data": {
                                "resultType": "matrix",
                                "result": [
                                    {
                                        "metric": {"instance": "demo-service:8000"},
                                        "values": [
                                            [now - 60, "2"],
                                            [now, "5"],
                                        ],
                                    }
                                ],
                            },
                        }
                    ).encode()
                    self._send(200, body, "application/json")
                    return
                self._send(404, b"not found", "text/plain")

            def _send(self, code: int, body: bytes, content_type: str) -> None:
                self.send_response(code)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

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


class TypographyAndThemeTests(unittest.TestCase):
    def test_inter_font_is_loaded_and_prioritized_in_both_themes(self) -> None:
        from pathlib import Path

        config_text = (Path(__file__).resolve().parents[1] / ".streamlit" / "config.toml").read_text(
            encoding="utf-8"
        )
        # Native Streamlit config.toml must declare Inter cleanly for base, dark, and light themes
        # (no trailing fallback list in the URL value, which fails Streamlit's is_url() parser).
        self.assertIn("[theme.dark]", config_text)
        self.assertIn("[theme.light]", config_text)
        self.assertEqual(
            config_text.count(
                'font = "Inter:https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap"'
            ),
            3,
        )
        self.assertNotIn("display=swap, 'Segoe UI'", config_text)

        for mode in ("dark", "light"):
            css = custom_css(mode)
            self.assertIn("fonts.googleapis.com/css2?family=Inter", css)
            self.assertIn("font-family: 'Inter', 'Segoe UI', Arial, sans-serif !important;", css)
            self.assertIn("--gdg-font-family: 'Inter', 'Segoe UI', Arial, sans-serif;", css)
            self.assertIn("--st-heading-font: 'Inter', 'Segoe UI', Arial, sans-serif;", css)
            # Material icon fonts must stay protected for Streamlit chevrons/expanders
            self.assertIn('[data-testid="stIconMaterial"]', css)
            self.assertIn("Material Symbols Rounded", css)
            # Ensure obsolete/conflicting font declarations are removed
            self.assertNotIn("'Segoe UI Variable', 'Segoe UI', Inter", css)
            self.assertNotIn("font-family: 'Cascadia Code', 'JetBrains Mono', monospace;", css)
            # Ensure nested container rule uses zero-specificity :where() and excludes mono/JSON/icons
            self.assertIn(":where(div, span):not(:where(.trace-mono, .trace-ev-excerpt, .trace-flow-state", css)
            self.assertIn('[data-testid="stJson"] *', css)
            self.assertIn('[data-testid="stCode"] *', css)

        # Ensure app.py injects ONE stylesheet cleanly via st.html() (no duplicate st.markdown tags)
        app_text = (Path(__file__).resolve().parents[1] / "frontend" / "app.py").read_text(
            encoding="utf-8"
        )
        self.assertEqual(app_text.count("custom_css("), 1)
        self.assertIn("st.html(custom_css(active_theme))", app_text)
        # Ensure health-check caching & loading spinners exist for smooth responsive UX
        self.assertIn("trace_prom_health_cache", app_text)
        self.assertIn("st.spinner(", app_text)

    def test_dark_and_light_themes_share_typography_and_motion_safely(self) -> None:
        dark_css = custom_css("dark")
        light_css = custom_css("light")
        for css in (dark_css, light_css):
            self.assertIn("-webkit-font-smoothing: antialiased;", css)
            self.assertIn("--trace-ease: cubic-bezier(0.22, 1, 0.36, 1);", css)
            self.assertIn("@keyframes traceFadeUp", css)
            self.assertIn("@keyframes traceReveal", css)
            self.assertIn("@media (prefers-reduced-motion: reduce)", css)
            self.assertIn('[data-testid="stSpinner"]', css)
            self.assertIn('[data-baseweb="tab-panel"]', css)
        # Verify Light Theme high-contrast palette is preserved
        self.assertIn("#0f172a", light_css)
        # Verify Dark Theme deep navy palette is preserved
        self.assertIn("#040916", dark_css)
        self.assertIn("#edf2fa", dark_css)

    def test_hero_masthead_does_not_repeat_level_labels(self) -> None:
        html = hero_masthead_html(
            tagline="Test tagline",
            data_source="SYNTHETIC",
            active_mode="SYNTHETIC",
            connection_label="Local Bundles",
            connection_color="#a78bfa",
            investigation_state="IDLE / READY",
            last_collected="None in session",
            theme="dark",
        )
        self.assertIn("READ-ONLY", html)
        self.assertNotIn("LEVEL 1 + LEVEL 2", html)


class PrometheusDiagnosticsTests(unittest.TestCase):
    def test_check_targets_discover_metrics_and_collect_range(self) -> None:
        stub = _DiagnosticMockPrometheus()
        self.addCleanup(stub.close)
        client = PrometheusClient(stub.url, mode="SYNTHETIC")

        self.assertTrue(client.check_connection().connected)

        targets = client.check_targets()
        self.assertTrue(targets["available"])
        self.assertEqual(targets["up_count"], 1)
        self.assertEqual(targets["down_count"], 0)

        metrics = client.discover_metrics()
        self.assertTrue(metrics["available"])
        self.assertEqual(metrics["total_metrics"], 4)
        self.assertIn("trace_demo_requests_total", metrics["present_metrics"])
        self.assertIn("trace_demo_request_duration_seconds", metrics["missing_metrics"])

        series = client.collect_range(window_minutes=15, step_seconds=15)
        self.assertIn("requests_5m", series)
        self.assertEqual(len(series["requests_5m"]), 2)
        self.assertEqual(series["requests_5m"][-1]["value"], 5.0)

    def test_connection_refused_stops_early_without_budget_exhaustion(self) -> None:
        client = PrometheusClient("http://127.0.0.1:9090", mode="LIVE")
        with patch(
            "backend.monitoring.prometheus._open_request",
            side_effect=URLError(ConnectionRefusedError("connection refused")),
        ):
            status = client.check_connection()
            self.assertFalse(status.connected)
            self.assertIn("Connection refused", status.message)

            snapshot = client.collect()
            self.assertEqual(snapshot.status, "unavailable")
            self.assertEqual(snapshot.queries_attempted, 1)
            self.assertTrue(any("refused" in w.casefold() for w in snapshot.warnings))
            self.assertFalse(any("8-second" in w for w in snapshot.warnings))

    def test_prometheus_url_and_mode_env_normalization(self) -> None:
        import os
        from frontend import app

        client = PrometheusClient("  http://127.0.0.1:9090  ", mode="LIVE")
        self.assertEqual(client.base_url, "http://127.0.0.1:9090")

        with patch.dict(os.environ, {"TRACE_PROMETHEUS_URL": "   ", "TRACE_PROMETHEUS_MODE": " synthetic "}, clear=True):
            self.assertEqual(app.prometheus_mode(), "SYNTHETIC")
            resolved = app.prometheus_client()
            self.assertEqual(resolved.base_url, "http://127.0.0.1:9090")
            self.assertEqual(resolved.mode, "SYNTHETIC")


if __name__ == "__main__":
    unittest.main()
