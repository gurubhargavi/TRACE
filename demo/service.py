"""Small instrumented data-processing demo; metrics reflect actual requests."""

import json
import os
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


_lock = threading.Lock()
_requests_total = 0
_failures_total = 0
_records_processed_total = 0
_last_duration_seconds = 0.0
_last_success = 1
_active_requests = 0
_successful_durations: deque[float] = deque(maxlen=50)


class Handler(BaseHTTPRequestHandler):
    server_version = "TRACE-Demo/1.0"

    def log_message(self, format: str, *args: object) -> None:
        print(json.dumps({"client": self.client_address[0], "message": format % args}))

    def do_GET(self) -> None:
        global _requests_total, _failures_total, _records_processed_total
        global _last_duration_seconds, _last_success, _active_requests

        route = urlsplit(self.path)
        if route.path == "/health":
            self._respond(200, "ok\n", "text/plain; charset=utf-8")
            return
        if route.path == "/metrics":
            self._metrics()
            return
        if route.path != "/work":
            self._respond(404, "not found\n", "text/plain; charset=utf-8")
            return

        parameters = parse_qs(route.query, strict_parsing=False)
        try:
            delay_ms = int(parameters.get("delay_ms", ["0"])[0])
            records = int(parameters.get("records", ["100"])[0])
        except ValueError:
            self._respond(400, "delay_ms and records must be integers\n", "text/plain; charset=utf-8")
            return
        if not 0 <= delay_ms <= 2000 or not 1 <= records <= 10000:
            self._respond(400, "delay_ms or records outside supported bounds\n", "text/plain; charset=utf-8")
            return

        should_fail = parameters.get("fail", ["false"])[0].casefold() in {"1", "true"}
        with _lock:
            _requests_total += 1
            _active_requests += 1
        started = time.perf_counter()
        try:
            if delay_ms:
                time.sleep(delay_ms / 1000)
            elapsed = time.perf_counter() - started
            with _lock:
                _last_duration_seconds = elapsed
                _last_success = 0 if should_fail else 1
                if should_fail:
                    _failures_total += 1
                else:
                    _records_processed_total += records
                    _successful_durations.append(elapsed)
            if should_fail:
                self._respond(500, "processing failed (requested demo failure)\n", "text/plain; charset=utf-8")
            else:
                self._respond(
                    200,
                    json.dumps({"status": "processed", "records": records}) + "\n",
                    "application/json",
                )
        finally:
            with _lock:
                _active_requests -= 1

    def _metrics(self) -> None:
        with _lock:
            average_duration = (
                sum(_successful_durations) / len(_successful_durations)
                if _successful_durations
                else 0.0
            )
            metrics = (
                "# HELP trace_demo_requests_total Total /work requests handled.\n"
                "# TYPE trace_demo_requests_total counter\n"
                f"trace_demo_requests_total {_requests_total}\n"
                "# HELP trace_demo_request_failures_total Failed /work requests.\n"
                "# TYPE trace_demo_request_failures_total counter\n"
                f"trace_demo_request_failures_total {_failures_total}\n"
                "# HELP trace_demo_request_duration_seconds Duration of the latest /work request.\n"
                "# TYPE trace_demo_request_duration_seconds gauge\n"
                f"trace_demo_request_duration_seconds {_last_duration_seconds:.9f}\n"
                "# HELP trace_demo_request_duration_baseline_seconds Mean duration of recent successful work.\n"
                "# TYPE trace_demo_request_duration_baseline_seconds gauge\n"
                f"trace_demo_request_duration_baseline_seconds {average_duration:.9f}\n"
                "# HELP trace_demo_pipeline_success Whether the most recent work request succeeded.\n"
                "# TYPE trace_demo_pipeline_success gauge\n"
                f"trace_demo_pipeline_success {_last_success}\n"
                "# HELP trace_demo_records_processed_total Records processed successfully.\n"
                "# TYPE trace_demo_records_processed_total counter\n"
                f"trace_demo_records_processed_total {_records_processed_total}\n"
                "# HELP trace_demo_queue_depth Current concurrent work requests.\n"
                "# TYPE trace_demo_queue_depth gauge\n"
                f"trace_demo_queue_depth {_active_requests}\n"
            )
        self._respond(200, metrics, "text/plain; version=0.0.4; charset=utf-8")

    def _respond(self, status: int, body: str, content_type: str) -> None:
        encoded = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


def main() -> None:
    host = os.environ.get("TRACE_DEMO_HOST", "0.0.0.0")
    port = int(os.environ.get("TRACE_DEMO_PORT", "8000"))
    server = ThreadingHTTPServer((host, port), Handler)
    print(f"TRACE demo metrics service listening on {host}:{port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
