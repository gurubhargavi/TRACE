"""Bounded read-only Prometheus HTTP API access and normalized evidence mapping."""

import json
import ipaddress
import math
import time
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from urllib.response import addinfourl

from pydantic import ValidationError

from backend.models import Incident
from backend.models.evidence import EvidenceRecord
from backend.models.monitoring import (
    DataMode,
    MonitoringConnectionStatus,
    MonitoringSignal,
    MonitoringSnapshot,
    monitoring_evidence_id,
)
from backend.security.redaction import redact_label, redact_text, redact_value


MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_RESULTS_PER_QUERY = 250
MAX_TOTAL_SAMPLES = 1000
MAX_COLLECTION_SECONDS = 8.0
MAX_SAMPLE_AGE_SECONDS = 120


def _freshness_guard(metric_name: str) -> str:
    age = f"time() - timestamp({metric_name})"
    return f"({age} >= 0 and {age} < {MAX_SAMPLE_AGE_SECONDS})"


_QUERIES = {
    "requests_5m": (
        "increase(trace_demo_requests_total[5m]) "
        f"and {_freshness_guard('trace_demo_requests_total')}"
    ),
    "failures_5m": (
        "increase(trace_demo_request_failures_total[5m]) "
        f"and {_freshness_guard('trace_demo_request_failures_total')}"
    ),
    "duration": (
        "trace_demo_request_duration_seconds "
        f"and {_freshness_guard('trace_demo_request_duration_seconds')}"
    ),
    "duration_baseline": (
        "trace_demo_request_duration_baseline_seconds "
        f"and {_freshness_guard('trace_demo_request_duration_baseline_seconds')}"
    ),
    "pipeline_success": (
        "trace_demo_pipeline_success "
        f"and {_freshness_guard('trace_demo_pipeline_success')}"
    ),
    "records_processed_5m": (
        "increase(trace_demo_records_processed_total[5m]) "
        f"and {_freshness_guard('trace_demo_records_processed_total')}"
    ),
    "queue_depth": (
        "trace_demo_queue_depth "
        f"and {_freshness_guard('trace_demo_queue_depth')}"
    ),
}


class PrometheusError(RuntimeError):
    """Base error for safe Prometheus read operations."""


class PrometheusUnavailableError(PrometheusError):
    """Prometheus could not be contacted or returned an unsuccessful status."""


class PrometheusResponseError(PrometheusError):
    """Prometheus returned invalid or unbounded response data."""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


def _open_request(request: Request, *, timeout: float) -> addinfourl:
    return build_opener(_NoRedirectHandler()).open(request, timeout=timeout)


class PrometheusClient:
    """GET-only client using fixed bounded queries; caller cannot provide PromQL."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:9090",
        *,
        timeout_seconds: float = 2.0,
        mode: DataMode = "LIVE",
    ) -> None:
        if not 0.1 <= timeout_seconds <= 10:
            raise ValueError("timeout_seconds must be between 0.1 and 10")
        if mode not in {"LIVE", "SYNTHETIC"}:
            raise ValueError("Prometheus collection mode must be LIVE or SYNTHETIC")
        try:
            parsed = urlsplit(base_url)
            port = parsed.port
        except ValueError:
            raise ValueError("Prometheus base_url is invalid.") from None
        hostname = parsed.hostname
        is_loopback = hostname is not None and hostname.casefold() in {
            "localhost",
            "localhost.",
        }
        if hostname is not None and not is_loopback:
            try:
                is_loopback = ipaddress.ip_address(hostname).is_loopback
            except ValueError:
                is_loopback = False
        if (
            parsed.scheme not in {"http", "https"}
            or not hostname
            or not is_loopback
            or parsed.path not in {"", "/"}
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError(
                "Prometheus base_url must be a loopback HTTP(S) origin without credentials."
            )
        if port is not None and not 1 <= port <= 65535:
            raise ValueError("Prometheus base_url port is invalid.")
        self.base_url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path.rstrip("/"), "", ""))
        self.timeout_seconds = timeout_seconds
        self.mode = mode

    @property
    def source(self) -> str:
        return redact_text(f"Prometheus {self.base_url}")

    def _get_json(
        self,
        path: str,
        *,
        params: dict[str, str] | None = None,
        timeout_seconds: float | None = None,
    ) -> object:
        url = f"{self.base_url}{path}"
        if params:
            url = f"{url}?{urlencode(params)}"
        request = Request(url, headers={"Accept": "application/json"}, method="GET")
        try:
            with _open_request(
                request,
                timeout=timeout_seconds or self.timeout_seconds,
            ) as response:
                status = response.status
                body = response.read(MAX_RESPONSE_BYTES + 1)
        except HTTPError as exc:
            raise PrometheusUnavailableError(
                f"Prometheus returned HTTP {exc.code}."
            ) from None
        except (URLError, TimeoutError, OSError) as exc:
            if isinstance(exc, URLError) and isinstance(exc.reason, TimeoutError):
                detail = "request timed out"
            elif isinstance(exc, TimeoutError):
                detail = "request timed out"
            else:
                detail = "connection failed"
            raise PrometheusUnavailableError(f"Prometheus {detail}.") from None

        if status < 200 or status >= 300:
            raise PrometheusUnavailableError(f"Prometheus returned HTTP {status}.")
        if len(body) > MAX_RESPONSE_BYTES:
            raise PrometheusResponseError("Prometheus response exceeded the 2 MiB limit.")
        try:
            return json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            raise PrometheusResponseError("Prometheus returned malformed JSON.") from None

    def check_connection(self) -> MonitoringConnectionStatus:
        try:
            with _open_request(
                Request(f"{self.base_url}/-/healthy", method="GET"),
                timeout=self.timeout_seconds,
            ) as response:
                healthy = 200 <= response.status < 300
                response.read(1024)
        except (HTTPError, URLError, TimeoutError, OSError):
            healthy = False
        return MonitoringConnectionStatus(
            mode=self.mode,
            connected=healthy,
            source=self.source,
            checked_at=_utc_now(),
            message="Prometheus health endpoint is reachable."
            if healthy
            else "Prometheus is unavailable or unhealthy.",
        )

    @staticmethod
    def _parse_vector(
        payload: object,
        *,
        query_name: str,
        collected_at: datetime,
        source: str,
        mode: DataMode,
    ) -> tuple[MonitoringSignal, ...]:
        if not isinstance(payload, dict) or payload.get("status") != "success":
            raise PrometheusResponseError("Prometheus query response did not report success.")
        data = payload.get("data")
        if not isinstance(data, dict) or data.get("resultType") != "vector":
            raise PrometheusResponseError("Prometheus query response was not an instant vector.")
        results = data.get("result")
        if not isinstance(results, list) or len(results) > MAX_RESULTS_PER_QUERY:
            raise PrometheusResponseError("Prometheus result exceeded its vector bounds.")

        signals = []
        for item in results:
            if not isinstance(item, dict):
                raise PrometheusResponseError("Prometheus vector item was invalid.")
            labels = item.get("metric")
            sample = item.get("value")
            if not isinstance(labels, dict) or len(labels) > 32:
                raise PrometheusResponseError("Prometheus metric labels were invalid.")
            if not isinstance(sample, list) or len(sample) != 2:
                raise PrometheusResponseError("Prometheus sample shape was invalid.")
            try:
                timestamp = datetime.fromtimestamp(float(sample[0]), tz=timezone.utc)
                value = float(sample[1])
            except (TypeError, ValueError, OverflowError, OSError):
                raise PrometheusResponseError("Prometheus sample contained an invalid number.") from None
            if not math.isfinite(value):
                raise PrometheusResponseError("Prometheus sample value must be finite.")
            if any(
                not isinstance(key, str)
                or not isinstance(label, str)
                or len(key) > 128
                or len(label) > 256
                for key, label in labels.items()
            ):
                raise PrometheusResponseError("Prometheus label values exceeded limits.")
            safe_labels = redact_value(labels)
            if not isinstance(safe_labels, dict) or any(
                not isinstance(key, str) or not isinstance(label, str)
                for key, label in safe_labels.items()
            ):
                raise PrometheusResponseError(
                    "Prometheus labels could not be sanitized safely."
                )
            try:
                signals.append(
                    MonitoringSignal(
                        metric_name=redact_label(query_name),
                        value=value,
                        labels=safe_labels,
                        timestamp=timestamp,
                        collected_at=collected_at,
                        source=redact_text(source),
                        mode=mode,
                    )
                )
            except ValidationError:
                raise PrometheusResponseError(
                    "Prometheus metric labels or values failed validation."
                ) from None
        return tuple(signals)

    def collect(self) -> MonitoringSnapshot:
        collected_at = _utc_now()
        deadline = time.monotonic() + MAX_COLLECTION_SECONDS
        signals: list[MonitoringSignal] = []
        warnings: list[str] = []
        queries_attempted = 0
        for metric_name, query in _QUERIES.items():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                warnings.append("Collection stopped at the 8-second total query budget.")
                break
            queries_attempted += 1
            try:
                payload = self._get_json(
                    "/api/v1/query",
                    params={"query": query},
                    timeout_seconds=min(self.timeout_seconds, remaining),
                )
                parsed = self._parse_vector(
                    payload,
                    query_name=metric_name,
                    collected_at=collected_at,
                    source=self.source,
                    mode=self.mode,
                )
            except PrometheusError as exc:
                warnings.append(f"{metric_name}: {exc}")
                continue
            if not parsed:
                warnings.append(
                    f"{metric_name}: no fresh samples returned (missing, stale, or future-dated)."
                )
            remaining_samples = MAX_TOTAL_SAMPLES - len(signals)
            if len(parsed) > remaining_samples:
                signals.extend(parsed[:remaining_samples])
                warnings.append("Collection stopped at the 1,000-sample total limit.")
                break
            signals.extend(parsed)

        if signals and warnings:
            status = "partial"
        elif signals:
            status = "connected"
        else:
            status = "unavailable"
        return MonitoringSnapshot(
            mode=self.mode,
            status=status,
            source=self.source,
            collected_at=collected_at,
            signals=tuple(signals),
            warnings=tuple(warnings),
            queries_attempted=queries_attempted,
        )


def snapshot_to_incident(snapshot: MonitoringSnapshot) -> Incident:
    """Convert actual snapshot samples to existing incident/evidence models."""
    if not isinstance(snapshot, MonitoringSnapshot):
        raise TypeError("snapshot must be a validated MonitoringSnapshot")

    by_name: dict[str, list[MonitoringSignal]] = {}
    for signal in snapshot.signals:
        by_name.setdefault(signal.metric_name, []).append(signal)

    evidence: list[EvidenceRecord] = []

    def add(
        evidence_id: str,
        signal: MonitoringSignal,
        content: dict[str, object],
    ) -> None:
        evidence.append(
            EvidenceRecord(
                evidence_id=evidence_id,
                type="metric",
                timestamp=signal.timestamp,
                content=content,
                source=signal.source,
            )
        )

    failures = by_name.get("failures_5m", [])
    for failure in failures:
        add(
            monitoring_evidence_id("failures-5m", failure.labels),
            failure,
            {
                "metric_name": "trace_demo_request_failures_total",
                "failure_count": failure.value,
                "window_seconds": 300,
                "labels": failure.labels,
            },
        )

    pipeline = by_name.get("pipeline_success", [])
    for pipeline_signal in pipeline:
        add(
            monitoring_evidence_id("pipeline-status", pipeline_signal.labels),
            pipeline_signal,
            {
                "metric_name": "trace_demo_pipeline_success",
                "completed_runs": 1 if pipeline_signal.value >= 1 else 0,
                "failed_runs": 0 if pipeline_signal.value >= 1 else 1,
                "labels": pipeline_signal.labels,
            },
        )

    durations = by_name.get("duration", [])
    baselines = by_name.get("duration_baseline", [])
    baseline_by_labels = {tuple(sorted(item.labels.items())): item for item in baselines}
    for duration in durations:
        baseline = baseline_by_labels.get(tuple(sorted(duration.labels.items())))
        content: dict[str, object] = {
            "metric_name": "trace_demo_request_duration_seconds",
            "current_duration_seconds": duration.value,
            "labels": duration.labels,
        }
        if baseline is not None:
            content["usual_duration_seconds"] = baseline.value
        add(monitoring_evidence_id("duration", duration.labels), duration, content)
    for baseline in baselines:
        if tuple(sorted(baseline.labels.items())) not in {
            tuple(sorted(duration.labels.items())) for duration in durations
        }:
            add(
                monitoring_evidence_id("duration-baseline", baseline.labels),
                baseline,
                {
                    "metric_name": "trace_demo_request_duration_baseline_seconds",
                    "usual_duration_seconds": baseline.value,
                    "labels": baseline.labels,
                },
            )

    direct_metric_names = {
        "requests_5m": ("trace_demo_requests_total", "requests_5m"),
        "records_processed_5m": ("trace_demo_records_processed_total", "records_processed_5m"),
        "queue_depth": ("trace_demo_queue_depth", "queue_depth"),
    }
    for key, (metric_name, field_name) in direct_metric_names.items():
        for signal in by_name.get(key, []):
            add(
                monitoring_evidence_id(key, signal.labels),
                signal,
                {
                    "metric_name": metric_name,
                    field_name: signal.value,
                    "labels": signal.labels,
                },
            )

    mapped_names = {
        "failures_5m",
        "pipeline_success",
        "duration",
        "duration_baseline",
        *direct_metric_names,
    }
    for index, signal in enumerate(
        (item for item in snapshot.signals if item.metric_name not in mapped_names),
        start=1,
    ):
        add(
            f"PROM-other-{index:04d}",
            signal,
            {
                "metric_name": signal.metric_name,
                "value": signal.value,
                "labels": signal.labels,
            },
        )

    if any(signal.value < 1 for signal in pipeline):
        status = "FAILED"
    elif any(signal.value > 0 for signal in failures):
        status = "DEGRADED"
    elif snapshot.status == "connected" and any(signal.value >= 1 for signal in pipeline):
        status = "HEALTHY"
    else:
        status = "MONITORED"
    incident_id = f"PROM-{int(snapshot.collected_at.timestamp())}"
    return Incident(
        incident_id=incident_id,
        source=f"{snapshot.mode}:{snapshot.source}",
        timestamp=snapshot.collected_at,
        symptom="Operational metrics collected from the configured Prometheus source.",
        pipeline="trace-demo",
        status=status,
        evidence=evidence,
    )
