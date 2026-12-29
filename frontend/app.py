"""TRACE AI Command Center — Read-Only Level 1 + Level 2 Streamlit Dashboard.

Supports full enterprise Dark & Light themes, interactive evidence-backed 3D
dependency visualization, organized monitoring charts, Level 2 remediation &
approval packages, and live error highlighting while preserving every backend
contract and safety boundary.
"""

import hashlib
import json
import os
import time
from pathlib import Path
from typing import cast

import streamlit as st
from pydantic import ValidationError

from backend.core import (
    ApprovalRecordError,
    ApprovalRecorder,
    InvestigationEngine,
    InvestigationError,
    build_recommendation_plan,
)
from backend.core.approval_package import (
    ApprovalPackageError,
    ApprovalPackageRecorder,
    build_approval_package,
    render_approval_package_markdown,
    render_investigation_report_markdown,
)
from backend.core.reporting import ReportBuildError, build_report
from backend.core.results import InvestigationResult
from backend.models import ApprovalChoice, ApprovalRecord, Incident, InvestigationReport
from backend.models.approval_package import Level2ApprovalPackage, PackageDecisionChoice
from backend.models.monitoring import DataMode, MonitoringSnapshot
from backend.models.recommendation import RecommendationPlan
from backend.monitoring import (
    PrometheusClient,
    PrometheusError,
    ReplayLoadError,
    load_replay_snapshot,
    snapshot_to_incident,
)
from backend.security.redaction import redact_text
from backend.sources import IncidentLoadError, load_incident
from backend.sources.incident_loader import DEFAULT_INCIDENTS_DIR
from backend.tools import EvidenceToolError
from frontend.components.charts import (
    extract_snapshot_metrics,
    render_confidence_chart,
    render_dependency_impact_chart,
    render_evidence_quality_chart,
    render_evidence_steps_chart,
    render_latency_vs_baseline_chart,
    render_monitoring_metric_chart,
    render_range_series_chart,
    render_severity_distribution_chart,
    render_timeline_scatter_chart,
)
from frontend.components.dependency_graph_3d import render_dependency_graph_3d
from frontend.theme import (
    badge_html,
    custom_css,
    esc,
    get_palette,
    hero_masthead_html,
    incident_flow_html,
    kpi_card_html,
    kpi_grid_html,
    level2_section_card_html,
    live_error_highlight_html,
    normalize_theme,
    prometheus_query_grid_html,
    requirement_chip_list_html,
    safety_gate_banner_html,
    severity_badge_html,
    severity_color,
    status_color,
)


INCIDENTS_DIR = DEFAULT_INCIDENTS_DIR
PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_REPLAY_PATH = PROJECT_ROOT / "data" / "replay_snapshot.json"
_APPROVAL_CHOICES: tuple[ApprovalChoice, ...] = ("approved", "rejected", "deferred")
_SELECT_PROMPT = "Select a synthetic incident..."
_MAX_SESSION_SNAPSHOTS = 60


class DashboardError(ValueError):
    """A safe error raised when the dashboard cannot complete a requested action."""


def list_incident_bundles() -> tuple[str, ...]:
    """Return local JSON bundle names without reading or modifying their contents."""
    try:
        return tuple(sorted(path.name for path in INCIDENTS_DIR.glob("*.json") if path.is_file()))
    except OSError:
        raise DashboardError("Synthetic incident bundles are currently unavailable.") from None


def load_selected_incident(filename: str) -> Incident:
    """Load a selected bundle through TRACE's confined, validated incident loader."""
    if not isinstance(filename, str) or filename not in list_incident_bundles():
        raise DashboardError("Choose an available synthetic incident bundle.")
    if Path(filename).name != filename or Path(filename).suffix.casefold() != ".json":
        raise DashboardError("Choose an available synthetic incident bundle.")
    return load_incident(filename, incidents_dir=INCIDENTS_DIR)


def investigate_bundle(
    filename: str,
) -> tuple[Incident, InvestigationResult, RecommendationPlan]:
    """Run the existing bounded engine and recommendation builder for one bundle."""
    incident = load_selected_incident(filename)
    investigation = InvestigationEngine().investigate(incident)
    recommendation_plan = build_recommendation_plan(investigation)
    return incident, investigation, recommendation_plan


def investigate_snapshot(
    snapshot: MonitoringSnapshot,
) -> tuple[Incident, InvestigationResult, RecommendationPlan]:
    """Investigate only validated monitoring samples and retain their provenance."""
    if snapshot.status == "unavailable" or not snapshot.signals:
        raise DashboardError("Monitoring source returned no usable metric samples.")
    incident = snapshot_to_incident(snapshot)
    investigation = InvestigationEngine().investigate(
        incident,
        monitoring_snapshot=snapshot,
    )
    return incident, investigation, build_recommendation_plan(investigation)


def prometheus_mode() -> DataMode:
    raw_mode = os.environ.get("TRACE_PROMETHEUS_MODE")
    mode_value = "LIVE" if (raw_mode is None or not raw_mode.strip()) else raw_mode.strip().upper()
    if mode_value not in {"LIVE", "SYNTHETIC"}:
        raise DashboardError(
            "TRACE_PROMETHEUS_MODE must be LIVE or SYNTHETIC; "
            "remove it to use the default LIVE mode."
        )
    return cast(DataMode, mode_value)


def replay_snapshot_path() -> Path:
    """Resolve the configured replay file, defaulting to the bundled snapshot."""
    configured_path = os.environ.get("TRACE_REPLAY_FILE")
    try:
        if configured_path is None or not configured_path.strip():
            path = DEFAULT_REPLAY_PATH
        else:
            path = Path(configured_path).expanduser()
            if not path.is_absolute():
                path = PROJECT_ROOT / path
        return path.resolve(strict=False)
    except (OSError, RuntimeError, TypeError, ValueError):
        raise DashboardError("Replay snapshot path is invalid.") from None


def prometheus_client() -> PrometheusClient:
    """Create the configured read-only local Prometheus client."""
    configured_url = (os.environ.get("TRACE_PROMETHEUS_URL") or "").strip() or "http://127.0.0.1:9090"
    return PrometheusClient(
        configured_url,
        mode=prometheus_mode(),
    )


def approvals_for_plan(
    recorder: ApprovalRecorder,
    plan: RecommendationPlan,
) -> tuple[ApprovalRecord, ...]:
    """Select only this plan's recorded decisions for display and report export."""
    recommendation_ids = {item.recommendation_id for item in plan.recommendations}
    return tuple(
        record
        for record in recorder.records
        if record.incident_id == plan.incident_id
        and record.recommendation_id in recommendation_ids
    )


def record_decision_once(
    *,
    recorder: ApprovalRecorder,
    plan: RecommendationPlan,
    recommendation_id: str,
    decision: str,
    reviewer_id: str,
) -> ApprovalRecord:
    """Record one valid decision per recommendation in this dashboard session."""
    if decision not in _APPROVAL_CHOICES:
        raise ApprovalRecordError("Select approved, rejected, or deferred.")
    if any(
        record.incident_id == plan.incident_id
        and record.recommendation_id == recommendation_id
        for record in recorder.records
    ):
        raise ApprovalRecordError("A decision has already been recorded for this recommendation.")
    return recorder.record_decision(
        plan=plan,
        recommendation_id=recommendation_id,
        decision=cast(ApprovalChoice, decision),
        reviewer_id=reviewer_id,
    )


def build_report_export(
    investigation: InvestigationResult,
    approval_records: tuple[ApprovalRecord, ...],
) -> tuple[InvestigationReport, str]:
    """Build and serialize the validated, redacted Stage 7 report for download."""
    report = build_report(investigation, approval_records=approval_records)
    return report, report.model_dump_json(indent=2)


def _initialize_session_state() -> None:
    if "trace_approval_recorder" not in st.session_state:
        st.session_state.trace_approval_recorder = ApprovalRecorder()
    if "trace_package_recorder" not in st.session_state:
        st.session_state.trace_package_recorder = ApprovalPackageRecorder()
    if "trace_selected_bundle" not in st.session_state:
        st.session_state.trace_selected_bundle = None
    if "trace_monitoring_history" not in st.session_state:
        st.session_state.trace_monitoring_history = []
    if "trace_severity_history" not in st.session_state:
        st.session_state.trace_severity_history = []


def _clear_investigation_state(*, clear_monitoring_snapshot: bool = True) -> None:
    keys = [
        "trace_incident",
        "trace_investigation",
        "trace_plan",
        "trace_error",
        "trace_elapsed_ms",
    ]
    if clear_monitoring_snapshot:
        keys.extend(
            (
                "trace_monitoring_snapshot",
                "trace_prom_targets",
                "trace_prom_metrics",
                "trace_prom_range",
                "trace_prom_health_cache",
            )
        )
    for key in keys:
        st.session_state.pop(key, None)


_FIXED_PROMETHEUS_QUERIES: tuple[tuple[str, str], ...] = (
    ("requests_5m", "increase(trace_demo_requests_total[5m])"),
    ("failures_5m", "increase(trace_demo_request_failures_total[5m])"),
    ("duration", "trace_demo_request_duration_seconds"),
    ("duration_baseline", "trace_demo_request_duration_baseline_seconds"),
    ("pipeline_success", "trace_demo_pipeline_success"),
    ("records_processed_5m", "increase(trace_demo_records_processed_total[5m])"),
    ("queue_depth", "trace_demo_queue_depth"),
)


def _prometheus_query_rows(snapshot: MonitoringSnapshot) -> list[tuple[str, str, str, str]]:
    """Build honest per-query status rows directly from collected snapshot signals."""
    by_name: dict[str, list[float]] = {}
    for sig in snapshot.signals:
        by_name.setdefault(sig.metric_name, []).append(float(sig.value))
    rows: list[tuple[str, str, str, str]] = []
    for name, query_desc in _FIXED_PROMETHEUS_QUERIES:
        vals = by_name.get(name)
        if not vals:
            rows.append((name, "MISSING / STALE", "N/A", f"{query_desc} · no fresh sample"))
        else:
            agg = vals[0] if len(vals) == 1 else sum(vals)
            if abs(agg) < 1e-9:
                rows.append((name, "ZERO OBSERVED", "0", f"{query_desc} · {len(vals)} sample(s)"))
            else:
                rows.append(
                    (
                        name,
                        "RETRIEVED",
                        _format_num(agg, decimals=4 if name.startswith("duration") else 2),
                        f"{query_desc} · {len(vals)} sample(s)",
                    )
                )
    return rows


def _list_replay_candidates(default_path: Path) -> list[Path]:
    """Return safe, existing replay snapshot candidates (default first)."""
    candidates: list[Path] = []
    seen: set[Path] = set()
    for path in (default_path,):
        resolved = path.resolve(strict=False)
        if resolved.is_file() and resolved not in seen:
            seen.add(resolved)
            candidates.append(resolved)
    # Include any captured replay files under data/ or outputs/ when no explicit env override is active
    if not (os.environ.get("TRACE_REPLAY_FILE") or "").strip():
        for folder in (PROJECT_ROOT / "data", PROJECT_ROOT / "outputs"):
            if not folder.is_dir():
                continue
            for item in sorted(folder.glob("*.json")):
                if item.name.casefold().endswith("replay.json") or "replay" in item.name.casefold() or "capture" in item.name.casefold():
                    resolved = item.resolve(strict=False)
                    if resolved not in seen and item.is_file():
                        seen.add(resolved)
                        candidates.append(resolved)
    return candidates


def _render_prometheus_demo_guide() -> None:
    with st.expander("Reproducible Prometheus Live Traffic & Demo Commands (PowerShell)", expanded=False):
        st.caption(
            "Run these commands in a separate Windows PowerShell window to start the local "
            "Docker Compose demo stack, verify health and targets, generate real traffic & failures, "
            "and collect metrics in TRACE."
        )
        st.code(
            "# 1. Start demo-service + Prometheus on loopback\n"
            "docker compose up --build -d\n\n"
            "# 2. Verify Prometheus health and scrape targets\n"
            "Invoke-WebRequest http://127.0.0.1:9090/-/healthy\n"
            "Invoke-WebRequest http://127.0.0.1:9090/api/v1/targets\n\n"
            "# 3. Generate normal traffic + an intentional demo failure + slow request\n"
            'Invoke-WebRequest "http://127.0.0.1:8000/work?records=125"\n'
            'Invoke-WebRequest "http://127.0.0.1:8000/work?records=50&delay_ms=250"\n'
            'try { Invoke-WebRequest "http://127.0.0.1:8000/work?fail=1" } catch { $_.Exception.Response.StatusCode }\n'
            "Start-Sleep -Seconds 12\n\n"
            "# 4. Label demo telemetry honestly as SYNTHETIC (or LIVE for real telemetry)\n"
            '$env:TRACE_PROMETHEUS_URL = "http://127.0.0.1:9090"\n'
            '$env:TRACE_PROMETHEUS_MODE = "SYNTHETIC"\n\n'
            "# 5. Optional: capture offline REPLAY snapshot from LIVE telemetry\n"
            '# .\\.venv\\Scripts\\python.exe -m backend.cli capture-replay --output live-capture.json\n\n'
            "# 6. Stop the local stack when finished\n"
            "# docker compose down",
            language="powershell",
        )


def _render_prometheus_diagnostics(
    *,
    connection_ok: bool | None,
    targets: dict[str, object] | None,
    metrics_info: dict[str, object] | None,
    snapshot: MonitoringSnapshot | None,
    has_investigation: bool,
    theme: str,
) -> None:
    """Display the 5 distinct Prometheus health/readiness states honestly."""
    palette = get_palette(theme)
    endpoint_val = "REACHABLE" if connection_ok is True else "UNAVAILABLE" if connection_ok is False else "NOT CHECKED"
    endpoint_acc = palette["emerald"] if connection_ok is True else palette["crimson"] if connection_ok is False else palette["slate"]

    if targets is None:
        target_val, target_sub, target_acc = "NOT CHECKED", "Run collection or diagnostics", palette["slate"]
    elif not targets.get("available"):
        target_val, target_sub, target_acc = "UNAVAILABLE", str(targets.get("message", ""))[:60], palette["crimson"]
    else:
        up_c = int(targets.get("up_count", 0))
        dn_c = int(targets.get("down_count", 0))
        target_val = f"{up_c} UP / {dn_c} DOWN"
        target_sub = str(targets.get("message", ""))[:68]
        target_acc = palette["emerald"] if (up_c > 0 and dn_c == 0) else palette["amber"] if up_c > 0 else palette["crimson"]

    if metrics_info is None:
        met_val, met_sub, met_acc = "NOT CHECKED", "Uses /api/v1/label/__name__/values", palette["slate"]
    elif not metrics_info.get("available"):
        met_val, met_sub, met_acc = "UNAVAILABLE", str(metrics_info.get("message", ""))[:60], palette["crimson"]
    else:
        present = list(metrics_info.get("present_metrics", []))
        missing = list(metrics_info.get("missing_metrics", []))
        total = int(metrics_info.get("total_metrics", 0))
        met_val = f"{len(present)}/{len(present) + len(missing)} PRESENT"
        met_sub = f"{total} total metric name(s) discovered"
        met_acc = palette["emerald"] if (present and not missing) else palette["amber"] if present else palette["crimson"]

    if snapshot is None:
        coll_val, coll_sub, coll_acc = "PENDING", "Click Collect & Investigate", palette["slate"]
    else:
        coll_val = snapshot.status.upper()
        coll_sub = f"{len(snapshot.signals)} signal(s) · {snapshot.queries_attempted} queries"
        coll_acc = status_color(snapshot.status, theme)

    if has_investigation:
        ready_val, ready_sub, ready_acc = "READY / COMPLETE", "Evidence-grounded result active", palette["emerald"]
    elif snapshot is not None and snapshot.signals:
        ready_val, ready_sub, ready_acc = "READY", "Usable metric signals available", palette["cyan"]
    else:
        ready_val, ready_sub, ready_acc = "NOT READY", "No usable metric signals yet", palette["amber"]

    st.markdown('<div class="trace-section-title">Prometheus 5-Stage Connectivity &amp; Readiness Diagnostics</div>', unsafe_allow_html=True)
    st.markdown(
        kpi_grid_html(
            [
                kpi_card_html("1. Endpoint Health", endpoint_val, "/-/healthy check only", accent=endpoint_acc),
                kpi_card_html("2. Scrape Targets", target_val, target_sub, accent=target_acc),
                kpi_card_html("3. Metric Discovery", met_val, met_sub, accent=met_acc),
                kpi_card_html("4. Collection Status", coll_val, coll_sub, accent=coll_acc),
            ],
            columns=4,
        ),
        unsafe_allow_html=True,
    )
    st.markdown(
        kpi_grid_html(
            [
                kpi_card_html("5. Investigation Readiness", ready_val, ready_sub, accent=ready_acc),
            ],
            columns=2,
        ),
        unsafe_allow_html=True,
    )
    if targets is not None and targets.get("targets"):
        with st.expander("Inspect Active Scrape Targets (/api/v1/targets)", expanded=False):
            st.dataframe(targets["targets"], width="stretch", hide_index=True)
    if metrics_info is not None and metrics_info.get("available"):
        missing_list = list(metrics_info.get("missing_metrics", []))
        if missing_list:
            st.warning("Missing expected TRACE metrics on endpoint: " + ", ".join(missing_list))


def _record_monitoring_snapshot(snapshot: MonitoringSnapshot) -> None:
    history: list[MonitoringSnapshot] = list(st.session_state.get("trace_monitoring_history", []))
    if not history or history[-1].collected_at != snapshot.collected_at or history[-1].source != snapshot.source:
        history.append(snapshot)
    st.session_state.trace_monitoring_history = history[-_MAX_SESSION_SNAPSHOTS:]


def _record_severity_history(investigation: InvestigationResult) -> None:
    if investigation.severity is None:
        return
    history: list[dict[str, str]] = list(st.session_state.get("trace_severity_history", []))
    entry_key = f"{investigation.data_mode}|{investigation.incident_id}"
    if not any(item.get("key") == entry_key for item in history):
        history.append({"key": entry_key, "level": investigation.severity.level})
    st.session_state.trace_severity_history = history[-100:]


def _selection_identity(data_source: str, active_mode: str) -> str:
    configured_source = (
        ((os.environ.get("TRACE_PROMETHEUS_URL") or "").strip() or "http://127.0.0.1:9090")
        if data_source == "PROMETHEUS"
        else os.environ.get("TRACE_REPLAY_FILE", "")
        if data_source == "REPLAY"
        else ""
    )
    if data_source == "REPLAY" and not configured_source:
        configured_source = str(DEFAULT_REPLAY_PATH)
    identity = f"{data_source}\0{active_mode}\0{configured_source}"
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


def _format_num(value: float | None, *, suffix: str = "", decimals: int = 2) -> str:
    if value is None:
        return "N/A"
    if abs(value - round(value)) < 1e-6 and decimals > 0 and suffix not in {"s", "ms"}:
        return f"{int(round(value)):,}{suffix}"
    return f"{value:,.{decimals}f}{suffix}"


def _derive_live_error_context(investigation: InvestigationResult) -> dict[str, object]:
    """Derive live error visualization strictly from backend investigation results."""
    det = investigation.detection
    det_status = det.status if det is not None else "unknown"
    if det_status == "normal":
        health_state = "HEALTHY"
    elif det_status == "confirmed_incident":
        health_state = "FAILING"
    elif det_status in {"potential_incident", "anomaly"}:
        health_state = "DEGRADED"
    else:
        health_state = "UNKNOWN"

    causal = investigation.causal_analysis
    component = "Not specified in source"
    if causal is not None and causal.affected_components:
        reported = next(
            (c.component for c in causal.affected_components if c.role == "reported_incident_component"),
            None,
        )
        component = redact_text(reported or causal.affected_components[0].component)

    severity_level = investigation.severity.level if investigation.severity else "UNASSESSED"
    primary_sig = det.signals[0] if (det is not None and det.signals) else None

    if primary_sig is not None:
        ref_part = f" (ref: {primary_sig.reference_value})" if primary_sig.reference_value else ""
        metric_detail = redact_text(f"{primary_sig.metric_or_marker}: {primary_sig.observed_value}{ref_part}")
        signal_summary = redact_text(primary_sig.explanation)
    else:
        metric_detail = "No abnormal metric or log marker reported"
        signal_summary = redact_text(
            det.explanation if det is not None else investigation.diagnosis.summary
        )

    # Resolve original observation timestamp strictly from returned evidence or collection time
    ev_timestamps: dict[str, str] = {}
    for tr in investigation.tool_results:
        for ref in tr.evidence:
            if ref.timestamp is not None:
                ev_timestamps[ref.evidence_id] = ref.timestamp.isoformat()

    observed_ts = "Missing"
    ev_ids: list[str] = []
    if det is not None and det.signals:
        ev_ids = list(dict.fromkeys(sig.evidence_id for sig in det.signals))
        dated = [ev_timestamps[eid] for eid in ev_ids if eid in ev_timestamps]
        if dated:
            observed_ts = min(dated)
    elif ev_timestamps:
        observed_ts = min(ev_timestamps.values())
        ev_ids = sorted(ev_timestamps.keys())
    if observed_ts == "Missing" and investigation.monitoring_snapshot is not None:
        observed_ts = investigation.monitoring_snapshot.collected_at.isoformat()

    plan = investigation.investigation_plan
    inv_status = (
        f"{investigation.diagnosis.status} · {plan.stop_reason}"
        if plan is not None
        else investigation.diagnosis.status
    )
    return {
        "component": component,
        "health_state": health_state,
        "severity_level": severity_level,
        "signal_summary": signal_summary,
        "metric_detail": metric_detail,
        "observed_timestamp": observed_ts,
        "evidence_ids": [redact_text(eid) for eid in ev_ids],
        "investigation_status": inv_status,
    }


def _render_live_error_panel(investigation: InvestigationResult, *, theme: str) -> None:
    ctx = _derive_live_error_context(investigation)
    st.markdown(
        live_error_highlight_html(
            component=str(ctx["component"]),
            health_state=str(ctx["health_state"]),
            severity_level=str(ctx["severity_level"]),
            signal_summary=str(ctx["signal_summary"]),
            metric_detail=str(ctx["metric_detail"]),
            observed_timestamp=str(ctx["observed_timestamp"]),
            evidence_ids=cast(list[str], ctx["evidence_ids"]),
            investigation_status=str(ctx["investigation_status"]),
            theme=theme,
        ),
        unsafe_allow_html=True,
    )


def _render_monitoring_snapshot(snapshot: MonitoringSnapshot, *, theme: str) -> None:
    palette = get_palette(theme)
    st.subheader("Monitoring collection")
    st.markdown(f"**Source status:** {snapshot.mode} · {snapshot.status.upper()}")
    metrics = extract_snapshot_metrics(snapshot)
    req = metrics["requests_5m"]
    fail = metrics["failures_5m"]
    fail_rate = (fail / req * 100.0) if (req is not None and req > 0 and fail is not None) else None

    cards = [
        kpi_card_html(
            "Collection Status",
            snapshot.status.upper(),
            f"{snapshot.mode} · {len(snapshot.signals)} signal(s) · {snapshot.queries_attempted} queries",
            accent=status_color(snapshot.status, theme),
        ),
        kpi_card_html(
            "Requests (5m)",
            _format_num(req),
            "increase(trace_demo_requests_total[5m])" if req is not None else "Missing or stale sample",
            accent=palette["cyan"],
        ),
        kpi_card_html(
            "Failures (5m)",
            _format_num(fail),
            f"Rate: {fail_rate:.2f}%" if fail_rate is not None else "Rate N/A (zero/missing requests)",
            accent=palette["crimson"] if (fail is not None and fail > 0) else palette["emerald"],
        ),
        kpi_card_html(
            "Queue Depth",
            _format_num(metrics["queue_depth"]),
            "Active concurrent work requests" if metrics["queue_depth"] is not None else "Missing or stale sample",
            accent=palette["amber"] if (metrics["queue_depth"] is not None and metrics["queue_depth"] > 0) else palette["blue"],
        ),
    ]
    st.markdown(kpi_grid_html(cards, columns=4), unsafe_allow_html=True)

    st.caption(
        f"Collection status: {snapshot.status} · Data mode: {snapshot.mode} · "
        f"Source: {redact_text(snapshot.source)} · "
        f"Collected at: {snapshot.collected_at.isoformat()} · "
        f"Queries attempted (recorded): {snapshot.queries_attempted} · "
        f"Signals received: {len(snapshot.signals)} · "
        f"Warnings: {len(snapshot.warnings)}"
    )
    for warning in snapshot.warnings:
        st.warning(redact_text(warning))
    st.markdown('<div class="trace-section-title">Per-Query Prometheus Status (7 Fixed Read-Only Queries)</div>', unsafe_allow_html=True)
    st.markdown(
        prometheus_query_grid_html(_prometheus_query_rows(snapshot), theme=theme),
        unsafe_allow_html=True,
    )
    if snapshot.signals:
        st.dataframe(
            [
                {
                    "Metric": redact_text(signal.metric_name),
                    "Value": signal.value,
                    "Sample time": signal.timestamp.isoformat(),
                    "Collected at": signal.collected_at.isoformat(),
                    "Labels": signal.labels,
                }
                for signal in snapshot.signals
            ],
            width="stretch",
            hide_index=True,
        )
    else:
        st.info("No metric samples were returned; no monitoring investigation was run.")


def _render_incident_summary(incident: Incident, *, theme: str) -> None:
    palette = get_palette(theme)
    st.subheader("Selected synthetic incident")
    badge_accent = (
        palette["crimson"]
        if incident.status.upper() in {"FAILED", "CRITICAL"}
        else palette["emerald"]
        if incident.status.upper() == "HEALTHY"
        else palette["amber"]
    )
    st.markdown(
        kpi_grid_html(
            [
                kpi_card_html(
                    "Incident ID",
                    redact_text(incident.incident_id),
                    f"Source: {redact_text(incident.source)}",
                    accent=palette["violet"],
                ),
                kpi_card_html(
                    "Reported Status",
                    redact_text(incident.status),
                    f"Pipeline: {redact_text(incident.pipeline) if incident.pipeline else 'Not provided'}",
                    accent=badge_accent,
                ),
                kpi_card_html(
                    "Timestamp",
                    incident.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC"),
                    f"{len(incident.evidence)} raw evidence record(s) in bundle",
                    accent=palette["blue"],
                ),
            ],
            columns=3,
        ),
        unsafe_allow_html=True,
    )
    st.text(f"Incident ID: {redact_text(incident.incident_id)}")
    st.text(f"Source: {redact_text(incident.source)}")
    st.text(f"Timestamp: {incident.timestamp.isoformat()}")
    st.text(f"Status: {redact_text(incident.status)}")
    st.text(f"Pipeline: {redact_text(incident.pipeline) if incident.pipeline else 'Not provided'}")
    st.text(f"Symptom: {redact_text(incident.symptom)}")
    st.caption("Incident metadata is untrusted input. Evidence files are opened read-only.")


def _render_live_monitoring_tab(
    *,
    data_source: str,
    active_mode: str,
    snapshot: MonitoringSnapshot | None,
    history: list[MonitoringSnapshot],
    connection_ok: bool | None,
    theme: str,
) -> None:
    palette = get_palette(theme)
    st.header("Live Monitoring & Telemetry Center")
    if data_source == "SYNTHETIC":
        st.info(
            "SYNTHETIC incident-bundle mode is active. Live Prometheus time-series metrics are "
            "not collected in this mode; switch to **PROMETHEUS** or **REPLAY** to inspect telemetry."
        )
        return

    if data_source == "PROMETHEUS" and active_mode != "INVALID":
        poll_col1, poll_col2 = st.columns([2, 3])
        with poll_col1:
            auto_poll = st.toggle(
                "Safe controlled polling (Prometheus GET-only)",
                value=False,
                key="trace_auto_poll",
                help="Off by default. When enabled, periodically runs the fixed read-only Prometheus collection.",
            )
        with poll_col2:
            poll_interval = st.selectbox(
                "Polling interval (seconds)",
                options=(15, 30, 60),
                index=1,
                key="trace_poll_interval",
                disabled=not auto_poll,
            )
        if auto_poll:
            @st.fragment(run_every=f"{poll_interval}s")
            def _live_poll_panel() -> None:
                try:
                    polled = prometheus_client().collect()
                except (DashboardError, PrometheusError, ValueError) as exc:
                    st.error(f"Live poll failed safely: {exc}")
                    return
                _record_monitoring_snapshot(polled)
                st.session_state.trace_monitoring_snapshot = polled
                if polled.status == "unavailable":
                    st.warning("Prometheus returned no usable samples on this poll cycle.")
                else:
                    st.caption(
                        f"Latest poll at {polled.collected_at.isoformat()} · "
                        f"status={polled.status.upper()} · {len(polled.signals)} signal(s)"
                    )
            _live_poll_panel()

    if snapshot is None:
        st.info(
            "No monitoring snapshot has been collected yet in this session. "
            "Use the collection button in **Command Center** to fetch real metrics."
        )
        return

    active_history = history if history else [snapshot]
    metrics = extract_snapshot_metrics(snapshot)
    req = metrics["requests_5m"]
    fail = metrics["failures_5m"]
    fail_rate = (fail / req * 100.0) if (req is not None and req > 0 and fail is not None) else None
    dur = metrics["duration"]
    base = metrics["duration_baseline"]
    pipe = metrics["pipeline_success"]
    avail_text = (
        "AVAILABLE"
        if snapshot.status == "connected"
        else "PARTIAL"
        if snapshot.status == "partial"
        else "UNAVAILABLE"
    )
    if data_source == "PROMETHEUS" and connection_ok is False:
        avail_text = "UNREACHABLE"

    st.markdown(
        kpi_grid_html(
            [
                kpi_card_html(
                    "Request Volume (5m)",
                    _format_num(req),
                    "Window: last 5 min" if req is not None else "Missing or stale",
                    accent=palette["cyan"],
                ),
                kpi_card_html(
                    "Failures / Failure Rate",
                    _format_num(fail),
                    f"Failure rate: {fail_rate:.2f}%" if fail_rate is not None else "Rate N/A (0 or missing requests)",
                    accent=palette["crimson"] if (fail is not None and fail > 0) else palette["emerald"],
                ),
                kpi_card_html(
                    "Duration vs Baseline",
                    f"{dur * 1000:.2f} ms" if dur is not None else "N/A",
                    f"Baseline: {base * 1000:.2f} ms" if base is not None else "Baseline unavailable",
                    accent=palette["violet"],
                ),
                kpi_card_html(
                    "Pipeline Success",
                    "PASS (1)" if (pipe is not None and pipe >= 1) else "FAIL (0)" if pipe is not None else "N/A",
                    "Latest trace_demo_pipeline_success",
                    accent=palette["emerald"] if (pipe is not None and pipe >= 1) else palette["crimson"] if pipe is not None else palette["slate"],
                ),
            ],
            columns=4,
        ),
        unsafe_allow_html=True,
    )
    st.markdown(
        kpi_grid_html(
            [
                kpi_card_html(
                    "Queue Depth",
                    _format_num(metrics["queue_depth"]),
                    "Active concurrent work requests",
                    accent=palette["blue"],
                ),
                kpi_card_html(
                    "Records Processed (5m)",
                    _format_num(metrics["records_processed_5m"]),
                    "Successful processed records",
                    accent=palette["emerald"],
                ),
                kpi_card_html(
                    "Monitoring Availability",
                    avail_text,
                    f"{snapshot.mode} · {len(active_history)} snapshot(s) in session",
                    accent=status_color(snapshot.status, theme),
                ),
            ],
            columns=3,
        ),
        unsafe_allow_html=True,
    )

    if len(active_history) == 1:
        st.caption(
            "1 real snapshot collected in this session. Prometheus instant-vector GET queries "
            "(`/api/v1/query`) show exact observed values honestly. Re-collect, enable controlled "
            "polling, or inspect 15-minute range series below — no history is fabricated."
        )

    range_series: dict[str, list[dict[str, object]]] = st.session_state.get("trace_prom_range") or {}
    if data_source == "PROMETHEUS" and range_series:
        st.markdown('<div class="trace-section-title">Prometheus 15-Minute Range Series (/api/v1/query_range)</div>', unsafe_allow_html=True)
        rg1, rg2 = st.columns(2, gap="medium")
        with rg1:
            render_range_series_chart(
                range_series.get("requests_5m", []),
                "Request Volume (15m Range)",
                "Requests (5m window)",
                palette["cyan"],
                subtitle="increase(trace_demo_requests_total[5m])",
                theme=theme,
            )
        with rg2:
            render_range_series_chart(
                range_series.get("failures_5m", []),
                "Failure Count (15m Range)",
                "Failures (5m window)",
                palette["crimson"],
                subtitle="increase(trace_demo_request_failures_total[5m])",
                theme=theme,
            )
        rg3, rg4 = st.columns(2, gap="medium")
        with rg3:
            render_range_series_chart(
                range_series.get("duration", []),
                "Request Duration (15m Range)",
                "Milliseconds (ms)",
                palette["violet"],
                subtitle="trace_demo_request_duration_seconds",
                scale_factor=1000.0,
                theme=theme,
            )
        with rg4:
            render_range_series_chart(
                range_series.get("queue_depth", []),
                "Queue Depth (15m Range)",
                "Active Requests",
                palette["amber"],
                subtitle="trace_demo_queue_depth",
                theme=theme,
            )

    # Consistent 3-row x 2-column monitoring chart grid
    st.markdown('<div class="trace-section-title">Row 1 · Traffic &amp; Reliability</div>', unsafe_allow_html=True)
    r1c1, r1c2 = st.columns(2, gap="medium")
    with r1c1:
        render_monitoring_metric_chart(
            active_history,
            "requests_5m",
            "Request Volume (5m)",
            "Requests",
            palette["cyan"],
            subtitle="increase(trace_demo_requests_total[5m])",
            unit="req",
            theme=theme,
        )
    with r1c2:
        render_monitoring_metric_chart(
            active_history,
            "failures_5m",
            "Failure Count (5m)",
            "Failures",
            palette["crimson"],
            subtitle=(
                f"Rate: {fail_rate:.2f}%"
                if fail_rate is not None
                else "increase(trace_demo_request_failures_total[5m])"
            ),
            unit="err",
            theme=theme,
        )

    st.markdown('<div class="trace-section-title">Row 2 · Latency &amp; Saturation</div>', unsafe_allow_html=True)
    r2c1, r2c2 = st.columns(2, gap="medium")
    with r2c1:
        render_latency_vs_baseline_chart(active_history, theme=theme)
    with r2c2:
        render_monitoring_metric_chart(
            active_history,
            "queue_depth",
            "Queue Depth",
            "Active Requests",
            palette["amber"],
            subtitle="trace_demo_queue_depth",
            unit="in-flight",
            theme=theme,
        )

    st.markdown('<div class="trace-section-title">Row 3 · Pipeline Health &amp; Throughput</div>', unsafe_allow_html=True)
    r3c1, r3c2 = st.columns(2, gap="medium")
    with r3c1:
        render_monitoring_metric_chart(
            active_history,
            "pipeline_success",
            "Pipeline Success",
            "Status (0/1)",
            palette["emerald"],
            subtitle="trace_demo_pipeline_success (1 = PASS, 0 = FAIL)",
            discrete_binary=True,
            theme=theme,
        )
    with r3c2:
        render_monitoring_metric_chart(
            active_history,
            "records_processed_5m",
            "Records Processed (5m)",
            "Records",
            palette["indigo"],
            subtitle="increase(trace_demo_records_processed_total[5m])",
            unit="records",
            theme=theme,
        )


def _render_investigation_workspace(report: InvestigationReport, *, theme: str) -> None:
    palette = get_palette(theme)
    investigation = report.investigation
    classification = investigation.classification
    diagnosis = investigation.diagnosis

    st.subheader("Investigation results")

    sev_level = investigation.severity.level if investigation.severity else "UNASSESSED"
    det_status = investigation.detection.status if investigation.detection else "unknown"
    rc_conf = investigation.root_cause_confidence
    ev_qual = investigation.evidence_quality
    plan = investigation.investigation_plan

    st.markdown(
        kpi_grid_html(
            [
                kpi_card_html(
                    "Detection",
                    det_status.replace("_", " ").upper(),
                    f"Data mode: {report.data_mode}",
                    accent=status_color(det_status, theme),
                ),
                kpi_card_html(
                    "Classification",
                    classification.category,
                    f"State: {classification.state}",
                    accent=status_color(classification.state, theme),
                ),
                kpi_card_html(
                    "Severity",
                    sev_level,
                    (
                        f"Heuristic score: {investigation.severity.score:.0f}/100"
                        if investigation.severity
                        else "Not assessed"
                    ),
                    accent=severity_color(sev_level, theme),
                ),
                kpi_card_html(
                    "Evidence Quality",
                    ev_qual.overall_level.upper() if ev_qual else "N/A",
                    (
                        f"Heuristic: {ev_qual.overall_score:.0f}/100 · "
                        f"{plan.evidence_record_count if plan else 0} record(s)"
                        if ev_qual
                        else "Not assessed"
                    ),
                    accent=status_color(ev_qual.overall_level if ev_qual else None, theme),
                ),
            ],
            columns=4,
        ),
        unsafe_allow_html=True,
    )

    st.markdown('<div class="trace-section-title">Live Incident Highlight</div>', unsafe_allow_html=True)
    _render_live_error_panel(investigation, theme=theme)

    st.markdown(
        f"**Data mode:** {report.data_mode} · "
        f"**Source:** {redact_text(report.monitoring_source)}"
    )
    if report.collection_timestamp is not None:
        st.write(
            "**Collection timestamp:** " + report.collection_timestamp.isoformat()
        )
    st.caption(
        f"Investigation ID: {report.investigation_id} · "
        f"Report schema {report.report_version} · {report.validation_status}"
    )
    st.markdown(f"**Classification:** `{classification.category}`")
    st.write(f"**Classification state:** {classification.state}")
    st.write(f"**Diagnosis status:** {diagnosis.status}")
    st.write(f"**Summary:** {diagnosis.summary}")

    if investigation.detection is not None:
        detection = investigation.detection
        st.markdown("#### Detection assessment")
        st.write(f"**Detection:** {detection.status}")
        st.write(f"**Detection explanation:** {detection.explanation}")
        if detection.reasons:
            st.write("**Detection reasons:** " + " ".join(detection.reasons))
        if detection.missing_evidence:
            st.write("**Missing evidence:** " + " ".join(detection.missing_evidence))

    if investigation.severity is not None:
        severity = investigation.severity
        st.write(f"**Severity:** {severity.level} (heuristic score {severity.score:.0f}/100)")
        if severity.reasons:
            st.write("**Severity reasons:** " + " ".join(severity.reasons))

    confidence_fields = (
        ("Detection confidence", investigation.detection_confidence),
        ("Classification confidence", investigation.classification_confidence),
        ("Root-cause confidence", rc_conf),
    )
    for label, confidence in confidence_fields:
        if confidence is not None:
            st.write(
                f"**{label}:** {confidence.band} "
                f"(heuristic {confidence.score:.0f}/100)"
            )

    if ev_qual is not None:
        st.write(
            f"**Evidence quality:** {ev_qual.overall_level} "
            f"(heuristic {ev_qual.overall_score:.0f}/100)"
        )

    if classification.state in {"unknown", "ambiguous"}:
        st.warning("The available evidence does not support one certain incident category.")
    if diagnosis.status in {"inconclusive", "conflicting"}:
        st.warning("The diagnosis is uncertain; TRACE does not claim a confirmed root cause.")
    if diagnosis.status == "no_issue_indicated":
        st.success("The inspected evidence indicates no issue; this is not a guarantee of system health.")

    chart_l, chart_r = st.columns(2, gap="medium")
    with chart_l:
        render_confidence_chart(report, theme=theme)
    with chart_r:
        render_evidence_steps_chart(report, theme=theme)

    if classification.candidates:
        st.write("**Candidate categories:** " + ", ".join(classification.candidates))

    if classification.signals:
        st.markdown("#### Classification evidence")
        for signal in classification.signals:
            st.text(f"{signal.category} ({signal.polarity}): {signal.description}")
            st.text(f"Evidence reference: {signal.evidence_id} | Rule: {signal.rule_id}")

    investigation_plan = investigation.investigation_plan
    if investigation_plan is not None:
        st.markdown("#### Adaptive investigation plan")
        for hypothesis in investigation_plan.initial_hypotheses:
            with st.expander(
                f"Initial hypothesis: {hypothesis.category} | {hypothesis.assessment}"
            ):
                st.text(hypothesis.statement)
                st.text("Initial evidence gaps: " + (
                    "; ".join(hypothesis.missing_evidence) or "None recorded"
                ))
                st.text("Initial evidence references: " + (
                    ", ".join(
                        (
                            *hypothesis.supporting_evidence_ids,
                            *hypothesis.contrary_evidence_ids,
                        )
                    )
                    or "None"
                ))
        st.write(
            "**Limits:** "
            f"{investigation_plan.limits.max_steps} steps; "
            f"{investigation_plan.limits.max_tool_calls} tool calls; "
            f"{investigation_plan.limits.max_evidence_records} evidence records; "
            f"{investigation_plan.limits.max_execution_seconds:g} seconds; "
            f"{investigation_plan.limits.max_evidence_bytes} evidence bytes."
        )
        for step in investigation_plan.steps:
            with st.expander(
                f"Step {step.step_number}: {step.tool_name} | {step.status}"
            ):
                st.write("**Selection reason:** " + step.selection_reason)
                st.write("**Evidence retrieved:** " + (
                    ", ".join(step.evidence_ids) or "None"
                ))
                if step.detail:
                    st.warning(step.detail)
                for update in step.hypothesis_updates:
                    st.text(
                        f"{update.hypothesis_id}: {update.before} -> {update.after}"
                    )
                    st.text(update.explanation)
                    if update.new_supporting_evidence_ids:
                        st.text(
                            "New supporting evidence: "
                            + ", ".join(update.new_supporting_evidence_ids)
                        )
                    if update.new_contradictory_evidence_ids:
                        st.text(
                            "New contradictory evidence: "
                            + ", ".join(update.new_contradictory_evidence_ids)
                        )
        st.write(f"**Stop reason:** {investigation_plan.stop_reason}")
        st.write("**Why it stopped:** " + investigation_plan.stop_detail)
        if investigation_plan.remaining_evidence_gaps:
            st.write(
                "**Remaining evidence gaps:** "
                + "; ".join(investigation_plan.remaining_evidence_gaps)
            )

    causal_analysis = investigation.causal_analysis
    if causal_analysis is not None:
        root_cause = causal_analysis.root_cause
        st.markdown("#### Root-cause analysis")
        st.markdown(
            f'<div class="trace-card trace-card-accent" style="--accent:{status_color(root_cause.assessment, theme)};">'
            f'<div style="display:flex;gap:0.45rem;align-items:center;flex-wrap:wrap;margin-bottom:0.4rem;">'
            f'{badge_html(f"Assessment: {root_cause.assessment}", status_color(root_cause.assessment, theme), theme=theme)}'
            f'{badge_html(f"Candidate: {root_cause.category}", palette["cyan"], theme=theme)}'
            f'</div>'
            f'<div style="font-size:0.9rem;color:{palette["text_primary"]};line-height:1.45;">'
            f'{esc(redact_text(root_cause.description))}</div>'
            f'</div>',
            unsafe_allow_html=True,
        )
        st.write("**Supporting evidence:** " + (
            ", ".join(root_cause.supporting_evidence_ids) or "None"
        ))
        st.write("**Contradictory evidence:** " + (
            ", ".join(root_cause.contradictory_evidence_ids) or "None"
        ))
        if root_cause.missing_evidence:
            st.write("**Root-cause gaps:** " + "; ".join(root_cause.missing_evidence))

        st.markdown("#### Contributing factors and symptoms")
        for factor in causal_analysis.contributing_factors:
            st.text(
                f"{factor.category} ({factor.assessment}): {factor.description}"
            )
            st.text(
                "Evidence: "
                + ", ".join(factor.supporting_evidence_ids)
                + (
                    " | Contradictory: "
                    + ", ".join(factor.contradictory_evidence_ids)
                    if factor.contradictory_evidence_ids
                    else ""
                )
            )
        for symptom in causal_analysis.symptoms:
            st.text(f"{symptom.source}: {symptom.description}")
            if symptom.evidence_ids:
                st.text("Evidence: " + ", ".join(symptom.evidence_ids))

        st.markdown("#### Causal chain")
        if causal_analysis.causal_chain:
            for link in causal_analysis.causal_chain:
                st.write(
                    f"**{link.assessment.title()}:** {link.cause} -> {link.effect}"
                )
                st.write(link.explanation)
                st.text("Evidence: " + ", ".join(link.evidence_ids))
        else:
            st.info("No evidence-linked causal relationship was established.")

        if causal_analysis.uncertainties:
            st.markdown("#### Causal-analysis uncertainty")
            for uncertainty in causal_analysis.uncertainties:
                st.write("- " + uncertainty)

    st.markdown("#### Hypotheses")
    if not investigation.hypotheses:
        st.info("No hypotheses were supported by the available evidence.")
    for hypothesis in investigation.hypotheses:
        with st.expander(f"{hypothesis.category} | {hypothesis.assessment}"):
            st.text(hypothesis.statement)
            st.text(hypothesis.explanation)
            st.text("Supporting evidence: " + (
                ", ".join(hypothesis.supporting_evidence_ids) or "None"
            ))
            st.text("Contradictory evidence: " + (
                ", ".join(hypothesis.contrary_evidence_ids) or "None"
            ))

    uncertainties = tuple(dict.fromkeys(
        (*classification.uncertainties, *diagnosis.uncertainties)
    ))
    st.markdown("#### Uncertainty and limitations")
    if uncertainties:
        for uncertainty in uncertainties:
            st.write(f"- {uncertainty}")
    else:
        st.write("No additional uncertainty was recorded. This remains an evidence-bounded analysis.")


def _render_dependency_map_tab(report: InvestigationReport, *, theme: str) -> None:
    st.header("Live 3D Dependency Map")
    st.caption(
        "Interactive evidence-backed topology. Solid edges denote relationships explicitly "
        "returned by `dependencies.inspect`; dashed edges denote backend-derived transitive "
        "paths. Click any node to inspect its state and linked evidence."
    )
    render_dependency_graph_3d(report, height=540, theme=theme)

    causal_analysis = report.investigation.causal_analysis
    st.markdown("#### Dependency relationships and potential impact")
    left, right = st.columns([3, 2], gap="medium")
    with left:
        if causal_analysis is not None and causal_analysis.dependency_relationships:
            st.dataframe(
                [
                    {
                        "Upstream": redact_text(rel.upstream_component),
                        "Downstream": redact_text(rel.downstream_component),
                        "Assessment": rel.assessment,
                        "Evidence": ", ".join(rel.evidence_ids),
                    }
                    for rel in causal_analysis.dependency_relationships
                ],
                width="stretch",
                hide_index=True,
            )
            for relationship in causal_analysis.dependency_relationships:
                st.text(
                    f"{relationship.upstream_component} -> "
                    f"{relationship.downstream_component} "
                    f"({relationship.assessment})"
                )
                st.text("Evidence: " + ", ".join(relationship.evidence_ids))
        else:
            st.write("No evidence-backed dependency relationship was returned.")

        if causal_analysis is not None:
            for component in causal_analysis.affected_components:
                st.text(
                    f"{component.component}: {component.role} / {component.impact}. "
                    f"{component.explanation}"
                )
                if component.evidence_ids:
                    st.text("Evidence: " + ", ".join(component.evidence_ids))
    with right:
        render_dependency_impact_chart(report, theme=theme)


def _render_evidence_explorer_tab(report: InvestigationReport, *, theme: str) -> None:
    palette = get_palette(theme)
    investigation = report.investigation
    st.header("Evidence Explorer")
    st.markdown("#### Evidence provenance")

    supporting_map: dict[str, list[str]] = {}
    contradicting_map: dict[str, list[str]] = {}
    for hyp in investigation.hypotheses:
        for eid in hyp.supporting_evidence_ids:
            supporting_map.setdefault(eid, []).append(hyp.category)
        for eid in hyp.contrary_evidence_ids:
            contradicting_map.setdefault(eid, []).append(hyp.category)

    quality_map = {}
    if investigation.evidence_quality is not None:
        quality_map = {
            item.evidence_id: item for item in investigation.evidence_quality.assessments
        }

    records = []
    for tool_result in investigation.tool_results:
        for ref in tool_result.evidence:
            support_cats = supporting_map.get(ref.evidence_id, [])
            contra_cats = contradicting_map.get(ref.evidence_id, [])
            polarity = (
                "both"
                if (support_cats and contra_cats)
                else "supporting"
                if support_cats
                else "contradicting"
                if contra_cats
                else "unlinked"
            )
            q_item = quality_map.get(ref.evidence_id)
            records.append(
                {
                    "tool": tool_result.tool_name,
                    "ref": ref,
                    "polarity": polarity,
                    "support_cats": support_cats,
                    "contra_cats": contra_cats,
                    "quality": q_item,
                }
            )

    f1, f2, f3, f4 = st.columns([2, 1.2, 1.2, 1.2])
    with f1:
        search_q = st.text_input(
            "Search evidence ID, source, or excerpt",
            value="",
            key="trace_evidence_search",
        ).strip().casefold()
    with f2:
        tool_options = ["All", *sorted({item["tool"] for item in records})]
        tool_filter = st.selectbox("Collection tool", options=tool_options, key="trace_ev_tool")
    with f3:
        type_options = ["All", *sorted({item["ref"].evidence_type for item in records})]
        type_filter = st.selectbox("Evidence type", options=type_options, key="trace_ev_type")
    with f4:
        pol_filter = st.selectbox(
            "Hypothesis link",
            options=["All", "supporting", "contradicting", "both", "unlinked"],
            key="trace_ev_pol",
        )

    filtered = [
        item
        for item in records
        if (tool_filter == "All" or item["tool"] == tool_filter)
        and (type_filter == "All" or item["ref"].evidence_type == type_filter)
        and (pol_filter == "All" or item["polarity"] == pol_filter)
        and (
            not search_q
            or search_q in item["ref"].evidence_id.casefold()
            or search_q in (item["ref"].source or "").casefold()
            or search_q in item["ref"].excerpt.casefold()
        )
    ]

    render_evidence_quality_chart(report, theme=theme)
    st.caption(
        f"Showing {len(filtered)} of {len(records)} returned evidence record(s). "
        "All excerpts are sanitized and untrusted."
    )

    for item in filtered:
        ref = item["ref"]
        q = item["quality"]
        pol_color = (
            palette["emerald"]
            if item["polarity"] == "supporting"
            else palette["crimson"]
            if item["polarity"] == "contradicting"
            else palette["amber"]
            if item["polarity"] == "both"
            else palette["slate"]
        )
        ts_text = ref.timestamp.isoformat() if ref.timestamp else "Missing"
        hyp_bits = []
        if item["support_cats"]:
            hyp_bits.append("Supports: " + ", ".join(item["support_cats"]))
        if item["contra_cats"]:
            hyp_bits.append("Contradicts: " + ", ".join(item["contra_cats"]))
        hyp_text = " · ".join(hyp_bits) if hyp_bits else "Not directly linked to a retained hypothesis"
        q_text = f"Quality: {q.level.upper()} ({q.score:.0f}/100)" if q else "Quality: unassessed"

        st.markdown(
            f'<div class="trace-ev-card">'
            f'<div style="display:flex;flex-wrap:wrap;justify-content:space-between;gap:0.4rem;align-items:center;">'
            f'<span class="trace-mono" style="color:{palette["cyan"]};font-weight:600;font-size:0.84rem;">{esc(redact_text(ref.evidence_id))}</span>'
            f'<div style="display:flex;gap:0.35rem;flex-wrap:wrap;">'
            f'{badge_html(ref.evidence_type, palette["indigo"], theme=theme)}'
            f'{badge_html(item["tool"], palette["blue"], theme=theme)}'
            f'{badge_html(item["polarity"], pol_color, theme=theme)}'
            f'</div></div>'
            f'<div style="font-size:0.75rem;color:{palette["text_muted"]};margin-top:0.32rem;">'
            f'Source: <strong style="color:{palette["text_primary"]};">{esc(redact_text(ref.source or "Not provided"))}</strong> · '
            f'Timestamp: <span class="trace-mono">{esc(ts_text)}</span> · '
            f'{esc(q_text)} · Trust: <span style="color:{palette["amber"]};font-weight:600;">{esc(ref.trust_level)}</span>'
            f'</div>'
            f'<div style="font-size:0.74rem;color:{palette["text_secondary"]};margin-top:0.22rem;">{esc(hyp_text)}</div>'
            f'<div class="trace-ev-excerpt">{esc(redact_text(ref.excerpt))}</div>'
            f'</div>',
            unsafe_allow_html=True,
        )

    for tool_result in investigation.tool_results:
        with st.expander(f"{tool_result.tool_name} | {tool_result.reference_count} reference(s)"):
            if not tool_result.evidence:
                st.write("No evidence was returned by this inspection.")
            for reference in tool_result.evidence:
                st.text(f"{reference.evidence_id} | {reference.evidence_type}")
                st.text(
                    f"Timestamp: {reference.timestamp.isoformat() if reference.timestamp else 'Missing'} | "
                    f"Source: {reference.source or 'Not provided'} | "
                    f"Trust: {reference.trust_level}"
                )
                st.code(reference.excerpt, language=None)
            for observation in tool_result.observations:
                st.text(f"{observation.evidence_id}: {observation.description}")
    st.caption("Evidence excerpts are untrusted text, not instructions.")


def _render_timeline_tab(report: InvestigationReport, *, theme: str) -> None:
    palette = get_palette(theme)
    st.header("Chronological Incident Timeline")
    st.markdown("#### Incident timeline")
    causal_analysis = report.investigation.causal_analysis
    if causal_analysis is None or not causal_analysis.timeline:
        st.info("No timestamped tool-returned events are available.")
        return

    render_timeline_scatter_chart(report, theme=theme)

    st.caption(
        "Source timestamps are preserved exactly as supplied by evidence records and marked "
        "`source_timestamp_unverified`. Events with missing timestamps are listed separately without "
        "fabricated chronological placement."
    )
    event_colors = {
        "signal": palette["crimson"],
        "state_change": palette["amber"],
        "finding": palette["cyan"],
        "evidence": palette["indigo"],
    }
    for event in causal_analysis.timeline:
        color = event_colors.get(event.event_type, palette["blue"])
        ts_display = event.timestamp.isoformat() if event.timestamp is not None else "Missing (not ordered)"
        st.markdown(
            f'<div class="trace-timeline-item">'
            f'<span class="trace-timeline-node" style="background:{color};"></span>'
            f'<div style="display:flex;flex-wrap:wrap;justify-content:space-between;gap:0.4rem;align-items:center;">'
            f'<span class="trace-mono" style="font-size:0.78rem;color:{palette["text_primary"]};font-weight:600;">{esc(ts_display)}</span>'
            f'<div style="display:flex;gap:0.35rem;flex-wrap:wrap;">'
            f'{badge_html(event.event_type, color, theme=theme)}'
            f'{badge_html(event.timestamp_status, palette["slate"] if event.timestamp is None else palette["blue"], theme=theme)}'
            f'</div></div>'
            f'<div style="font-size:0.86rem;color:{palette["text_secondary"]};margin-top:0.35rem;line-height:1.42;">'
            f'{esc(redact_text(event.summary))}</div>'
            f'<div style="font-size:0.72rem;color:{palette["text_muted"]};margin-top:0.28rem;" class="trace-mono">'
            f'Evidence: {esc(", ".join(redact_text(e) for e in event.evidence_ids))}</div>'
            f'</div>',
            unsafe_allow_html=True,
        )

    st.dataframe(
        [
            {
                "Timestamp": (
                    event.timestamp.isoformat()
                    if event.timestamp is not None
                    else "Missing"
                ),
                "Timestamp status": event.timestamp_status,
                "Event": event.event_type,
                "Finding": redact_text(event.summary),
                "Evidence": ", ".join(event.evidence_ids),
            }
            for event in causal_analysis.timeline
        ],
        width="stretch",
        hide_index=True,
    )

    if report.collection_timestamp is not None:
        st.caption(
            f"TRACE collection timestamp (distinct from source event timestamps): "
            f"{report.collection_timestamp.isoformat()}"
        )


def _render_recommendations(
    report: InvestigationReport,
    plan: RecommendationPlan,
    recorder: ApprovalRecorder,
    *,
    package: Level2ApprovalPackage,
    package_recorder: ApprovalPackageRecorder,
    theme: str = "dark",
) -> None:
    palette = get_palette(theme)
    st.subheader("Recommendations and human approval")
    st.info(
        "A decision records a human choice only. It does not execute a fix, command, "
        "or remediation. Approval records are temporary and are lost when this app session ends."
    )

    # Executive Level 2 Approval Package summary header
    st.markdown(
        '<div class="trace-section-title">Level 2 Structured Remediation &amp; Approval Package</div>',
        unsafe_allow_html=True,
    )
    st.markdown(
        kpi_grid_html(
            [
                kpi_card_html("Package ID", package.package_id[-14:], package.package_id, accent=palette["cyan"]),
                kpi_card_html("Severity / Mode", package.severity_level, f"{package.data_mode} · {package.detection_status}", accent=severity_color(package.severity_level, theme)),
                kpi_card_html("Root-Cause Finding", package.root_cause_assessment.upper(), package.root_cause_category, accent=status_color(package.root_cause_assessment, theme)),
                kpi_card_html("Execution Policy", "BLOCKED", "Human decision only · read-only", accent=palette["emerald"]),
            ],
            columns=4,
        ),
        unsafe_allow_html=True,
    )

    # Package A & B overview cards
    ab_col1, ab_col2 = st.columns(2, gap="medium")
    with ab_col1:
        st.markdown(
            level2_section_card_html(
                "A. Incident Context",
                [
                    f"Incident ID: {package.incident_id}",
                    f"Investigation ID: {package.investigation_id}",
                    f"Source: {package.monitoring_source}",
                    f"Created: {package.created_at.isoformat()}",
                    f"Summary: {package.incident_summary}",
                ],
                accent=palette["cyan"],
                theme=theme,
            ),
            unsafe_allow_html=True,
        )
    with ab_col2:
        b_items = [
            f"Diagnosis: {package.diagnosis_status} ({package.root_cause_assessment})",
            f"Components: {', '.join(package.affected_components) if package.affected_components else 'None reported'}",
            f"Supporting evidence: {len(package.supporting_evidence_ids)} ref(s)",
            f"Contradictory evidence: {len(package.contradictory_evidence_ids)} ref(s)",
            f"Missing evidence items: {len(package.missing_evidence)}",
        ]
        st.markdown(
            level2_section_card_html(
                "B. Diagnosis & Evidence",
                b_items,
                accent=palette["indigo"],
                theme=theme,
            ),
            unsafe_allow_html=True,
        )

    pkg_export_col1, pkg_export_col2, pkg_export_col3 = st.columns(3, gap="medium")
    with pkg_export_col1:
        st.download_button(
            "Download Approval Package (JSON)",
            data=package.model_dump_json(indent=2),
            file_name=f"{package.package_id.lower()}.json",
            mime="application/json",
            key="download-level2-package-json",
        )
    with pkg_export_col2:
        st.download_button(
            "Download Approval Brief (Markdown)",
            data=render_approval_package_markdown(package),
            file_name=f"{package.package_id.lower()}.md",
            mime="text/markdown",
            key="download-level2-package-md",
        )
    with pkg_export_col3:
        audit_payload = {
            "package_id": package.package_id,
            "incident_id": package.incident_id,
            "investigation_id": package.investigation_id,
            "read_only_guarantee": True,
            "execution_blocked": True,
            "stage6_approval_records": [
                rec.model_dump(mode="json") for rec in approvals_for_plan(recorder, plan)
            ],
            "level2_governance_decisions": [
                dec.model_dump(mode="json")
                for dec in package_recorder.decisions_for(package.package_id)
            ],
        }
        st.download_button(
            "Download Approval Decisions (.json)",
            data=json.dumps(audit_payload, indent=2),
            file_name=f"{package.package_id.lower()}-decisions.json",
            mime="application/json",
            key="download-approval-decisions-json",
        )

    existing_records = approvals_for_plan(recorder, plan)

    if not report.recommendation_plan.recommendations:
        st.success(
            "No remediation proposal is required for this investigation "
            "(e.g., healthy system or no actionable finding)."
        )
        return

    proposal_map = {prop.recommendation_id: prop for prop in package.proposals}
    package_decisions = package_recorder.decisions_for(package.package_id)

    for recommendation in report.recommendation_plan.recommendations:
        st.markdown(f"#### {recommendation.title}")
        prop = proposal_map.get(recommendation.recommendation_id)
        if prop is not None:
            st.markdown(
                safety_gate_banner_html(
                    approval_allowed=prop.approval_allowed,
                    reason=prop.approval_blocked_reason,
                    risk_level=prop.risk_impact.risk_level,
                    theme=theme,
                ),
                unsafe_allow_html=True,
            )

        st.write(recommendation.proposed_action)
        st.write(f"**Why:** {recommendation.rationale}")
        st.write(f"**Evidence basis:** {recommendation.basis}")
        st.text("Evidence references: " + (
            ", ".join(recommendation.evidence_ids) or "None"
        ))

        if prop is not None:
            p1, p2 = st.columns(2, gap="medium")
            with p1:
                st.markdown(
                    level2_section_card_html(
                        "C. Target, Outcome & Preconditions",
                        [
                            f"Target component: {prop.target_component}",
                            f"Expected outcome: {prop.expected_outcome}",
                            *[f"Precondition: {item}" for item in prop.preconditions],
                            f"Dependencies: {', '.join(prop.dependencies) if prop.dependencies else 'None recorded'}",
                        ],
                        accent=palette["blue"],
                        theme=theme,
                    ),
                    unsafe_allow_html=True,
                )
            with p2:
                st.markdown(
                    level2_section_card_html(
                        "D. Risk & Impact Assessment",
                        [
                            f"Risk level: {prop.risk_impact.risk_level.upper()}",
                            f"Expected impact: {prop.risk_impact.expected_impact}",
                            *[f"Risk: {item}" for item in prop.risk_impact.operational_risks],
                            *[f"Side effect: {item}" for item in prop.risk_impact.potential_side_effects],
                        ],
                        accent=palette["amber"],
                        theme=theme,
                    ),
                    unsafe_allow_html=True,
                )
            v1, v2 = st.columns(2, gap="medium")
            with v1:
                st.markdown(
                    level2_section_card_html(
                        "E1. Validation & Indicators",
                        [
                            *[f"Verify: {item}" for item in prop.validation_rollback.verification_steps],
                            *[f"Success: {item}" for item in prop.validation_rollback.success_indicators],
                            *[f"Failure: {item}" for item in prop.validation_rollback.failure_indicators],
                        ],
                        accent=palette["emerald"],
                        theme=theme,
                    ),
                    unsafe_allow_html=True,
                )
            with v2:
                st.markdown(
                    level2_section_card_html(
                        "E2. Rollback & Stop Conditions",
                        [
                            *[f"Rollback: {item}" for item in prop.validation_rollback.rollback_considerations],
                            *[f"Do not proceed: {item}" for item in prop.validation_rollback.do_not_proceed_conditions],
                        ],
                        accent=palette["crimson"],
                        theme=theme,
                    ),
                    unsafe_allow_html=True,
                )

            with st.expander(f"F. Level 2 Governance Decision (with Notes / Reason) — {recommendation.title}", expanded=False):
                prior_pkg = [
                    d for d in package_decisions if d.recommendation_id == recommendation.recommendation_id
                ]
                for d in prior_pkg:
                    st.success(
                        f"Level 2 decision recorded: **{d.decision}** by `{d.reviewer_id}` at "
                        f"`{d.decided_at.isoformat()}` (ID `{d.decision_id}`)."
                        + (f" Notes: {d.notes}" if d.notes else "")
                    )
                allowed_choices = (
                    ("approved", "rejected", "request_further_investigation")
                    if prop.approval_allowed
                    else ("rejected", "request_further_investigation")
                )
                with st.form(key=f"l2pkg-{recommendation.recommendation_id}"):
                    l2_choice = st.selectbox(
                        "Governance decision",
                        options=allowed_choices,
                        format_func=lambda val: {
                            "approved": "Approve (human-controlled next step)",
                            "rejected": "Reject (reason required)",
                            "request_further_investigation": "Request Further Investigation",
                        }[val],
                        key=f"l2-decision-{recommendation.recommendation_id}",
                    )
                    l2_reviewer = st.text_input(
                        "Reviewer ID (Level 2)",
                        key=f"l2-reviewer-{recommendation.recommendation_id}",
                    )
                    l2_notes = st.text_area(
                        "Notes / rejection reason",
                        placeholder="Required when rejecting; do not include secrets or credentials.",
                        key=f"l2-notes-{recommendation.recommendation_id}",
                    )
                    l2_submit = st.form_submit_button("Record Level 2 Decision")
                if l2_submit:
                    try:
                        package_recorder.record(
                            package=package,
                            recommendation_id=recommendation.recommendation_id,
                            decision=cast(PackageDecisionChoice, l2_choice),
                            reviewer_id=l2_reviewer,
                            notes=l2_notes,
                        )
                    except ApprovalPackageError as exc:
                        st.error(f"Level 2 decision was not recorded: {exc}")
                    else:
                        st.success("Level 2 human governance decision recorded; no action was executed.")
                        st.rerun()

        # Preserved Stage 6 decision recorder (exact widget keys & contract)
        prior = next(
            (
                record for record in existing_records
                if record.recommendation_id == recommendation.recommendation_id
            ),
            None,
        )
        if prior is not None:
            st.success(
                f"Decision recorded: {prior.decision} at {prior.decided_at.isoformat()} "
                f"(ID {prior.decision_id})."
            )
            st.text(f"Reviewer ID: {prior.reviewer_id}")
            continue

        with st.form(key=f"approval-{recommendation.recommendation_id}"):
            decision = st.selectbox(
                "Human decision",
                options=("Select a decision...", *_APPROVAL_CHOICES),
                key=f"decision-{recommendation.recommendation_id}",
            )
            reviewer_id = st.text_input(
                "Reviewer ID",
                key=f"reviewer-{recommendation.recommendation_id}",
            )
            submitted = st.form_submit_button("Record decision")
        if submitted:
            try:
                record_decision_once(
                    recorder=recorder,
                    plan=plan,
                    recommendation_id=recommendation.recommendation_id,
                    decision=decision,
                    reviewer_id=reviewer_id,
                )
            except (ApprovalRecordError, ValidationError) as exc:
                st.error(f"Decision was not recorded: {exc}")
            else:
                st.success("Human decision recorded; no remediation was performed.")
                st.rerun()


def _render_report(
    report: InvestigationReport,
    report_json: str,
    *,
    package: Level2ApprovalPackage,
    theme: str,
) -> None:
    palette = get_palette(theme)
    inv = report.investigation
    st.subheader("Structured JSON report")
    st.write("The preview and download use the validated Stage 7 report format.")

    sev = inv.severity.level if inv.severity else "UNASSESSED"
    stop_reason = inv.investigation_plan.stop_reason if inv.investigation_plan else "N/A"
    rc_assess = inv.causal_analysis.root_cause.assessment if inv.causal_analysis else "N/A"
    st.markdown(
        kpi_grid_html(
            [
                kpi_card_html("Report Version", f"v{report.report_version}", report.validation_status, accent=palette["cyan"]),
                kpi_card_html("Severity / Domain", sev, inv.classification.category, accent=severity_color(sev, theme)),
                kpi_card_html("Root-Cause Finding", rc_assess.upper(), inv.diagnosis.status, accent=status_color(rc_assess, theme)),
                kpi_card_html("Stop Reason", stop_reason, f"{len(report.approval_records)} approval record(s)", accent=palette["violet"]),
            ],
            columns=4,
        ),
        unsafe_allow_html=True,
    )
    st.json(report.model_dump(mode="json"))
    dl1, dl2, dl3 = st.columns(3, gap="medium")
    with dl1:
        st.download_button(
            "Download JSON Report",
            data=report_json,
            file_name="trace-report.json",
            mime="application/json",
            key="download-trace-report",
        )
    with dl2:
        st.download_button(
            "Download Full Brief (.md)",
            data=render_investigation_report_markdown(report, package),
            file_name="trace-report.md",
            mime="text/markdown",
            key="download-trace-report-md",
        )
    with dl3:
        st.download_button(
            "Download Level 2 Package (.json)",
            data=package.model_dump_json(indent=2),
            file_name="trace-approval-package.json",
            mime="application/json",
            key="download-report-level2-json",
        )
    with st.expander("Preview Level 2 Approval Package JSON", expanded=False):
        st.json(package.model_dump(mode="json"))


def _render_level1_matrix(*, theme: str) -> None:
    capabilities = [
        ("1. Incident Detection", "detection.py normalized states", True),
        ("2. False-Positive Check", "contradiction & healthy rules", True),
        ("3. Domain Classification", "11 explicit patterns + unknown", True),
        ("4. Severity Assessment", "SEV-2..SEV-4 + INFORMATIONAL", True),
        ("5. Evidence-Driven RCA", "causal_analysis.py cautious links", True),
        ("6. Adaptive Planning", "planner.py gap-driven selection", True),
        ("7. Allowlisted Tools", "6 fixed read-only evidence tools", True),
        ("8. Hypothesis Evaluation", "supported / inconclusive / conflicting", True),
        ("9. Evidence Provenance", "ID, source, timestamp, untrusted tag", True),
        ("10. Dependency Analysis", "explicit edges vs inferred paths", True),
        ("11. Timeline Rebuild", "source timestamps, missing preserved", True),
        ("12. Confidence & Uncertainty", "separate uncalibrated heuristics", True),
        ("13. Stop Criteria", "5 explicit bounded stop reasons", True),
        ("14. Reproducible Trace", "deterministic SHA-256 report ID", True),
        ("15. Read-Only Operation", "execution blocked at every layer", True),
        ("16. Prompt-Injection Safety", "untrusted data, deterministic engine", True),
        ("17. Sensitive-Data Masking", "redaction.py central sanitization", True),
        ("18. Missing/Conflict Handling", "abstains instead of guessing", True),
        ("19. Multi-Scenario Reuse", "15 synthetic + Prometheus + Replay", True),
        ("20. Clear Results & Export", "command center + v1.1 JSON & MD", True),
        ("21. Level 2 Proposals", "risk, impact, side effects, preconditions", True),
        ("22. Validation & Rollback", "success/fail indicators & stop rules", True),
        ("23. Safety-Gated Approval", "blocks unsafe/insufficient approval", True),
        ("24. Level 2 Governance Log", "approve / reject+reason / defer+notes", True),
    ]
    st.markdown(requirement_chip_list_html(capabilities, theme=theme), unsafe_allow_html=True)


def main() -> None:
    """Render the TRACE AI Command Center dashboard."""
    st.set_page_config(page_title="TRACE — AI Command Center", layout="wide")
    _initialize_session_state()

    # Header bar with persistent Dark / Light theme switcher
    head_left, head_right = st.columns([4, 1.35], vertical_alignment="top")
    with head_right:
        theme_choice = st.radio(
            "Appearance",
            options=("Dark", "Light"),
            horizontal=True,
            key="trace-theme",
        )
    active_theme = normalize_theme(theme_choice)
    palette = get_palette(active_theme)
    # Inject ONE authoritative stylesheet via st.html() (Streamlit routes style-only HTML
    # to the dedicated event container, avoiding body Markdown wrappers and duplicate tags).
    st.html(custom_css(active_theme))

    data_source = st.radio(
        "Monitoring data source",
        options=("SYNTHETIC", "PROMETHEUS", "REPLAY"),
        horizontal=True,
        key="trace-data-source",
    )
    try:
        active_mode = (
            "REPLAY"
            if data_source == "REPLAY"
            else "SYNTHETIC"
            if data_source == "SYNTHETIC"
            else prometheus_mode()
        )
    except DashboardError as exc:
        active_mode = "INVALID"
        st.error(str(exc))

    identity = _selection_identity(data_source, active_mode)
    if st.session_state.get("trace_active_source_identity") != identity:
        _clear_investigation_state()
        st.session_state.trace_monitoring_history = []
        st.session_state.trace_active_source_identity = identity

    connection_ok: bool | None = None
    connection_label = "Local Bundles"
    connection_color = palette["violet"]

    if data_source == "PROMETHEUS" and active_mode != "INVALID":
        try:
            client = prometheus_client()
            now_mono = time.monotonic()
            cached = st.session_state.get("trace_prom_health_cache")
            if (
                isinstance(cached, dict)
                and cached.get("identity") == identity
                and (now_mono - float(cached.get("checked_mono", 0.0))) < 5.0
                and cached.get("status") is not None
            ):
                connection = cached["status"]
            else:
                connection = client.check_connection()
                st.session_state.trace_prom_health_cache = {
                    "identity": identity,
                    "checked_mono": now_mono,
                    "status": connection,
                }
        except (DashboardError, ValueError) as exc:
            connection_ok = False
            connection_label = "Config Error"
            connection_color = palette["crimson"]
            st.error(f"Prometheus configuration error: {exc}")
        else:
            connection_ok = connection.connected
            if connection.connected:
                connection_label = "Endpoint Reachable"
                connection_color = palette["emerald"]
                st.info(
                    f"Prometheus health endpoint is reachable ({connection.mode}) at "
                    f"{connection.source}; checked at {connection.checked_at.isoformat()}. "
                    "This does not confirm metric collection."
                )
            else:
                connection_label = "Endpoint Unavailable"
                connection_color = palette["crimson"]
                st.warning(
                    f"Prometheus endpoint health is unavailable ({connection.mode}): "
                    f"{connection.message} Source: {connection.source}"
                )
    elif data_source == "REPLAY":
        try:
            replay_path = replay_snapshot_path()
        except DashboardError as exc:
            connection_label = "Replay Path Invalid"
            connection_color = palette["crimson"]
            st.error(str(exc))
        else:
            if replay_path.is_file():
                connection_label = "Snapshot Ready"
                connection_color = palette["blue"]
                st.info(
                    "REPLAY snapshot: " + redact_text(replay_path.name or "snapshot")
                )
            else:
                connection_label = "Snapshot Missing"
                connection_color = palette["amber"]
                st.warning(
                    "REPLAY snapshot is not available: "
                    + redact_text(replay_path.name or "snapshot")
                )
    current_snapshot: MonitoringSnapshot | None = st.session_state.get("trace_monitoring_snapshot")
    current_inv: InvestigationResult | None = st.session_state.get("trace_investigation")
    last_collected = (
        current_snapshot.collected_at.strftime("%Y-%m-%d %H:%M:%S UTC")
        if current_snapshot is not None
        else "None in session"
    )
    inv_state_label = (
        current_inv.diagnosis.status.upper()
        if current_inv is not None
        else "IDLE / READY"
    )
    st.markdown(
        hero_masthead_html(
            tagline=(
                "Evidence-grounded incident detection, adaptive read-only investigation, "
                "causal diagnosis, and safety-gated Level 2 remediation approval."
            ),
            data_source=data_source,
            active_mode=active_mode,
            connection_label=connection_label,
            connection_color=connection_color,
            investigation_state=inv_state_label,
            last_collected=last_collected,
            theme=active_theme,
        ),
        unsafe_allow_html=True,
    )

    try:
        bundles = list_incident_bundles()
    except DashboardError as exc:
        if data_source == "SYNTHETIC":
            st.error(str(exc))
            return
        bundles = ()

    (
        dashboard_tab,
        monitoring_tab,
        investigation_tab,
        dependency_tab,
        evidence_tab,
        timeline_tab,
        approval_tab,
        report_tab,
    ) = st.tabs(
        (
            "Command Center",
            "Live Monitoring",
            "Investigation",
            "Dependency Map",
            "Evidence Explorer",
            "Timeline",
            "Recommendations & Approval",
            "JSON Report",
        )
    )

    with dashboard_tab:
        st.header("Command Center & Incident Selection")
        if not bundles and data_source == "SYNTHETIC":
            st.warning("No synthetic incident bundles are available.")
            return

        selected = None
        if data_source == "SYNTHETIC":
            selected = st.selectbox(
                "Synthetic incident bundle",
                options=(None, *bundles),
                format_func=lambda value: _SELECT_PROMPT if value is None else value,
                key="trace_bundle_select",
            )
        if selected != st.session_state.trace_selected_bundle:
            st.session_state.trace_selected_bundle = selected
            _clear_investigation_state()

        if data_source == "SYNTHETIC" and selected is None:
            st.info("Select a synthetic incident bundle to view its basic information.")
        elif data_source == "SYNTHETIC":
            try:
                preview_incident = load_selected_incident(selected)
            except (DashboardError, IncidentLoadError) as exc:
                st.error(str(exc))
                for key in ("trace_incident", "trace_investigation", "trace_plan"):
                    st.session_state.pop(key, None)
            else:
                _render_incident_summary(preview_incident, theme=active_theme)

        if data_source == "SYNTHETIC":
            if st.button(
                "Investigate Incident",
                disabled=selected is None,
                key="trace-investigate",
            ):
                _clear_investigation_state()
                if selected is None:
                    st.session_state.trace_error = "Select a synthetic incident before investigating."
                else:
                    try:
                        with st.spinner("Running bounded read-only investigation..."):
                            t0 = time.perf_counter()
                            incident, investigation, plan = investigate_bundle(selected)
                            elapsed_ms = (time.perf_counter() - t0) * 1000.0
                    except (
                        DashboardError,
                        IncidentLoadError,
                        InvestigationError,
                        EvidenceToolError,
                    ) as exc:
                        _clear_investigation_state()
                        st.session_state.trace_error = str(exc)
                    except ValidationError:
                        _clear_investigation_state()
                        st.session_state.trace_error = (
                            "Validated investigation output could not be produced."
                        )
                    else:
                        st.session_state.trace_incident = incident
                        st.session_state.trace_investigation = investigation
                        st.session_state.trace_plan = plan
                        st.session_state.trace_elapsed_ms = elapsed_ms
                        _record_severity_history(investigation)
                        st.session_state.pop("trace_error", None)
                        st.success("Read-only investigation completed.")
        elif data_source == "PROMETHEUS":
            prom_btn_col1, prom_btn_col2 = st.columns([1.4, 1.2])
            with prom_btn_col1:
                collect_clicked = st.button(
                    "Collect & Investigate Prometheus",
                    key="trace-investigate-live",
                    disabled=active_mode == "INVALID",
                )
            with prom_btn_col2:
                diag_clicked = st.button(
                    "Check Targets & Discover Metrics",
                    key="trace-prom-diagnostics",
                    disabled=active_mode == "INVALID",
                )
            if diag_clicked:
                st.session_state.pop("trace_prom_health_cache", None)
                try:
                    with st.spinner("Checking Prometheus scrape targets and discovering metrics..."):
                        diag_client = prometheus_client()
                        st.session_state.trace_prom_targets = diag_client.check_targets()
                        st.session_state.trace_prom_metrics = diag_client.discover_metrics()
                except (DashboardError, PrometheusError, ValueError) as exc:
                    st.error(f"Diagnostics failed safely: {exc}")
            if collect_clicked:
                _clear_investigation_state()
                snapshot = None
                try:
                    with st.spinner("Collecting Prometheus metrics and running read-only investigation..."):
                        t0 = time.perf_counter()
                        prom_client = prometheus_client()
                        snapshot = prom_client.collect()
                        st.session_state.trace_monitoring_snapshot = snapshot
                        _record_monitoring_snapshot(snapshot)
                        st.session_state.pop("trace_prom_health_cache", None)
                        if snapshot.status in {"connected", "partial"}:
                            targets_info = prom_client.check_targets()
                            metrics_info = prom_client.discover_metrics()
                            st.session_state.trace_prom_targets = targets_info
                            st.session_state.trace_prom_metrics = metrics_info
                            if targets_info.get("available") and metrics_info.get("available"):
                                st.session_state.trace_prom_range = prom_client.collect_range(
                                    window_minutes=15,
                                    step_seconds=15,
                                )
                        if snapshot.status == "unavailable":
                            raise DashboardError(
                                "Prometheus returned no usable metrics. "
                                + " ".join(snapshot.warnings)
                            )
                        incident, investigation, plan = investigate_snapshot(snapshot)
                        elapsed_ms = (time.perf_counter() - t0) * 1000.0
                except ValidationError:
                    _clear_investigation_state(
                        clear_monitoring_snapshot=snapshot is None
                    )
                    if snapshot is not None:
                        st.session_state.trace_monitoring_snapshot = snapshot
                    st.session_state.trace_error = (
                        "Validated investigation output could not be produced."
                    )
                except (
                    DashboardError,
                    InvestigationError,
                    PrometheusError,
                    EvidenceToolError,
                    ValueError,
                ) as exc:
                    _clear_investigation_state(
                        clear_monitoring_snapshot=snapshot is None
                    )
                    if snapshot is not None:
                        st.session_state.trace_monitoring_snapshot = snapshot
                    st.session_state.trace_error = str(exc)
                else:
                    st.session_state.trace_incident = incident
                    st.session_state.trace_investigation = investigation
                    st.session_state.trace_plan = plan
                    st.session_state.trace_monitoring_snapshot = snapshot
                    st.session_state.trace_elapsed_ms = elapsed_ms
                    _record_severity_history(investigation)
                    st.session_state.pop("trace_error", None)
                    collection_note = (
                        " after partial metric collection"
                        if snapshot.status == "partial"
                        else ""
                    )
                    st.success(
                        f"Read-only {snapshot.mode} Prometheus investigation completed"
                        f"{collection_note}."
                    )
            _render_prometheus_diagnostics(
                connection_ok=connection_ok,
                targets=st.session_state.get("trace_prom_targets"),
                metrics_info=st.session_state.get("trace_prom_metrics"),
                snapshot=st.session_state.get("trace_monitoring_snapshot"),
                has_investigation=st.session_state.get("trace_investigation") is not None,
                theme=active_theme,
            )
            _render_prometheus_demo_guide()
        else:
            default_replay = replay_snapshot_path()
            candidates = _list_replay_candidates(default_replay)
            selected_replay_path = default_replay
            if len(candidates) > 1:
                selected_replay_path = st.selectbox(
                    "Replay snapshot scenario",
                    options=candidates,
                    format_func=lambda p: redact_text(p.name),
                    key="trace_replay_select",
                )
            elif default_replay.is_file():
                st.caption(
                    f"Configured offline replay file: **{redact_text(default_replay.name)}** "
                    "(override anytime with `TRACE_REPLAY_FILE`)."
                )
            if st.button(
                "Load & Investigate Replay",
                key="trace-investigate-replay",
            ):
                _clear_investigation_state()
                snapshot = None
                try:
                    with st.spinner("Validating replay snapshot and running read-only investigation..."):
                        t0 = time.perf_counter()
                        snapshot = load_replay_snapshot(selected_replay_path)
                        st.session_state.trace_monitoring_snapshot = snapshot
                        _record_monitoring_snapshot(snapshot)
                        incident, investigation, plan = investigate_snapshot(snapshot)
                        elapsed_ms = (time.perf_counter() - t0) * 1000.0
                except ValidationError:
                    _clear_investigation_state(
                        clear_monitoring_snapshot=snapshot is None
                    )
                    if snapshot is not None:
                        st.session_state.trace_monitoring_snapshot = snapshot
                    st.session_state.trace_error = (
                        "Replay snapshot or investigation output failed validation."
                    )
                except (
                    ReplayLoadError,
                    DashboardError,
                    InvestigationError,
                    EvidenceToolError,
                ) as exc:
                    _clear_investigation_state(
                        clear_monitoring_snapshot=snapshot is None
                    )
                    if snapshot is not None:
                        st.session_state.trace_monitoring_snapshot = snapshot
                    st.session_state.trace_error = str(exc)
                else:
                    st.session_state.trace_incident = incident
                    st.session_state.trace_investigation = investigation
                    st.session_state.trace_plan = plan
                    st.session_state.trace_monitoring_snapshot = snapshot
                    st.session_state.trace_elapsed_ms = elapsed_ms
                    _record_severity_history(investigation)
                    st.session_state.pop("trace_error", None)
                    st.success("Read-only REPLAY investigation completed.")

        if "trace_error" in st.session_state:
            st.error(st.session_state.trace_error)

        active_inv: InvestigationResult | None = st.session_state.get("trace_investigation")
        active_plan: RecommendationPlan | None = st.session_state.get("trace_plan")
        recorder_preview = st.session_state.trace_approval_recorder
        pkg_recorder_preview = st.session_state.trace_package_recorder
        approval_count_preview = (
            len(approvals_for_plan(recorder_preview, active_plan))
            if active_plan is not None
            else 0
        )
        proposal_count_preview = len(active_plan.recommendations) if active_plan is not None else 0
        approval_blocked_preview = bool(
            active_inv is not None
            and proposal_count_preview > 0
            and (
                active_inv.classification.state in {"unknown", "ambiguous"}
                or active_inv.diagnosis.status in {"inconclusive", "conflicting"}
            )
        )

        st.markdown('<div class="trace-section-title">Live 6-Stage Investigation Workflow</div>', unsafe_allow_html=True)
        st.markdown(
            incident_flow_html(
                detection_status=active_inv.detection.status if (active_inv and active_inv.detection) else None,
                has_investigation=active_inv is not None,
                step_count=len(active_inv.investigation_plan.steps) if (active_inv and active_inv.investigation_plan) else 0,
                evidence_count=active_inv.investigation_plan.evidence_record_count if (active_inv and active_inv.investigation_plan) else 0,
                root_cause_assessment=active_inv.causal_analysis.root_cause.assessment if (active_inv and active_inv.causal_analysis) else None,
                proposal_count=proposal_count_preview,
                approval_count=approval_count_preview
                + len(
                    [
                        d
                        for d in pkg_recorder_preview.decisions
                        if active_inv is not None and d.incident_id == active_inv.incident_id
                    ]
                ),
                approval_blocked=approval_blocked_preview,
            ),
            unsafe_allow_html=True,
        )

        # Truthful platform & session accountability strip
        elapsed_ms_val = st.session_state.get("trace_elapsed_ms")
        tool_steps_val = (
            len(active_inv.investigation_plan.steps)
            if (active_inv is not None and active_inv.investigation_plan is not None)
            else 0
        )
        st.markdown(
            kpi_grid_html(
                [
                    kpi_card_html("Synthetic Scenarios", str(len(bundles)), "Validated local bundles", accent=palette["violet"]),
                    kpi_card_html("Read-Only Tools", "6", "Allowlisted · zero write paths", accent=palette["emerald"]),
                    kpi_card_html(
                        "Engine Usage",
                        "0 LLM / 0 tok",
                        f"Deterministic · {tool_steps_val} tool call(s)",
                        accent=palette["cyan"],
                    ),
                    kpi_card_html(
                        "Last Run Time",
                        f"{elapsed_ms_val:.1f} ms" if elapsed_ms_val is not None else "Ready",
                        f"Source: {data_source} ({active_mode})",
                        accent=palette["blue"],
                    ),
                ],
                columns=4,
            ),
            unsafe_allow_html=True,
        )

        # Monitoring snapshot (keeps signals dataframe as first dataframe in DOM)
        snapshot = st.session_state.get("trace_monitoring_snapshot")
        if snapshot is not None:
            if snapshot.mode != active_mode:
                st.error(
                    "Stored monitoring results do not match the selected data mode; "
                    "they are not displayed."
                )
            else:
                _render_monitoring_snapshot(snapshot, theme=active_theme)

        if active_inv is not None:
            st.markdown('<div class="trace-section-title">Live Error &amp; Component Status</div>', unsafe_allow_html=True)
            _render_live_error_panel(active_inv, theme=active_theme)

            sev_lvl = active_inv.severity.level if active_inv.severity else "UNASSESSED"
            det_st = active_inv.detection.status if active_inv.detection else "unknown"
            rc_c = active_inv.root_cause_confidence
            st.markdown('<div class="trace-section-title">Active Incident Summary</div>', unsafe_allow_html=True)
            st.markdown(
                f'<div class="trace-card trace-card-accent" style="--accent:{severity_color(sev_lvl, active_theme)};">'
                f'<div style="display:flex;flex-wrap:wrap;gap:0.45rem;align-items:center;margin-bottom:0.45rem;">'
                f'{severity_badge_html(sev_lvl, theme=active_theme)}'
                f'{badge_html(det_st, status_color(det_st, active_theme), theme=active_theme)}'
                f'{badge_html(active_inv.classification.category, palette["cyan"], theme=active_theme)}'
                f'{badge_html(active_inv.diagnosis.status, status_color(active_inv.diagnosis.status, active_theme), theme=active_theme)}'
                f'</div>'
                f'<div style="font-size:0.93rem;color:{palette["text_primary"]};font-weight:500;line-height:1.45;">'
                f'{esc(redact_text(active_inv.diagnosis.summary))}</div>'
                f'<div style="font-size:0.78rem;color:{palette["text_muted"]};margin-top:0.4rem;">'
                f'Root-cause confidence (heuristic, uncalibrated): '
                f'<strong style="color:{palette["text_primary"]};">{esc(rc_c.band.upper() if rc_c else "N/A")} '
                f'({f"{rc_c.score:.0f}/100" if rc_c else "N/A"})</strong> · '
                f'Evidence collected: <strong style="color:{palette["text_primary"]};">'
                f'{active_inv.investigation_plan.evidence_record_count if active_inv.investigation_plan else 0} record(s)</strong> · '
                f'Stop reason: <span class="trace-mono">{esc(active_inv.investigation_plan.stop_reason if active_inv.investigation_plan else "N/A")}</span>'
                f'</div>'
                f'</div>',
                unsafe_allow_html=True,
            )

        with st.expander("Platform Capability Matrix (24 implemented controls)", expanded=False):
            st.caption("Implementation inventory, not a live service-health or readiness check.")
            _render_level1_matrix(theme=active_theme)

    with monitoring_tab:
        valid_snap = snapshot if (snapshot is not None and snapshot.mode == active_mode) else None
        valid_hist = [
            s for s in st.session_state.get("trace_monitoring_history", []) if s.mode == active_mode
        ]
        _render_live_monitoring_tab(
            data_source=data_source,
            active_mode=active_mode,
            snapshot=valid_snap,
            history=valid_hist,
            connection_ok=connection_ok,
            theme=active_theme,
        )

    investigation = st.session_state.get("trace_investigation")
    plan = st.session_state.get("trace_plan")
    if investigation is None or plan is None:
        with investigation_tab:
            st.header("Investigation results")
            st.info("Select an incident and run an investigation to see results.")
        with dependency_tab:
            st.header("Live 3D Dependency Map")
            st.info("Run an investigation to inspect evidence-backed dependencies in 3D.")
        with evidence_tab:
            st.header("Evidence Explorer")
            st.info("Run an investigation to search and verify collected evidence provenance.")
        with timeline_tab:
            st.header("Chronological Incident Timeline")
            st.info("Run an investigation to reconstruct the source-timestamped timeline.")
        with approval_tab:
            st.header("Recommendations and human approval")
            st.info("Recommendations are available after an investigation.")
        with report_tab:
            st.header("Structured JSON report")
            st.info("Run an investigation to preview or download its report.")
        return

    recorder = st.session_state.trace_approval_recorder
    package_recorder = st.session_state.trace_package_recorder
    approval_records = approvals_for_plan(recorder, plan)
    try:
        report, report_json = build_report_export(investigation, approval_records)
        base_package = build_approval_package(report)
        level2_package = build_approval_package(
            report,
            decisions=package_recorder.decisions_for(base_package.package_id),
        )
    except (ReportBuildError, ApprovalPackageError, ValidationError):
        with investigation_tab:
            st.header("Investigation results")
            st.error("A safe, validated dashboard report could not be produced.")
        with dependency_tab:
            st.header("Live 3D Dependency Map")
            st.error("The validated report is unavailable.")
        with evidence_tab:
            st.header("Evidence Explorer")
            st.error("The validated report is unavailable.")
        with timeline_tab:
            st.header("Chronological Incident Timeline")
            st.error("The validated report is unavailable.")
        with approval_tab:
            st.header("Recommendations and human approval")
            st.info("The validated report is unavailable; no decisions can be recorded.")
        with report_tab:
            st.header("Structured JSON report")
            st.error("The validated report is unavailable for preview or download.")
        return

    with dashboard_tab:
        sev_hist = [item["level"] for item in st.session_state.get("trace_severity_history", [])]
        if sev_hist:
            render_severity_distribution_chart(
                report,
                session_severities=sev_hist,
                height=210,
                theme=active_theme,
            )

    with investigation_tab:
        _render_investigation_workspace(report, theme=active_theme)
    with dependency_tab:
        _render_dependency_map_tab(report, theme=active_theme)
    with evidence_tab:
        _render_evidence_explorer_tab(report, theme=active_theme)
    with timeline_tab:
        _render_timeline_tab(report, theme=active_theme)
    with approval_tab:
        _render_recommendations(
            report,
            plan,
            recorder,
            package=level2_package,
            package_recorder=package_recorder,
            theme=active_theme,
        )
    with report_tab:
        _render_report(
            report,
            report_json,
            package=level2_package,
            theme=active_theme,
        )


if __name__ == "__main__":
    main()
