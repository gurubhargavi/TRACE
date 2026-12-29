"""Theme-aware, real-data Altair charts for TRACE monitoring and investigations.

Every chart strictly reads validated backend models (MonitoringSnapshot and
InvestigationReport). Missing, zero-value, empty, and single-snapshot states
are rendered with crystal-clear honesty and consistent spacing.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime
from typing import Any

import streamlit as st

try:
    import altair as alt

    _HAS_ALTAIR = True
except ImportError:
    alt = None  # type: ignore[assignment]
    _HAS_ALTAIR = False

from backend.models.monitoring import MonitoringSnapshot
from backend.models.report import InvestigationReport
from frontend.theme import (
    chart_header_html,
    get_palette,
    normalize_theme,
    severity_color,
)


_UNIFORM_CHART_HEIGHT = 230


def _short_utc_label(iso_value: str) -> str:
    try:
        dt = datetime.fromisoformat(iso_value.replace("Z", "+00:00"))
        return dt.strftime("%H:%M:%S UTC")
    except ValueError:
        return iso_value


def _style_chart(chart: Any, *, height: int = _UNIFORM_CHART_HEIGHT, theme: str = "dark") -> Any:
    mode = normalize_theme(theme)
    if mode == "light":
        bg = "#ffffff"
        axis_label = "#1e293b"
        axis_title = "#475569"
        grid_color = "rgba(15, 23, 42, 0.09)"
        domain_color = "#cbd5e1"
        legend_label = "#1e293b"
        legend_title = "#475569"
        view_stroke = "#e2e8f0"
    else:
        bg = "rgba(10, 17, 32, 0.72)"
        axis_label = "#cbd5e1"
        axis_title = "#94a3b8"
        grid_color = "rgba(148, 163, 184, 0.13)"
        domain_color = "rgba(148, 163, 184, 0.25)"
        legend_label = "#e2e8f0"
        legend_title = "#94a3b8"
        view_stroke = "rgba(148, 163, 184, 0.14)"
    chart_font = "Inter, Segoe UI, Arial, sans-serif"
    return (
        chart.properties(height=height, width="container")
        .configure(
            font=chart_font,
            background=bg,
            padding={"left": 10, "right": 14, "top": 12, "bottom": 10},
        )
        .configure_view(stroke=view_stroke, strokeWidth=1)
        .configure_axis(
            labelColor=axis_label,
            titleColor=axis_title,
            labelFont=chart_font,
            titleFont=chart_font,
            gridColor=grid_color,
            domainColor=domain_color,
            tickColor=domain_color,
            labelFontSize=11,
            titleFontSize=11,
            titlePadding=8,
            labelPadding=6,
        )
        .configure_legend(
            labelColor=legend_label,
            titleColor=legend_title,
            labelFont=chart_font,
            titleFont=chart_font,
            orient="top",
            direction="horizontal",
            labelFontSize=11,
            symbolSize=90,
            padding=4,
        )
        .configure_title(font=chart_font)
        .configure_text(font=chart_font)
    )


def _render_missing_card(title: str, subtitle: str, *, theme: str = "dark") -> None:
    palette = get_palette(theme)
    st.markdown(
        chart_header_html(
            title,
            subtitle,
            status_label="Missing Data",
            status_hex=palette["slate"],
            theme=theme,
        ),
        unsafe_allow_html=True,
    )
    st.caption("No valid samples were returned for this metric; nothing is fabricated.")


def extract_snapshot_metrics(snapshot: MonitoringSnapshot) -> dict[str, float | None]:
    """Extract the 7 fixed Prometheus monitoring metrics from one snapshot."""
    totals: dict[str, float | None] = {
        "requests_5m": None,
        "failures_5m": None,
        "duration": None,
        "duration_baseline": None,
        "pipeline_success": None,
        "records_processed_5m": None,
        "queue_depth": None,
    }
    by_name: dict[str, list[float]] = {}
    for sig in snapshot.signals:
        by_name.setdefault(sig.metric_name, []).append(float(sig.value))
    for key in ("requests_5m", "failures_5m", "records_processed_5m", "queue_depth"):
        if by_name.get(key):
            totals[key] = sum(by_name[key])
    for key in ("duration", "duration_baseline"):
        if by_name.get(key):
            vals = by_name[key]
            totals[key] = sum(vals) / len(vals)
    if by_name.get("pipeline_success"):
        totals["pipeline_success"] = min(by_name["pipeline_success"])
    return totals


def _history_rows(history: list[MonitoringSnapshot]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for snap in history:
        m = extract_snapshot_metrics(snap)
        req = m["requests_5m"]
        fail = m["failures_5m"]
        fail_rate = (fail / req * 100.0) if (req is not None and req > 0 and fail is not None) else None
        iso_ts = snap.collected_at.isoformat()
        rows.append(
            {
                "timestamp": iso_ts,
                "time_label": _short_utc_label(iso_ts),
                "requests_5m": m["requests_5m"],
                "failures_5m": m["failures_5m"],
                "failure_rate_pct": fail_rate,
                "duration_ms": (m["duration"] * 1000.0) if m["duration"] is not None else None,
                "baseline_ms": (
                    m["duration_baseline"] * 1000.0 if m["duration_baseline"] is not None else None
                ),
                "queue_depth": m["queue_depth"],
                "pipeline_success": m["pipeline_success"],
                "records_processed_5m": m["records_processed_5m"],
                "status": snap.status,
                "signal_count": len(snap.signals),
            }
        )
    return rows


def render_monitoring_metric_chart(
    history: list[MonitoringSnapshot],
    field: str,
    title: str,
    y_title: str,
    color: str,
    *,
    subtitle: str = "",
    unit: str = "",
    discrete_binary: bool = False,
    height: int = _UNIFORM_CHART_HEIGHT,
    theme: str = "dark",
) -> None:
    """Render a card-framed, zero-aware real-data monitoring chart."""
    palette = get_palette(theme)
    rows = [row for row in _history_rows(history) if row.get(field) is not None]
    if not rows:
        _render_missing_card(title, subtitle or y_title, theme=theme)
        return

    all_zero = all(abs(float(r[field])) < 1e-9 for r in rows)
    latest_val = float(rows[-1][field])
    unit_suffix = f" {unit}" if unit else ""

    if discrete_binary:
        state_lbl = "PASS (1)" if latest_val >= 1 else "FAIL (0)"
        status_hex = palette["emerald"] if latest_val >= 1 else palette["crimson"]
        head_sub = subtitle or f"Latest observed state: {state_lbl}"
    elif all_zero:
        state_lbl = "Zero Observed"
        status_hex = palette["blue"]
        head_sub = f"{subtitle} · Observed value: 0{unit_suffix}" if subtitle else f"Observed value: 0{unit_suffix}"
    elif len(rows) == 1:
        state_lbl = "1 Real Snapshot"
        status_hex = color
        head_sub = (
            f"{subtitle} · Value: {latest_val:,.3g}{unit_suffix}"
            if subtitle
            else f"Observed value: {latest_val:,.3g}{unit_suffix}"
        )
    else:
        state_lbl = f"Session Trend ({len(rows)})"
        status_hex = palette["emerald"]
        head_sub = f"{subtitle} · Latest: {latest_val:,.3g}{unit_suffix}" if subtitle else f"Latest: {latest_val:,.3g}{unit_suffix}"

    st.markdown(
        chart_header_html(
            title,
            head_sub,
            status_label=state_lbl,
            status_hex=status_hex,
            theme=theme,
        ),
        unsafe_allow_html=True,
    )

    if not _HAS_ALTAIR:
        st.bar_chart({row["time_label"]: row[field] for row in rows})
        return

    source = alt.Data(values=rows)
    if discrete_binary:
        y_scale = alt.Scale(domain=[0, 1.15])
        y_axis = alt.Axis(values=[0, 1], labelExpr="datum.value === 1 ? 'PASS (1)' : 'FAIL (0)'")
    elif all_zero:
        y_scale = alt.Scale(domain=[0, 1])
        y_axis = alt.Axis(tickMinStep=1)
    else:
        max_val = max(float(r[field]) for r in rows)
        y_scale = alt.Scale(domain=[0, max_val * 1.28])
        y_axis = alt.Axis()

    bar_color = status_hex if discrete_binary else color
    if len(rows) == 1:
        if all_zero and not discrete_binary:
            # Show a clear baseline indicator + explicit "0" label instead of an invisible empty plot
            rule = (
                alt.Chart(source)
                .transform_calculate(zero_val="0")
                .mark_rule(color=color, strokeWidth=3, opacity=0.85)
                .encode(y=alt.Y("zero_val:Q", scale=y_scale))
            )
            pt = (
                alt.Chart(source)
                .mark_point(filled=True, size=180, color=color)
                .encode(
                    x=alt.X("time_label:N", title="Collected at (UTC)", axis=alt.Axis(labelAngle=0)),
                    y=alt.Y(f"{field}:Q", title=y_title, scale=y_scale, axis=y_axis),
                    tooltip=[
                        alt.Tooltip("timestamp:N", title="Timestamp (ISO)"),
                        alt.Tooltip(f"{field}:Q", title=y_title, format=",.3f"),
                        alt.Tooltip("status:N", title="Collection status"),
                    ],
                )
            )
            txt = (
                alt.Chart(source)
                .mark_text(dy=-18, fontWeight="bold", fontSize=12, color=palette["text_primary"])
                .encode(
                    x=alt.X("time_label:N"),
                    y=alt.Y(f"{field}:Q", scale=y_scale),
                    text=alt.value(f"0{unit_suffix} (observed)"),
                )
            )
            chart = rule + pt + txt
        else:
            bar = (
                alt.Chart(source)
                .mark_bar(color=bar_color, cornerRadiusTopLeft=6, cornerRadiusTopRight=6, size=62)
                .encode(
                    x=alt.X("time_label:N", title="Collected at (UTC)", axis=alt.Axis(labelAngle=0)),
                    y=alt.Y(f"{field}:Q", title=y_title, scale=y_scale, axis=y_axis),
                    tooltip=[
                        alt.Tooltip("timestamp:N", title="Timestamp (ISO)"),
                        alt.Tooltip(f"{field}:Q", title=y_title, format=",.3f"),
                        alt.Tooltip("status:N", title="Collection status"),
                    ],
                )
            )
            label_expr = (
                "'PASS (1)'" if (discrete_binary and latest_val >= 1) else "'FAIL (0)'" if discrete_binary else f"format(datum.{field}, ',.2~f')"
            )
            txt = (
                alt.Chart(source)
                .transform_calculate(val_lbl=label_expr)
                .mark_text(dy=-10, fontWeight="bold", fontSize=11.5, color=palette["text_primary"])
                .encode(
                    x=alt.X("time_label:N"),
                    y=alt.Y(f"{field}:Q", scale=y_scale),
                    text="val_lbl:N",
                )
            )
            chart = bar + txt
    else:
        base = alt.Chart(source).encode(
            x=alt.X("timestamp:T", title="Collected at (UTC)", axis=alt.Axis(format="%H:%M:%S")),
            tooltip=[
                alt.Tooltip("timestamp:T", title="Collected at", format="%Y-%m-%d %H:%M:%S UTC"),
                alt.Tooltip(f"{field}:Q", title=y_title, format=",.3f"),
                alt.Tooltip("status:N", title="Collection status"),
            ],
        )
        area = base.mark_area(opacity=0.16, color=bar_color, line=False).encode(
            y=alt.Y(f"{field}:Q", title=y_title, scale=y_scale, axis=y_axis)
        )
        line = base.mark_line(
            color=bar_color,
            strokeWidth=2.5,
            interpolate="step-after" if discrete_binary else "monotone",
            point=alt.OverlayMarkDef(color=bar_color, size=62),
        ).encode(y=alt.Y(f"{field}:Q", title=y_title, scale=y_scale, axis=y_axis))
        chart = area + line

    st.altair_chart(_style_chart(chart, height=height, theme=theme), width="stretch")


def render_latency_vs_baseline_chart(
    history: list[MonitoringSnapshot],
    *,
    height: int = _UNIFORM_CHART_HEIGHT,
    theme: str = "dark",
) -> None:
    """Compare observed request duration against supplied baseline (ms)."""
    palette = get_palette(theme)
    long_rows: list[dict[str, Any]] = []
    for row in _history_rows(history):
        if row["duration_ms"] is not None:
            long_rows.append(
                {
                    "timestamp": row["timestamp"],
                    "time_label": row["time_label"],
                    "series": "Observed Duration",
                    "value_ms": row["duration_ms"],
                }
            )
        if row["baseline_ms"] is not None:
            long_rows.append(
                {
                    "timestamp": row["timestamp"],
                    "time_label": row["time_label"],
                    "series": "Baseline Mean",
                    "value_ms": row["baseline_ms"],
                }
            )
    if not long_rows:
        _render_missing_card(
            "Request Duration vs Baseline",
            "Duration and rolling baseline mean (ms)",
            theme=theme,
        )
        return

    distinct_times = {r["timestamp"] for r in long_rows}
    all_zero = all(abs(float(r["value_ms"])) < 1e-9 for r in long_rows)
    if all_zero:
        status_label, status_hex = "Zero Observed", palette["blue"]
    elif len(distinct_times) == 1:
        status_label, status_hex = "1 Real Snapshot", palette["cyan"]
    else:
        status_label, status_hex = f"Session Trend ({len(distinct_times)})", palette["emerald"]

    st.markdown(
        chart_header_html(
            "Request Duration vs Baseline",
            "Latest request duration compared to mean successful baseline (ms)",
            status_label=status_label,
            status_hex=status_hex,
            theme=theme,
        ),
        unsafe_allow_html=True,
    )

    if not _HAS_ALTAIR:
        st.dataframe(long_rows, width="stretch", hide_index=True)
        return

    source = alt.Data(values=long_rows)
    color_scale = alt.Scale(
        domain=["Observed Duration", "Baseline Mean"],
        range=[palette["cyan"], palette["violet"]],
    )
    y_scale = alt.Scale(domain=[0, 1]) if all_zero else alt.Scale(zero=True, nice=True)
    if len(distinct_times) == 1:
        if all_zero:
            pt = (
                alt.Chart(source)
                .mark_point(filled=True, size=180)
                .encode(
                    x=alt.X("series:N", title="", axis=alt.Axis(labelAngle=0)),
                    y=alt.Y("value_ms:Q", title="Milliseconds (ms)", scale=y_scale),
                    color=alt.Color("series:N", scale=color_scale, legend=None),
                    tooltip=[
                        alt.Tooltip("series:N", title="Series"),
                        alt.Tooltip("value_ms:Q", title="Duration (ms)", format=",.3f"),
                        alt.Tooltip("timestamp:N", title="Timestamp (ISO)"),
                    ],
                )
            )
            txt = (
                alt.Chart(source)
                .mark_text(dy=-18, fontWeight="bold", fontSize=11.5, color=palette["text_primary"])
                .encode(
                    x=alt.X("series:N"),
                    y=alt.Y("value_ms:Q", scale=y_scale),
                    text=alt.value("0 ms"),
                )
            )
            chart = pt + txt
        else:
            bar = (
                alt.Chart(source)
                .mark_bar(cornerRadiusTopLeft=6, cornerRadiusTopRight=6, size=56)
                .encode(
                    x=alt.X("series:N", title="", axis=alt.Axis(labelAngle=0)),
                    y=alt.Y("value_ms:Q", title="Milliseconds (ms)", scale=y_scale),
                    color=alt.Color("series:N", scale=color_scale, legend=None),
                    tooltip=[
                        alt.Tooltip("series:N", title="Series"),
                        alt.Tooltip("value_ms:Q", title="Duration (ms)", format=",.3f"),
                        alt.Tooltip("timestamp:N", title="Timestamp (ISO)"),
                    ],
                )
            )
            txt = (
                alt.Chart(source)
                .mark_text(dy=-10, fontWeight="bold", fontSize=11.5, color=palette["text_primary"])
                .encode(
                    x=alt.X("series:N"),
                    y=alt.Y("value_ms:Q", scale=y_scale),
                    text=alt.Text("value_ms:Q", format=",.2f"),
                )
            )
            chart = bar + txt
    else:
        chart = (
            alt.Chart(source)
            .mark_line(strokeWidth=2.5, point=alt.OverlayMarkDef(size=58))
            .encode(
                x=alt.X("timestamp:T", title="Collected at (UTC)", axis=alt.Axis(format="%H:%M:%S")),
                y=alt.Y("value_ms:Q", title="Milliseconds (ms)", scale=y_scale),
                color=alt.Color("series:N", scale=color_scale, title=""),
                strokeDash=alt.StrokeDash("series:N", legend=None),
                tooltip=[
                    alt.Tooltip("timestamp:T", title="Collected at", format="%Y-%m-%d %H:%M:%S UTC"),
                    alt.Tooltip("series:N", title="Series"),
                    alt.Tooltip("value_ms:Q", title="Duration (ms)", format=",.3f"),
                ],
            )
        )
    st.altair_chart(_style_chart(chart, height=height, theme=theme), width="stretch")


def render_confidence_chart(
    report: InvestigationReport,
    *,
    height: int = 220,
    theme: str = "dark",
) -> None:
    """Compare heuristic detection, classification, and root-cause confidence."""
    palette = get_palette(theme)
    inv = report.investigation
    rows = []
    for label, conf in (
        ("Detection", inv.detection_confidence),
        ("Classification", inv.classification_confidence),
        ("Root Cause", inv.root_cause_confidence),
    ):
        if conf is not None:
            rows.append(
                {
                    "dimension": label,
                    "score": float(conf.score),
                    "band": conf.band,
                    "methodology": conf.methodology,
                }
            )
    if not rows:
        _render_missing_card("Heuristic Confidence Scores", "0–100 scale (not calibrated)", theme=theme)
        return
    st.markdown(
        chart_header_html(
            "Heuristic Confidence Scores",
            "0–100 transparent heuristic scale — not calibrated probabilities",
            status_label="Uncalibrated",
            status_hex=palette["indigo"],
            theme=theme,
        ),
        unsafe_allow_html=True,
    )
    if not _HAS_ALTAIR:
        st.dataframe(rows, width="stretch", hide_index=True)
        return

    color_scale = alt.Scale(
        domain=["high", "medium", "low"],
        range=[palette["emerald"], palette["amber"], palette["crimson"]],
    )
    bar = (
        alt.Chart(alt.Data(values=rows))
        .mark_bar(cornerRadiusEnd=6, height=24)
        .encode(
            x=alt.X("score:Q", scale=alt.Scale(domain=[0, 100]), title="Heuristic Score"),
            y=alt.Y("dimension:N", sort=None, title=""),
            color=alt.Color("band:N", scale=color_scale, title="Band"),
            tooltip=[
                alt.Tooltip("dimension:N", title="Dimension"),
                alt.Tooltip("score:Q", title="Score", format=".0f"),
                alt.Tooltip("band:N", title="Band"),
                alt.Tooltip("methodology:N", title="Methodology"),
            ],
        )
    )
    txt = (
        alt.Chart(alt.Data(values=rows))
        .mark_text(align="left", dx=6, fontSize=11, fontWeight="bold", color=palette["text_primary"])
        .encode(
            x=alt.X("score:Q", scale=alt.Scale(domain=[0, 100])),
            y=alt.Y("dimension:N", sort=None),
            text=alt.Text("score:Q", format=".0f"),
        )
    )
    st.altair_chart(_style_chart(bar + txt, height=height, theme=theme), width="stretch")


def render_severity_distribution_chart(
    report: InvestigationReport,
    *,
    session_severities: list[str] | None = None,
    height: int = 215,
    theme: str = "dark",
) -> None:
    """Display severity distribution from real backend severity levels in this session."""
    palette = get_palette(theme)
    levels = ["SEV-1", "SEV-2", "SEV-3", "SEV-4", "INFORMATIONAL"]
    if session_severities:
        counts = Counter(level.upper() for level in session_severities)
        sub = f"Counts across {len(session_severities)} actual investigation(s) in this session"
    elif report.investigation.severity is not None:
        counts = Counter([report.investigation.severity.level.upper()])
        sub = "Current investigation severity tier"
    else:
        _render_missing_card("Severity Distribution", "No severity assessment available", theme=theme)
        return

    st.markdown(
        chart_header_html(
            "Session Severity Distribution",
            sub,
            status_label=f"{sum(counts.values())} Run(s)",
            status_hex=palette["blue"],
            theme=theme,
        ),
        unsafe_allow_html=True,
    )
    rows = [{"level": lvl, "count": counts.get(lvl, 0)} for lvl in levels]
    if not _HAS_ALTAIR:
        st.dataframe(rows, width="stretch", hide_index=True)
        return
    color_scale = alt.Scale(
        domain=levels,
        range=[severity_color(lvl, theme) for lvl in levels],
    )
    max_c = max(1, max(r["count"] for r in rows))
    chart = (
        alt.Chart(alt.Data(values=rows))
        .transform_filter("datum.count > 0")
        .mark_bar(cornerRadiusTopLeft=6, cornerRadiusTopRight=6, size=44)
        .encode(
            x=alt.X(
                "level:N",
                scale=alt.Scale(domain=levels),
                sort=levels,
                title="",
                axis=alt.Axis(labelAngle=0),
            ),
            y=alt.Y("count:Q", title="Incidents", scale=alt.Scale(domain=[0, max_c + 1]), axis=alt.Axis(tickMinStep=1)),
            color=alt.Color("level:N", scale=color_scale, legend=None),
            tooltip=[
                alt.Tooltip("level:N", title="Severity"),
                alt.Tooltip("count:Q", title="Count"),
            ],
        )
    )
    st.altair_chart(_style_chart(chart, height=height, theme=theme), width="stretch")
    st.caption("Severity levels without a bar have zero investigations in this session.")


def render_evidence_steps_chart(
    report: InvestigationReport,
    *,
    height: int = 220,
    theme: str = "dark",
) -> None:
    """Visualize adaptive investigation tool steps and evidence retrieved per step."""
    palette = get_palette(theme)
    plan = report.investigation.investigation_plan
    if plan is None or not plan.steps:
        _render_missing_card("Adaptive Tool Steps", "Evidence collected per allowlisted tool", theme=theme)
        return
    st.markdown(
        chart_header_html(
            "Evidence Collected per Tool Step",
            f"Stop reason: {plan.stop_reason} · {plan.evidence_record_count} unique record(s)",
            status_label=f"{len(plan.steps)} Step(s)",
            status_hex=palette["cyan"],
            theme=theme,
        ),
        unsafe_allow_html=True,
    )
    rows = [
        {
            "step": f"#{step.step_number} {step.tool_name}",
            "step_number": step.step_number,
            "evidence_returned": len(step.evidence_ids),
            "new_evidence": len(step.new_evidence_ids),
            "status": step.status,
            "reason": step.selection_reason,
        }
        for step in plan.steps
    ]
    if not _HAS_ALTAIR:
        st.dataframe(rows, width="stretch", hide_index=True)
        return
    ordered_steps = [row["step"] for row in rows]
    color_scale = alt.Scale(
        domain=["succeeded", "failed"],
        range=[palette["cyan"], palette["crimson"]],
    )
    chart = (
        alt.Chart(alt.Data(values=rows))
        .mark_bar(cornerRadiusEnd=5, height=22)
        .encode(
            x=alt.X("evidence_returned:Q", title="Evidence Records", axis=alt.Axis(tickMinStep=1)),
            y=alt.Y("step:N", sort=ordered_steps, title=""),
            color=alt.Color("status:N", scale=color_scale, title="Step Status"),
            tooltip=[
                alt.Tooltip("step:N", title="Tool Step"),
                alt.Tooltip("status:N", title="Status"),
                alt.Tooltip("evidence_returned:Q", title="Returned"),
                alt.Tooltip("new_evidence:Q", title="Newly Added"),
                alt.Tooltip("reason:N", title="Selection Reason"),
            ],
        )
    )
    st.altair_chart(_style_chart(chart, height=height, theme=theme), width="stretch")


def render_evidence_quality_chart(
    report: InvestigationReport,
    *,
    height: int = 215,
    theme: str = "dark",
) -> None:
    """Visualize per-record heuristic evidence quality scores."""
    palette = get_palette(theme)
    quality = report.investigation.evidence_quality
    if quality is None or not quality.assessments:
        _render_missing_card("Per-Record Evidence Quality", "Heuristic quality factors (0–100)", theme=theme)
        return
    st.markdown(
        chart_header_html(
            "Per-Record Evidence Quality",
            f"Overall: {quality.overall_level.upper()} ({quality.overall_score:.0f}/100) · heuristic, uncalibrated",
            status_label=f"{len(quality.assessments)} Record(s)",
            status_hex=palette["emerald"] if quality.overall_level == "high" else palette["amber"],
            theme=theme,
        ),
        unsafe_allow_html=True,
    )
    rows = [
        {
            "evidence_id": item.evidence_id[:26],
            "score": float(item.score),
            "level": item.level,
            "factors": "; ".join(item.factors),
        }
        for item in quality.assessments[:24]
    ]
    if not _HAS_ALTAIR:
        st.dataframe(rows, width="stretch", hide_index=True)
        return
    color_scale = alt.Scale(
        domain=["high", "medium", "low"],
        range=[palette["emerald"], palette["amber"], palette["crimson"]],
    )
    chart = (
        alt.Chart(alt.Data(values=rows))
        .mark_bar(cornerRadiusTopLeft=5, cornerRadiusTopRight=5, size=36)
        .encode(
            x=alt.X("evidence_id:N", title="Evidence ID", axis=alt.Axis(labelAngle=-18 if len(rows) > 4 else 0)),
            y=alt.Y("score:Q", scale=alt.Scale(domain=[0, 100]), title="Quality Score"),
            color=alt.Color("level:N", scale=color_scale, title="Level"),
            tooltip=[
                alt.Tooltip("evidence_id:N", title="Evidence ID"),
                alt.Tooltip("score:Q", title="Score", format=".0f"),
                alt.Tooltip("level:N", title="Level"),
                alt.Tooltip("factors:N", title="Factors"),
            ],
        )
    )
    st.altair_chart(_style_chart(chart, height=height, theme=theme), width="stretch")


def render_dependency_impact_chart(
    report: InvestigationReport,
    *,
    height: int = 215,
    theme: str = "dark",
) -> None:
    """Show counts of explicit vs inferred relationships and component roles."""
    palette = get_palette(theme)
    causal = report.investigation.causal_analysis
    if causal is None:
        _render_missing_card("Dependency & Impact Breakdown", "No dependency analysis available", theme=theme)
        return
    explicit = sum(1 for r in causal.dependency_relationships if r.assessment == "explicitly_recorded")
    inferred = sum(1 for r in causal.dependency_relationships if r.assessment == "inferred_transitive")
    upstream = sum(1 for c in causal.affected_components if c.role == "potential_upstream_contributor")
    downstream = sum(1 for c in causal.affected_components if c.role == "potential_downstream_impact")
    reported = sum(1 for c in causal.affected_components if c.role == "reported_incident_component")
    rows = [
        {"category": "Explicit Edges", "count": explicit, "kind": "relationship"},
        {"category": "Inferred Edges", "count": inferred, "kind": "relationship"},
        {"category": "Upstream Potential", "count": upstream, "kind": "component"},
        {"category": "Reported Component", "count": reported, "kind": "component"},
        {"category": "Downstream Potential", "count": downstream, "kind": "component"},
    ]
    if all(r["count"] == 0 for r in rows):
        _render_missing_card("Dependency & Impact Breakdown", "No edges or components returned", theme=theme)
        return
    st.markdown(
        chart_header_html(
            "Dependency & Impact Breakdown",
            "Counts strictly derived from dependencies.inspect & incident metadata",
            status_label=f"{explicit + inferred} Edge(s)",
            status_hex=palette["cyan"] if (explicit + inferred) else palette["slate"],
            theme=theme,
        ),
        unsafe_allow_html=True,
    )
    if not _HAS_ALTAIR:
        st.dataframe(rows, width="stretch", hide_index=True)
        return
    color_scale = alt.Scale(
        domain=["relationship", "component"],
        range=[palette["cyan"], palette["violet"]],
    )
    chart = (
        alt.Chart(alt.Data(values=rows))
        .transform_filter("datum.count > 0")
        .mark_bar(cornerRadiusEnd=5, height=20)
        .encode(
            x=alt.X(
                "count:Q",
                scale=alt.Scale(domain=[0, max(row["count"] for row in rows)]),
                title="Count",
                axis=alt.Axis(tickMinStep=1),
                stack=None,
            ),
            y=alt.Y(
                "category:N",
                scale=alt.Scale(domain=[row["category"] for row in rows]),
                sort=None,
                title="",
            ),
            color=alt.Color("kind:N", scale=color_scale, title="Type"),
            tooltip=[
                alt.Tooltip("category:N", title="Metric"),
                alt.Tooltip("count:Q", title="Count"),
            ],
        )
    )
    st.altair_chart(_style_chart(chart, height=height, theme=theme), width="stretch")
    st.caption("Categories without a bar have zero recorded edges or component impact.")


def render_timeline_scatter_chart(
    report: InvestigationReport,
    *,
    height: int = 210,
    theme: str = "dark",
) -> None:
    """Plot source-timestamped timeline events chronologically (missing timestamps excluded)."""
    palette = get_palette(theme)
    causal = report.investigation.causal_analysis
    if causal is None or not causal.timeline:
        _render_missing_card("Event Timeline Scatter", "Source-timestamped events", theme=theme)
        return
    dated = [
        {
            "timestamp": event.timestamp.isoformat(),
            "event_type": event.event_type,
            "evidence": ", ".join(event.evidence_ids),
            "summary": event.summary[:160],
        }
        for event in causal.timeline
        if event.timestamp is not None
    ]
    missing_count = sum(1 for event in causal.timeline if event.timestamp is None)
    if not dated:
        _render_missing_card(
            "Event Timeline Scatter",
            f"All {missing_count} event(s) are missing source timestamps",
            theme=theme,
        )
        return
    st.markdown(
        chart_header_html(
            "Source-Timestamped Events",
            "Chronological source clocks (unverified; missing timestamps excluded)",
            status_label=f"{len(dated)} Dated",
            status_hex=palette["blue"],
            theme=theme,
        ),
        unsafe_allow_html=True,
    )
    if not _HAS_ALTAIR:
        st.dataframe(dated, width="stretch", hide_index=True)
        return
    color_scale = alt.Scale(
        domain=["signal", "state_change", "finding", "evidence"],
        range=[palette["crimson"], palette["amber"], palette["cyan"], palette["indigo"]],
    )
    chart = (
        alt.Chart(alt.Data(values=dated))
        .mark_circle(size=150, opacity=0.92)
        .encode(
            x=alt.X("timestamp:T", title="Source Timestamp (UTC)", axis=alt.Axis(format="%H:%M:%S")),
            y=alt.Y("event_type:N", title="Event Type"),
            color=alt.Color("event_type:N", scale=color_scale, title="Type"),
            tooltip=[
                alt.Tooltip("timestamp:T", title="Source Timestamp", format="%Y-%m-%d %H:%M:%S UTC"),
                alt.Tooltip("event_type:N", title="Type"),
                alt.Tooltip("evidence:N", title="Evidence IDs"),
                alt.Tooltip("summary:N", title="Summary"),
            ],
        )
    )
    st.altair_chart(_style_chart(chart, height=height, theme=theme), width="stretch")
    if missing_count:
        st.caption(
            f"{missing_count} event(s) had missing timestamps and are excluded from the chronological axis."
        )


def render_range_series_chart(
    series: list[dict[str, Any]],
    title: str,
    y_title: str,
    color: str,
    *,
    subtitle: str = "",
    scale_factor: float = 1.0,
    height: int = _UNIFORM_CHART_HEIGHT,
    theme: str = "dark",
) -> None:
    """Render a real Prometheus /api/v1/query_range time series."""
    palette = get_palette(theme)
    if not series:
        _render_missing_card(title, subtitle or y_title, theme=theme)
        return
    rows = [
        {"timestamp": str(pt["timestamp"]), "value": float(pt["value"]) * scale_factor}
        for pt in series
    ]
    latest = rows[-1]["value"]
    st.markdown(
        chart_header_html(
            title,
            f"{subtitle} · {len(rows)} real range point(s) · Latest: {latest:,.3g}"
            if subtitle
            else f"{len(rows)} real range point(s) · Latest: {latest:,.3g}",
            status_label="Prometheus Range",
            status_hex=palette["emerald"],
            theme=theme,
        ),
        unsafe_allow_html=True,
    )
    if not _HAS_ALTAIR:
        st.line_chart({r["timestamp"]: r["value"] for r in rows})
        return
    source = alt.Data(values=rows)
    base = alt.Chart(source).encode(
        x=alt.X("timestamp:T", title="Timestamp (UTC)", axis=alt.Axis(format="%H:%M:%S")),
        tooltip=[
            alt.Tooltip("timestamp:T", title="Time (UTC)", format="%Y-%m-%d %H:%M:%S UTC"),
            alt.Tooltip("value:Q", title=y_title, format=",.3f"),
        ],
    )
    area = base.mark_area(opacity=0.16, color=color, line=False).encode(
        y=alt.Y("value:Q", title=y_title, scale=alt.Scale(zero=True, nice=True))
    )
    line = base.mark_line(color=color, strokeWidth=2.4, interpolate="monotone").encode(
        y=alt.Y("value:Q", title=y_title, scale=alt.Scale(zero=True, nice=True))
    )
    st.altair_chart(_style_chart(area + line, height=height, theme=theme), width="stretch")
