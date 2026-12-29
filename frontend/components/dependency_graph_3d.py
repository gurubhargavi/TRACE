"""Interactive, zero-CDN 3D-projected dependency topology visualization.

Supports both Dark and Light enterprise themes, auto-fits camera framing to
real backend nodes, prevents label overlap, and strictly refuses to fabricate
service nodes or relationships.
"""

from __future__ import annotations

import json
import math
from typing import Any

import streamlit.components.v1 as components

from backend.models.report import InvestigationReport
from backend.security.redaction import redact_text
from frontend.theme import esc, get_palette, normalize_theme, severity_color


def _safe_json_for_script(payload: dict[str, Any]) -> str:
    """Serialize JSON safely for inline HTML <script> embedding."""
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    return (
        raw.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def build_dependency_graph_payload(
    report: InvestigationReport,
    *,
    theme: str = "dark",
) -> dict[str, Any]:
    """Derive a strictly evidence-backed 3D graph payload from an InvestigationReport."""
    mode = normalize_theme(theme)
    palette = get_palette(mode)
    investigation = report.investigation
    causal = investigation.causal_analysis
    if causal is None:
        return {
            "has_graph": False,
            "has_edges": False,
            "empty_reason": "No causal or dependency analysis was produced for this investigation.",
            "nodes": [],
            "edges": [],
            "severity": investigation.severity.level if investigation.severity else "UNASSESSED",
            "detection_status": investigation.detection.status if investigation.detection else "unknown",
            "truncated": False,
            "theme": mode,
        }

    relationships = causal.dependency_relationships
    affected = causal.affected_components
    if not relationships and not affected:
        return {
            "has_graph": False,
            "has_edges": False,
            "empty_reason": (
                "No explicit dependency edges or reported component metadata were returned "
                "by read-only evidence tools."
            ),
            "nodes": [],
            "edges": [],
            "severity": investigation.severity.level if investigation.severity else "UNASSESSED",
            "detection_status": investigation.detection.status if investigation.detection else "unknown",
            "truncated": bool(causal.dependency_analysis_truncated),
            "theme": mode,
        }

    # Index redacted evidence excerpts by evidence_id for node inspector details
    evidence_lookup: dict[str, dict[str, str]] = {}
    for tool_result in investigation.tool_results:
        for ref in tool_result.evidence:
            evidence_lookup[ref.evidence_id] = {
                "id": redact_text(ref.evidence_id),
                "type": ref.evidence_type,
                "source": redact_text(ref.source or "Not provided"),
                "timestamp": ref.timestamp.isoformat() if ref.timestamp else "Missing",
                "excerpt": redact_text(ref.excerpt)[:360],
                "tool": tool_result.tool_name,
            }

    severity_level = investigation.severity.level if investigation.severity else "UNASSESSED"
    detection_status = investigation.detection.status if investigation.detection else "unknown"
    root_cause_assessment = causal.root_cause.assessment
    root_cause_category = causal.root_cause.category

    affected_by_name = {item.component: item for item in affected}
    reported_name = next(
        (item.component for item in affected if item.role == "reported_incident_component"),
        None,
    )

    # Collect unique component names strictly from actual backend objects
    node_names: list[str] = []
    seen: set[str] = set()
    for item in affected:
        if item.component not in seen:
            seen.add(item.component)
            node_names.append(item.component)
    for rel in relationships:
        for name in (rel.upstream_component, rel.downstream_component):
            if name not in seen:
                seen.add(name)
                node_names.append(name)

    upstream_set: set[str] = set()
    downstream_set: set[str] = set()
    for item in affected:
        if item.role == "potential_upstream_contributor":
            upstream_set.add(item.component)
        elif item.role == "potential_downstream_impact":
            downstream_set.add(item.component)
    for rel in relationships:
        if reported_name:
            if rel.downstream_component == reported_name:
                upstream_set.add(rel.upstream_component)
            if rel.upstream_component == reported_name:
                downstream_set.add(rel.downstream_component)

    # Deterministic 3D layered placement (centered cleanly around origin)
    tier_buckets: dict[int, list[str]] = {-1: [], 0: [], 1: [], 2: []}
    for name in node_names:
        if name == reported_name:
            tier_buckets[0].append(name)
        elif name in upstream_set and name not in downstream_set:
            tier_buckets[-1].append(name)
        elif name in downstream_set and name not in upstream_set:
            tier_buckets[1].append(name)
        else:
            tier_buckets[2].append(name)

    coords: dict[str, tuple[float, float, float]] = {}
    is_single_node = len(node_names) == 1
    for tier, names in tier_buckets.items():
        if not names:
            continue
        count = len(names)
        if tier == 0:
            for idx, name in enumerate(names):
                coords[name] = (0.0, 0.0 if is_single_node else 18.0 + idx * 24.0, 0.0)
        elif tier == -1:
            for idx, name in enumerate(names):
                spread = (idx - (count - 1) / 2.0) * 0.72
                coords[name] = (
                    -185.0 + math.cos(spread) * 18.0,
                    -10.0 + math.sin(spread) * 52.0,
                    math.sin(spread) * 135.0,
                )
        elif tier == 1:
            for idx, name in enumerate(names):
                spread = (idx - (count - 1) / 2.0) * 0.72
                coords[name] = (
                    185.0 - math.cos(spread) * 18.0,
                    -6.0 + math.sin(spread) * 52.0,
                    math.sin(spread) * 135.0,
                )
        else:
            for idx, name in enumerate(names):
                angle = (2.0 * math.pi * idx) / max(count, 1)
                coords[name] = (
                    math.cos(angle) * 120.0,
                    -48.0 + (idx % 2) * 34.0,
                    math.sin(angle) * 145.0,
                )

    rel_ev_by_node: dict[str, set[str]] = {name: set() for name in node_names}
    for rel in relationships:
        rel_ev_by_node[rel.upstream_component].update(rel.evidence_ids)
        rel_ev_by_node[rel.downstream_component].update(rel.evidence_ids)

    nodes_payload: list[dict[str, Any]] = []
    for name in node_names:
        comp = affected_by_name.get(name)
        role = comp.role if comp else "evidence_linked_component"
        impact = comp.impact if comp else "potential"
        explanation = (
            redact_text(comp.explanation)
            if comp
            else "Component appeared in explicit or transitive dependency evidence returned by dependencies.inspect."
        )
        ev_ids = sorted(set(comp.evidence_ids if comp else ()) | rel_ev_by_node.get(name, set()))
        if name == reported_name and root_cause_assessment in {"probable", "possible"}:
            ev_ids = sorted(set(ev_ids) | set(causal.root_cause.supporting_evidence_ids))

        is_suspected_root = (
            name == reported_name
            and root_cause_category not in {"unknown", "healthy_system"}
            and root_cause_assessment in {"probable", "possible"}
            and detection_status in {"confirmed_incident", "potential_incident", "anomaly"}
        )
        if detection_status == "normal" and name == reported_name:
            state = "healthy"
            color = palette["emerald"]
            pulse = False
        elif is_suspected_root:
            state = "failing" if detection_status == "confirmed_incident" else "degraded"
            color = severity_color(severity_level, mode)
            pulse = True
        elif name == reported_name and detection_status in {"confirmed_incident", "potential_incident", "anomaly"}:
            state = "failing" if detection_status == "confirmed_incident" else "degraded"
            color = severity_color(severity_level, mode)
            pulse = True
        elif role == "potential_upstream_contributor":
            state = "degraded" if relationships else "unknown"
            color = palette["violet"]
            pulse = False
        elif role == "potential_downstream_impact":
            state = "affected"
            color = palette["amber"]
            pulse = False
        else:
            state = "unknown"
            color = palette["blue"]
            pulse = False

        x, y, z = coords.get(name, (0.0, 0.0, 0.0))
        nodes_payload.append(
            {
                "id": name,
                "label": redact_text(name),
                "role": role,
                "impact": impact,
                "state": state,
                "is_root_candidate": is_suspected_root,
                "root_assessment": root_cause_assessment if name == reported_name else None,
                "root_category": root_cause_category if name == reported_name else None,
                "severity": severity_level if name == reported_name else None,
                "color": color,
                "pulse": pulse,
                "explanation": explanation,
                "x": round(x, 2),
                "y": round(y, 2),
                "z": round(z, 2),
                "evidence_ids": [redact_text(eid) for eid in ev_ids],
                "evidence": [evidence_lookup[eid] for eid in ev_ids if eid in evidence_lookup][:8],
            }
        )

    edges_payload: list[dict[str, Any]] = []
    for idx, rel in enumerate(relationships):
        is_explicit = rel.assessment == "explicitly_recorded"
        edges_payload.append(
            {
                "id": f"edge-{idx}",
                "source": rel.upstream_component,
                "target": rel.downstream_component,
                "assessment": rel.assessment,
                "confirmed": is_explicit,
                "color": palette["cyan"] if is_explicit else palette["violet"],
                "evidence_ids": [redact_text(eid) for eid in rel.evidence_ids],
            }
        )

    return {
        "has_graph": True,
        "has_edges": bool(edges_payload),
        "is_single_node": is_single_node,
        "empty_reason": "",
        "single_node_notice": (
            ""
            if edges_payload
            else (
                "No explicit upstream/downstream dependency edges were returned by "
                "dependencies.inspect. Showing the reported incident component only; "
                "no relationships are fabricated."
            )
        ),
        "nodes": nodes_payload,
        "edges": edges_payload,
        "severity": severity_level,
        "detection_status": detection_status,
        "root_cause_category": root_cause_category,
        "root_cause_assessment": root_cause_assessment,
        "truncated": bool(causal.dependency_analysis_truncated),
        "theme": mode,
    }


def _theme_tokens(mode: str) -> dict[str, str]:
    if mode == "light":
        return {
            "body_bg": "#f4f7fb",
            "shell_border": "#cbd5e1",
            "viewport_bg": "radial-gradient(880px 460px at 46% 44%, #ffffff 0%, #eef3f9 62%, #e3ebf5 100%)",
            "center_glow_a": "rgba(2, 132, 199, 0.08)",
            "center_glow_b": "rgba(79, 70, 229, 0.04)",
            "center_glow_c": "rgba(244, 247, 251, 0)",
            "grid_major": "rgba(2, 132, 199, 0.20)",
            "grid_minor": "rgba(15, 23, 42, 0.08)",
            "stem": "rgba(15, 23, 42, 0.20)",
            "pedestal": "rgba(2, 132, 199, 0.22)",
            "pedestal_tick": "rgba(15, 23, 42, 0.20)",
            "hud_bg": "rgba(255, 255, 255, 0.92)",
            "hud_border": "#cbd5e1",
            "hud_text": "#1e293b",
            "btn_bg": "#ffffff",
            "btn_border": "#cbd5e1",
            "btn_text": "#0f172a",
            "btn_hover_bg": "#e0f2fe",
            "btn_hover_border": "#0284c7",
            "btn_active_bg": "rgba(2, 132, 199, 0.14)",
            "btn_active_text": "#0369a1",
            "inspector_bg": "#ffffff",
            "inspector_border": "#d6dfeb",
            "text_primary": "#0f172a",
            "text_sec": "#334155",
            "text_mut": "#64748b",
            "box_bg": "#f8fafc",
            "box_border": "#e2e8f0",
            "ev_bg": "#f1f5f9",
            "label_bg": "rgba(255, 255, 255, 0.94)",
            "label_border": "#cbd5e1",
            "label_text": "#0f172a",
            "selected_ring": "#0f172a",
            "sphere_dark_stop": "#334155",
            "notice_bg": "rgba(255, 251, 235, 0.95)",
            "notice_border": "#f59e0b",
            "notice_text": "#92400e",
            "legend_bg": "rgba(255, 255, 255, 0.92)",
            "legend_text": "#334155",
            "edge_explicit": "#0284c7",
            "edge_explicit_soft": "rgba(2, 132, 199, 0.56)",
            "edge_explicit_focus": "rgba(2, 132, 199, 0.96)",
            "edge_inferred": "#6d28d9",
            "edge_inferred_soft": "rgba(109, 40, 217, 0.48)",
            "edge_inferred_focus": "rgba(109, 40, 217, 0.95)",
            "pulse_explicit": "#0284c7",
            "pulse_inferred": "#7c3aed",
            "accent_dot": "#0284c7",
            "ins_head": "#0369a1",
            "ev_id": "#0369a1",
            "shadow": "0 4px 16px rgba(15, 23, 42, 0.08)",
        }
    return {
        "body_bg": "#060b16",
        "shell_border": "rgba(148, 163, 184, 0.20)",
        "viewport_bg": "radial-gradient(900px 480px at 44% 42%, rgba(34, 211, 238, 0.09), rgba(6, 11, 22, 0.98) 72%)",
        "center_glow_a": "rgba(34, 211, 238, 0.07)",
        "center_glow_b": "rgba(129, 140, 248, 0.03)",
        "center_glow_c": "rgba(6, 11, 22, 0)",
        "grid_major": "rgba(56, 189, 248, 0.18)",
        "grid_minor": "rgba(148, 163, 184, 0.07)",
        "stem": "rgba(148, 163, 184, 0.22)",
        "pedestal": "rgba(56, 189, 248, 0.28)",
        "pedestal_tick": "rgba(148, 163, 184, 0.28)",
        "hud_bg": "rgba(9, 15, 29, 0.88)",
        "hud_border": "rgba(148, 163, 184, 0.24)",
        "hud_text": "#cbd5e1",
        "btn_bg": "rgba(11, 19, 36, 0.90)",
        "btn_border": "rgba(148, 163, 184, 0.26)",
        "btn_text": "#e2e8f0",
        "btn_hover_bg": "rgba(14, 116, 144, 0.35)",
        "btn_hover_border": "rgba(34, 211, 238, 0.72)",
        "btn_active_bg": "rgba(34, 211, 238, 0.16)",
        "btn_active_text": "#67e8f9",
        "inspector_bg": "linear-gradient(180deg, rgba(11, 19, 36, 0.97), rgba(7, 13, 27, 0.99))",
        "inspector_border": "rgba(148, 163, 184, 0.16)",
        "text_primary": "#f1f5f9",
        "text_sec": "#cbd5e1",
        "text_mut": "#94a3b8",
        "box_bg": "rgba(15, 23, 42, 0.72)",
        "box_border": "rgba(148, 163, 184, 0.14)",
        "ev_bg": "rgba(6, 11, 22, 0.88)",
        "label_bg": "rgba(7, 13, 27, 0.90)",
        "label_border": "rgba(148, 163, 184, 0.28)",
        "label_text": "#f1f5f9",
        "selected_ring": "#f8fafc",
        "sphere_dark_stop": "#0b1224",
        "notice_bg": "rgba(120, 53, 15, 0.26)",
        "notice_border": "rgba(245, 158, 11, 0.45)",
        "notice_text": "#fde68a",
        "legend_bg": "rgba(9, 15, 29, 0.88)",
        "legend_text": "#cbd5e1",
        "edge_explicit": "#22d3ee",
        "edge_explicit_soft": "rgba(34, 211, 238, 0.50)",
        "edge_explicit_focus": "rgba(34, 211, 238, 0.94)",
        "edge_inferred": "#a78bfa",
        "edge_inferred_soft": "rgba(167, 139, 250, 0.44)",
        "edge_inferred_focus": "rgba(167, 139, 250, 0.92)",
        "pulse_explicit": "#67e8f9",
        "pulse_inferred": "#c4b5fd",
        "accent_dot": "#22d3ee",
        "ins_head": "#38bdf8",
        "ev_id": "#38bdf8",
        "shadow": "0 8px 28px rgba(2, 6, 23, 0.45)",
    }


def render_dependency_graph_3d(
    report: InvestigationReport,
    *,
    height: int = 540,
    theme: str = "dark",
) -> None:
    """Render an interactive, theme-aware 3D-projected dependency map in Streamlit."""
    mode = normalize_theme(theme)
    tk = _theme_tokens(mode)
    payload = build_dependency_graph_payload(report, theme=mode)
    if not payload["has_graph"]:
        reason = esc(payload["empty_reason"])
        empty_h = 260
        components.html(
            f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8" /></head>
<body style="margin:0;background:transparent;">
<div style="height:{empty_h - 12}px;display:flex;flex-direction:column;
  align-items:center;justify-content:center;text-align:center;padding:24px;
  background:{tk['viewport_bg']};border:1px solid {tk['shell_border']};border-radius:14px;
  font-family:'Inter','Segoe UI',Arial,sans-serif;color:{tk['text_primary']};
  box-shadow:{tk['shadow']};">
  <div style="width:44px;height:44px;border-radius:12px;margin-bottom:12px;
    border:1px solid {tk['btn_hover_border']};background:{tk['btn_active_bg']};
    display:flex;align-items:center;justify-content:center;color:{tk['accent_dot']};font-size:20px;">&#9678;</div>
  <div style="font-size:15px;font-weight:700;margin-bottom:6px;">No Dependency Topology Available</div>
  <div style="font-size:12.5px;color:{tk['text_mut']};max-width:500px;line-height:1.5;">{reason}</div>
  <div style="margin-top:11px;font-size:10.5px;color:{tk['text_mut']};letter-spacing:0.06em;text-transform:uppercase;">
    TRACE never fabricates service nodes or relationships
  </div>
</div>
</body></html>""",
            height=empty_h,
            scrolling=False,
        )
        return

    # Smartly balance canvas height for 1-node vs multi-node topologies
    effective_height = 440 if payload["is_single_node"] else height
    data_json = _safe_json_for_script(payload)
    tokens_json = _safe_json_for_script(tk)
    palette = get_palette(mode)

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<link rel="preconnect" href="https://fonts.googleapis.com" />
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600;700&display=swap" />
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    background: transparent;
    color: {tk['text_primary']};
    font-family: "Inter", "Segoe UI", Arial, sans-serif;
    overflow: hidden;
  }}
  .shell {{
    display: grid;
    grid-template-columns: minmax(0, 1fr) 330px;
    height: {effective_height - 8}px;
    border: 1px solid {tk['shell_border']};
    border-radius: 14px;
    overflow: hidden;
    background: {tk['viewport_bg']};
    box-shadow: {tk['shadow']};
  }}
  @media (max-width: 880px) {{
    .shell {{
      grid-template-columns: 1fr;
      grid-template-rows: 270px 1fr;
    }}
    .inspector {{
      border-left: none !important;
      border-top: 1px solid {tk['inspector_border']} !important;
    }}
  }}
  .viewport {{
    position: relative;
    width: 100%;
    height: 100%;
    overflow: hidden;
    cursor: grab;
    user-select: none;
  }}
  .viewport:active {{ cursor: grabbing; }}
  canvas {{ display: block; width: 100%; height: 100%; }}
  .hud-top {{
    position: absolute;
    top: 12px;
    left: 14px;
    right: 14px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    pointer-events: none;
  }}
  .hud-pill {{
    pointer-events: auto;
    display: inline-flex;
    align-items: center;
    gap: 7px;
    padding: 5px 11px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.04em;
    text-transform: uppercase;
    background: {tk['hud_bg']};
    border: 1px solid {tk['hud_border']};
    color: {tk['hud_text']};
    backdrop-filter: blur(8px);
  }}
  .controls {{
    pointer-events: auto;
    display: flex;
    gap: 5px;
    flex-wrap: wrap;
  }}
  .ctrl-btn {{
    padding: 5px 10px;
    border-radius: 8px;
    border: 1px solid {tk['btn_border']};
    background: {tk['btn_bg']};
    color: {tk['btn_text']};
    font-size: 11px;
    font-weight: 600;
    cursor: pointer;
    transition: all 140ms ease;
  }}
  .ctrl-btn:hover {{
    border-color: {tk['btn_hover_border']};
    background: {tk['btn_hover_bg']};
  }}
  .ctrl-btn.active {{
    border-color: {tk['accent_dot']};
    color: {tk['btn_active_text']};
    background: {tk['btn_active_bg']};
  }}
  .bottom-stack {{
    position: absolute;
    bottom: 12px;
    left: 14px;
    right: 14px;
    display: flex;
    flex-direction: column;
    gap: 7px;
    pointer-events: none;
  }}
  .notice {{
    align-self: flex-start;
    max-width: 560px;
    padding: 6px 11px;
    border-radius: 8px;
    background: {tk['notice_bg']};
    border: 1px solid {tk['notice_border']};
    color: {tk['notice_text']};
    font-size: 11.2px;
    font-weight: 500;
    line-height: 1.4;
    backdrop-filter: blur(6px);
  }}
  .legend {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 11px;
    padding: 6px 12px;
    border-radius: 10px;
    background: {tk['legend_bg']};
    border: 1px solid {tk['hud_border']};
    font-size: 11px;
    color: {tk['legend_text']};
    backdrop-filter: blur(8px);
  }}
  .leg-item {{ display: inline-flex; align-items: center; gap: 5px; font-weight: 500; }}
  .leg-dot {{ width: 8px; height: 8px; border-radius: 50%; display: inline-block; }}
  .leg-line {{ width: 17px; height: 0; border-top: 2.2px solid {tk['edge_explicit']}; display: inline-block; }}
  .leg-dash {{ width: 17px; height: 0; border-top: 2.2px dashed {tk['edge_inferred']}; display: inline-block; }}
  .hint {{
    margin-left: auto;
    font-size: 10.2px;
    color: {tk['text_mut']};
  }}
  .inspector {{
    border-left: 1px solid {tk['inspector_border']};
    background: {tk['inspector_bg']};
    padding: 14px 15px;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }}
  .ins-head {{
    font-size: 10.5px;
    font-weight: 700;
    letter-spacing: 0.09em;
    text-transform: uppercase;
    color: {tk['ins_head']};
  }}
  .ins-name {{
    font-size: 15.5px;
    font-weight: 700;
    color: {tk['text_primary']};
    word-break: break-word;
  }}
  .ins-tag-row {{ display: flex; flex-wrap: wrap; gap: 5px; }}
  .ins-tag {{
    font-size: 10px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    padding: 2px 7px;
    border-radius: 999px;
    border: 1px solid {tk['hud_border']};
    color: {tk['text_sec']};
    background: {tk['box_bg']};
  }}
  .ins-box {{
    padding: 9px 11px;
    border-radius: 9px;
    background: {tk['box_bg']};
    border: 1px solid {tk['box_border']};
    font-size: 11.5px;
    line-height: 1.45;
    color: {tk['text_sec']};
  }}
  .ins-lbl {{
    font-size: 10px;
    font-weight: 700;
    color: {tk['text_mut']};
    text-transform: uppercase;
    letter-spacing: 0.06em;
    margin-bottom: 4px;
  }}
  .ev-item {{
    padding: 7px 8px;
    border-radius: 7px;
    background: {tk['ev_bg']};
    border: 1px solid {tk['box_border']};
    margin-top: 6px;
  }}
  .ev-id {{ font-family: "JetBrains Mono", "Cascadia Code", Consolas, monospace; font-size: 10.5px; color: {tk['ev_id']}; font-weight: 600; }}
  .ev-meta {{ font-size: 10px; color: {tk['text_mut']}; margin-top: 2px; }}
  .ev-excerpt {{
    font-family: "JetBrains Mono", "Cascadia Code", Consolas, monospace;
    font-size: 10px;
    color: {tk['text_sec']};
    margin-top: 4px;
    white-space: pre-wrap;
    word-break: break-word;
  }}
</style>
</head>
<body>
<div class="shell">
  <div class="viewport" id="viewport">
    <canvas id="scene"></canvas>
    <div class="hud-top">
      <div class="hud-pill">
        <span style="width:7px;height:7px;border-radius:50%;background:{tk['accent_dot']};"></span>
        3D Dependency Topology &middot; <span id="statCounts"></span>
      </div>
      <div class="controls">
        <button class="ctrl-btn" id="btnZoomIn" title="Zoom in">+</button>
        <button class="ctrl-btn" id="btnZoomOut" title="Zoom out">&minus;</button>
        <button class="ctrl-btn" id="btnOrbit" title="Toggle gentle auto-orbit">Auto-Orbit</button>
        <button class="ctrl-btn" id="btnFocusRoot" title="Focus reported or suspected root node">Focus Root</button>
        <button class="ctrl-btn" id="btnReset" title="Auto-fit camera to graph">Reset View</button>
      </div>
    </div>
    <div class="bottom-stack">
      <div class="notice" id="noticeBox" style="display:none;"></div>
      <div class="legend">
        <span class="leg-item"><span class="leg-dot" style="background:{palette['crimson']};"></span>Failing / Root</span>
        <span class="leg-item"><span class="leg-dot" style="background:{palette['amber']};"></span>Degraded / Impact</span>
        <span class="leg-item"><span class="leg-dot" style="background:{palette['violet']};"></span>Upstream</span>
        <span class="leg-item"><span class="leg-dot" style="background:{palette['emerald']};"></span>Healthy</span>
        <span class="leg-item"><span class="leg-dot" style="background:{palette['blue']};"></span>Unknown</span>
        <span class="leg-item"><span class="leg-line"></span>Explicit</span>
        <span class="leg-item"><span class="leg-dash"></span>Inferred</span>
        <span class="hint">Drag: Orbit &middot; Shift+Drag: Pan &middot; Scroll: Zoom &middot; Click: Inspect</span>
      </div>
    </div>
  </div>
  <div class="inspector" id="inspector"></div>
</div>
<script>
(function() {{
  const DATA = {data_json};
  const TK = {tokens_json};
  const canvas = document.getElementById("scene");
  const viewport = document.getElementById("viewport");
  const ctx = canvas.getContext("2d");
  const inspector = document.getElementById("inspector");
  const statCounts = document.getElementById("statCounts");
  const noticeBox = document.getElementById("noticeBox");
  const btnOrbit = document.getElementById("btnOrbit");

  const nodes = DATA.nodes || [];
  const edges = DATA.edges || [];
  const nodeMap = new Map(nodes.map(n => [n.id, n]));
  const isSingle = nodes.length === 1 && edges.length === 0;

  statCounts.textContent = `${{nodes.length}} node(s) · ${{edges.length}} edge(s)`;
  if (DATA.single_node_notice) {{
    noticeBox.style.display = "block";
    noticeBox.textContent = DATA.single_node_notice;
  }} else if (DATA.truncated) {{
    noticeBox.style.display = "block";
    noticeBox.textContent = "Transitive dependency inference reached the 500-path backend limit.";
  }}

  // Compute centroid for proper automatic camera framing
  const center = {{ x: 0, y: 0, z: 0 }};
  if (nodes.length > 0) {{
    nodes.forEach(n => {{ center.x += n.x; center.y += n.y; center.z += n.z; }});
    center.x /= nodes.length; center.y /= nodes.length; center.z /= nodes.length;
  }}

  let yaw = isSingle ? 0.0 : -0.32;
  let pitch = isSingle ? 0.24 : 0.26;
  let zoom = 1.0;
  let panX = 0;
  let panY = 0;
  let autoOrbit = !isSingle;
  let dragging = false;
  let moved = false;
  let lastX = 0;
  let lastY = 0;
  let hoverId = null;
  let selectedId = (nodes.find(n => n.is_root_candidate) || nodes[0] || {{}}).id || null;
  let lastProjected = [];
  let animTime = 0;

  btnOrbit.classList.toggle("active", autoOrbit);

  function fitCamera() {{
    const w = viewport.clientWidth || 640;
    const h = viewport.clientHeight || 400;
    if (isSingle) {{
      yaw = 0.0;
      pitch = 0.24;
      zoom = 1.15;
      panX = 0;
      panY = -12;
      return;
    }}
    let maxSpan = 120;
    nodes.forEach(n => {{
      const dx = Math.abs(n.x - center.x);
      const dy = Math.abs(n.y - center.y);
      const dz = Math.abs(n.z - center.z);
      maxSpan = Math.max(maxSpan, dx, dy * 1.4, dz * 0.9);
    }});
    const fitW = (w * 0.36) / maxSpan;
    const fitH = (h * 0.34) / maxSpan;
    zoom = Math.max(0.62, Math.min(1.55, Math.min(fitW, fitH) * 1.55));
    yaw = -0.32;
    pitch = 0.26;
    panX = 0;
    panY = -6;
  }}

  function resize() {{
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const rect = viewport.getBoundingClientRect();
    canvas.width = Math.max(1, Math.floor(rect.width * dpr));
    canvas.height = Math.max(1, Math.floor(rect.height * dpr));
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    if (!dragging) fitCamera();
  }}
  window.addEventListener("resize", resize);
  if (typeof ResizeObserver !== "undefined") {{
    new ResizeObserver(resize).observe(viewport);
  }}
  resize();

  function esc(str) {{
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }}

  function project(x, y, z, w, h) {{
    const tx = x - center.x;
    const ty = y - center.y;
    const tz = z - center.z;
    const cy = Math.cos(yaw), sy = Math.sin(yaw);
    const cp = Math.cos(pitch), sp = Math.sin(pitch);
    const rx = tx * cy - tz * sy;
    const rz1 = tx * sy + tz * cy;
    const ry = ty * cp - rz1 * sp;
    const rz = ty * sp + rz1 * cp;
    const fov = 620 * zoom;
    const depth = Math.max(140, 560 + rz);
    const scale = fov / depth;
    return {{
      sx: w / 2 + panX + rx * scale,
      sy: h / 2 + panY - ry * scale,
      rz,
      scale,
    }};
  }}

  function renderInspector() {{
    const node = nodeMap.get(selectedId);
    if (!node) {{
      inspector.innerHTML = `<div class="ins-head">Component Inspector</div><div class="ins-box">Select a node in the 3D viewport to inspect its backend state, edges, and supporting evidence.</div>`;
      return;
    }}
    const connectedUp = edges.filter(e => e.target === node.id);
    const connectedDown = edges.filter(e => e.source === node.id);
    const relHtml = (connectedUp.length + connectedDown.length) === 0
      ? `<div style="color:${{TK.text_mut}};font-size:11px;">No explicit upstream or downstream edges recorded by dependencies.inspect.</div>`
      : [
          ...connectedUp.map(e => `<div style="font-size:11px;margin:3px 0;">&#8592; <strong style="color:${{e.confirmed ? TK.edge_explicit : TK.edge_inferred}}">${{esc(e.source)}}</strong> <span style="color:${{TK.text_mut}};">(${{esc(e.assessment)}})</span></div>`),
          ...connectedDown.map(e => `<div style="font-size:11px;margin:3px 0;">&#8594; <strong style="color:${{e.confirmed ? TK.edge_explicit : TK.edge_inferred}}">${{esc(e.target)}}</strong> <span style="color:${{TK.text_mut}};">(${{esc(e.assessment)}})</span></div>`),
        ].join("");

    const evHtml = (!node.evidence || node.evidence.length === 0)
      ? `<div style="color:${{TK.text_mut}};font-size:11px;">${{node.evidence_ids.length ? esc(node.evidence_ids.join(", ")) : "No linked tool excerpts attached to this component."}}</div>`
      : node.evidence.map(ev => `
          <div class="ev-item">
            <div class="ev-id">${{esc(ev.id)}} &middot; ${{esc(ev.type)}}</div>
            <div class="ev-meta">${{esc(ev.tool)}} &middot; ${{esc(ev.timestamp)}} &middot; ${{esc(ev.source)}}</div>
            <div class="ev-excerpt">${{esc(ev.excerpt)}}</div>
          </div>
        `).join("");

    inspector.innerHTML = `
      <div class="ins-head">Component Inspector</div>
      <div class="ins-name">${{esc(node.label)}}</div>
      <div class="ins-tag-row">
        <span class="ins-tag" style="color:${{esc(node.color)}};border-color:${{esc(node.color)}}77;background:${{esc(node.color)}}18;">${{esc(node.state)}}</span>
        <span class="ins-tag">${{esc(node.impact)}}</span>
        ${{node.severity ? `<span class="ins-tag">${{esc(node.severity)}}</span>` : ""}}
        ${{node.is_root_candidate ? `<span class="ins-tag" style="color:${{TK.edge_explicit}};border-color:${{TK.edge_explicit}}77;">root candidate</span>` : ""}}
      </div>
      <div class="ins-box">
        <div class="ins-lbl">Role &amp; Assessment</div>
        <div style="font-family:Cascadia Code,Consolas,monospace;font-size:11px;color:${{TK.text_primary}};margin-bottom:5px;">${{esc(node.role)}}</div>
        ${{node.root_category ? `<div style="font-size:11.2px;margin-bottom:5px;">Root finding: <strong style="color:${{TK.text_primary}};">${{esc(node.root_category)}}</strong> (${{esc(node.root_assessment)}})</div>` : ""}}
        <div>${{esc(node.explanation)}}</div>
      </div>
      <div class="ins-box">
        <div class="ins-lbl">Recorded Dependencies</div>
        ${{relHtml}}
      </div>
      <div class="ins-box">
        <div class="ins-lbl">Linked Evidence (${{node.evidence_ids.length}})</div>
        ${{evHtml}}
      </div>
    `;
  }}

  function drawSinglePedestal(item) {{
    ctx.save();
    const cx = item.sx;
    const cy = item.sy + item.radius + 26;
    [1.7, 2.55, 3.4].forEach((mult, idx) => {{
      ctx.beginPath();
      ctx.ellipse(cx, cy, item.radius * mult, item.radius * mult * 0.28, 0, 0, Math.PI * 2);
      ctx.strokeStyle = idx === 0 ? item.node.color + "55" : TK.pedestal;
      ctx.lineWidth = idx === 0 ? 1.5 : 1.0;
      if (idx === 2) ctx.setLineDash([4, 6]);
      ctx.stroke();
      ctx.setLineDash([]);
    }});
    // Subtle compass ticks around pedestal
    for (let i = 0; i < 12; i++) {{
      const a = (i / 12) * Math.PI * 2 + animTime * 0.08;
      const r1 = item.radius * 2.55;
      const r2 = r1 + 6;
      ctx.beginPath();
      ctx.moveTo(cx + Math.cos(a) * r1, cy + Math.sin(a) * r1 * 0.28);
      ctx.lineTo(cx + Math.cos(a) * r2, cy + Math.sin(a) * r2 * 0.28);
      ctx.strokeStyle = TK.pedestal_tick;
      ctx.lineWidth = 1;
      ctx.stroke();
    }}
    ctx.restore();
  }}

  function drawFloorGrid(w, h) {{
    ctx.save();
    const yPlane = -98;
    const extent = 280;
    const step = 56;
    ctx.lineWidth = 1;
    for (let i = -extent; i <= extent; i += step) {{
      const p1 = project(i, yPlane, -extent, w, h);
      const p2 = project(i, yPlane, extent, w, h);
      ctx.strokeStyle = i === 0 ? TK.grid_major : TK.grid_minor;
      ctx.beginPath(); ctx.moveTo(p1.sx, p1.sy); ctx.lineTo(p2.sx, p2.sy); ctx.stroke();

      const p3 = project(-extent, yPlane, i, w, h);
      const p4 = project(extent, yPlane, i, w, h);
      ctx.strokeStyle = i === 0 ? TK.grid_major : TK.grid_minor;
      ctx.beginPath(); ctx.moveTo(p3.sx, p3.sy); ctx.lineTo(p4.sx, p4.sy); ctx.stroke();
    }}
    ctx.restore();
  }}

  function layoutLabels(projectedList, w, h) {{
    ctx.font = "600 11.5px Inter, 'Segoe UI', Arial, sans-serif";
    const boxes = projectedList.map(item => {{
      const text = item.node.label.length > 34 ? item.node.label.slice(0, 31) + "..." : item.node.label;
      const tw = ctx.measureText(text).width;
      const bw = tw + 16;
      const bh = 21;
      return {{
        item,
        text,
        bw,
        bh,
        x: Math.max(12, Math.min(w - bw - 12, item.sx - bw / 2)),
        y: Math.max(52, Math.min(h - 94, item.sy + item.radius + 9)),
      }};
    }});
    // Simple deterministic vertical repulsion pass to avoid overlapping label plates
    for (let iter = 0; iter < 5; iter++) {{
      for (let i = 0; i < boxes.length; i++) {{
        for (let j = i + 1; j < boxes.length; j++) {{
          const a = boxes[i], b = boxes[j];
          const overlapX = a.x < b.x + b.bw + 4 && a.x + a.bw + 4 > b.x;
          const overlapY = a.y < b.y + b.bh + 3 && a.y + a.bh + 3 > b.y;
          if (overlapX && overlapY) {{
            const push = ((a.bh + 4) - Math.abs(a.y - b.y)) * 0.55;
            if (a.y <= b.y) {{
              a.y = Math.max(52, a.y - push);
              b.y = Math.min(h - 94, b.y + push);
            }} else {{
              b.y = Math.max(52, b.y - push);
              a.y = Math.min(h - 94, a.y + push);
            }}
          }}
        }}
      }}
    }}
    return boxes;
  }}

  function draw(ts) {{
    animTime = ts * 0.001;
    if (autoOrbit && !dragging) {{
      yaw += 0.0017;
    }}
    const w = viewport.clientWidth;
    const h = viewport.clientHeight;
    if (w < 8 || h < 8) {{
      requestAnimationFrame(draw);
      return;
    }}
    ctx.clearRect(0, 0, w, h);

    const bg = ctx.createRadialGradient(w * 0.5, h * 0.45, 20, w * 0.5, h * 0.45, Math.max(w, h) * 0.62);
    bg.addColorStop(0, TK.center_glow_a);
    bg.addColorStop(0.55, TK.center_glow_b);
    bg.addColorStop(1, TK.center_glow_c);
    ctx.fillStyle = bg;
    ctx.fillRect(0, 0, w, h);

    if (!isSingle) drawFloorGrid(w, h);

    const projectedMap = new Map();
    const projectedList = nodes.map(n => {{
      const p = project(n.x, n.y, n.z, w, h);
      const baseR = isSingle ? 30 : (n.is_root_candidate ? 23 : 17);
      const radius = Math.max(12, Math.min(isSingle ? 44 : 32, baseR * p.scale));
      const item = {{ node: n, ...p, radius }};
      projectedMap.set(n.id, item);
      return item;
    }});
    lastProjected = projectedList;

    if (isSingle && projectedList[0]) {{
      drawSinglePedestal(projectedList[0]);
    }}

    // Directional curved edges
    edges.forEach((e, idx) => {{
      const s = projectedMap.get(e.source);
      const t = projectedMap.get(e.target);
      if (!s || !t) return;
      const midX = (s.sx + t.sx) / 2;
      const midY = (s.sy + t.sy) / 2 - (e.confirmed ? 16 : 36);
      const isFocused = selectedId && (e.source === selectedId || e.target === selectedId);
      ctx.save();
      ctx.beginPath();
      ctx.moveTo(s.sx, s.sy);
      ctx.quadraticCurveTo(midX, midY, t.sx, t.sy);
      ctx.strokeStyle = e.confirmed
        ? (isFocused ? TK.edge_explicit_focus : TK.edge_explicit_soft)
        : (isFocused ? TK.edge_inferred_focus : TK.edge_inferred_soft);
      ctx.lineWidth = isFocused ? 2.5 : 1.7;
      if (!e.confirmed) ctx.setLineDash([6, 5]);
      ctx.stroke();
      ctx.setLineDash([]);

      const prog = (animTime * (e.confirmed ? 0.34 : 0.22) + idx * 0.19) % 1;
      const u = 1 - prog;
      const bx = u * u * s.sx + 2 * u * prog * midX + prog * prog * t.sx;
      const by = u * u * s.sy + 2 * u * prog * midY + prog * prog * t.sy;
      ctx.beginPath();
      ctx.arc(bx, by, e.confirmed ? 3.2 : 2.5, 0, Math.PI * 2);
      ctx.fillStyle = e.confirmed ? TK.pulse_explicit : TK.pulse_inferred;
      ctx.fill();

      const dx = t.sx - midX;
      const dy = t.sy - midY;
      const len = Math.hypot(dx, dy) || 1;
      const ax = t.sx - (dx / len) * (t.radius + 4);
      const ay = t.sy - (dy / len) * (t.radius + 4);
      const ang = Math.atan2(dy, dx);
      ctx.beginPath();
      ctx.moveTo(ax, ay);
      ctx.lineTo(ax - 7.5 * Math.cos(ang - 0.42), ay - 7.5 * Math.sin(ang - 0.42));
      ctx.lineTo(ax - 7.5 * Math.cos(ang + 0.42), ay - 7.5 * Math.sin(ang + 0.42));
      ctx.closePath();
      ctx.fillStyle = e.confirmed ? TK.edge_explicit : TK.edge_inferred;
      ctx.fill();
      ctx.restore();
    }});

    // Depth-sorted spheres
    projectedList.sort((a, b) => b.rz - a.rz);
    projectedList.forEach(item => {{
      const n = item.node;
      if (!isSingle) {{
        const base = project(n.x, -98, n.z, w, h);
        ctx.save();
        ctx.strokeStyle = TK.stem;
        ctx.setLineDash([3, 4]);
        ctx.beginPath();
        ctx.moveTo(item.sx, item.sy + item.radius * 0.72);
        ctx.lineTo(base.sx, base.sy);
        ctx.stroke();
        ctx.setLineDash([]);
        ctx.beginPath();
        ctx.ellipse(base.sx, base.sy, Math.max(4, item.radius * 0.5), Math.max(2, item.radius * 0.17), 0, 0, Math.PI * 2);
        ctx.fillStyle = n.color + "38";
        ctx.fill();
        ctx.restore();
      }}

      ctx.save();
      if (n.pulse) {{
        const pWave = (animTime * 0.65) % 1;
        ctx.beginPath();
        ctx.arc(item.sx, item.sy, item.radius + pWave * (isSingle ? 28 : 20), 0, Math.PI * 2);
        ctx.strokeStyle = n.color + Math.floor((1 - pWave) * 145).toString(16).padStart(2, "0");
        ctx.lineWidth = isSingle ? 2.2 : 1.6;
        ctx.stroke();
      }}

      const halo = ctx.createRadialGradient(item.sx, item.sy, item.radius * 0.2, item.sx, item.sy, item.radius * 2.15);
      halo.addColorStop(0, n.color + "44");
      halo.addColorStop(1, n.color + "00");
      ctx.fillStyle = halo;
      ctx.beginPath();
      ctx.arc(item.sx, item.sy, item.radius * 2.15, 0, Math.PI * 2);
      ctx.fill();

      const sphere = ctx.createRadialGradient(
        item.sx - item.radius * 0.34,
        item.sy - item.radius * 0.36,
        item.radius * 0.10,
        item.sx,
        item.sy,
        item.radius
      );
      sphere.addColorStop(0, "#ffffff");
      sphere.addColorStop(0.28, n.color);
      sphere.addColorStop(1, TK.sphere_dark_stop);
      ctx.beginPath();
      ctx.arc(item.sx, item.sy, item.radius, 0, Math.PI * 2);
      ctx.fillStyle = sphere;
      ctx.fill();

      const isSelected = n.id === selectedId;
      const isHover = n.id === hoverId;
      ctx.lineWidth = isSelected ? 2.6 : isHover ? 1.9 : 1.1;
      ctx.strokeStyle = isSelected ? TK.selected_ring : (isHover ? TK.accent_dot : n.color + "bb");
      ctx.stroke();

      // Subtle inner status tag for single-node clarity
      if (isSingle && n.severity) {{
        ctx.font = "700 9.5px Inter, 'Segoe UI', Arial, sans-serif";
        ctx.fillStyle = "#ffffff";
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillText(n.severity, item.sx, item.sy + 1);
      }}
      ctx.restore();
    }});

    // Collision-resolved label plates
    const labelBoxes = layoutLabels(projectedList, w, h);
    labelBoxes.forEach(box => {{
      const n = box.item.node;
      const isSelected = n.id === selectedId;
      ctx.save();
      ctx.font = `${{isSelected ? 700 : 600}} 11.5px Inter, 'Segoe UI', Arial, sans-serif`;
      ctx.fillStyle = TK.label_bg;
      ctx.strokeStyle = isSelected ? n.color : TK.label_border;
      ctx.lineWidth = isSelected ? 1.4 : 1;
      ctx.beginPath();
      if (ctx.roundRect) ctx.roundRect(box.x, box.y, box.bw, box.bh, 6);
      else ctx.rect(box.x, box.y, box.bw, box.bh);
      ctx.fill();
      ctx.stroke();
      ctx.fillStyle = TK.label_text;
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText(box.text, box.x + box.bw / 2, box.y + box.bh / 2 + 0.5);
      ctx.restore();
    }});

    requestAnimationFrame(draw);
  }}

  function pickNode(mx, my) {{
    for (let i = lastProjected.length - 1; i >= 0; i--) {{
      const item = lastProjected[i];
      if (Math.hypot(mx - item.sx, my - item.sy) <= item.radius + 9) {{
        return item.node.id;
      }}
    }}
    return null;
  }}

  viewport.addEventListener("pointerdown", e => {{
    if (e.target.closest(".controls")) return;
    dragging = true;
    moved = false;
    lastX = e.clientX;
    lastY = e.clientY;
    viewport.setPointerCapture(e.pointerId);
  }});
  viewport.addEventListener("pointermove", e => {{
    const rect = viewport.getBoundingClientRect();
    const mx = e.clientX - rect.left;
    const my = e.clientY - rect.top;
    if (!dragging) {{
      hoverId = pickNode(mx, my);
      viewport.style.cursor = hoverId ? "pointer" : "grab";
      return;
    }}
    const dx = e.clientX - lastX;
    const dy = e.clientY - lastY;
    if (Math.abs(dx) + Math.abs(dy) > 2) moved = true;
    lastX = e.clientX;
    lastY = e.clientY;
    if (e.shiftKey || e.buttons === 2) {{
      panX += dx;
      panY += dy;
    }} else {{
      autoOrbit = false;
      btnOrbit.classList.remove("active");
      yaw += dx * 0.008;
      pitch = Math.max(-1.15, Math.min(1.15, pitch + dy * 0.007));
    }}
  }});
  viewport.addEventListener("pointerup", e => {{
    if (!dragging) return;
    dragging = false;
    if (!moved) {{
      const rect = viewport.getBoundingClientRect();
      const picked = pickNode(e.clientX - rect.left, e.clientY - rect.top);
      if (picked) {{
        selectedId = picked;
        renderInspector();
      }}
    }}
  }});
  viewport.addEventListener("wheel", e => {{
    e.preventDefault();
    const delta = e.deltaY > 0 ? 0.91 : 1.09;
    zoom = Math.max(0.45, Math.min(2.6, zoom * delta));
  }}, {{ passive: false }});
  viewport.addEventListener("contextmenu", e => e.preventDefault());

  document.getElementById("btnZoomIn").onclick = () => {{ zoom = Math.min(2.6, zoom * 1.16); }};
  document.getElementById("btnZoomOut").onclick = () => {{ zoom = Math.max(0.45, zoom * 0.86); }};
  btnOrbit.onclick = function() {{
    autoOrbit = !autoOrbit;
    this.classList.toggle("active", autoOrbit);
  }};
  document.getElementById("btnFocusRoot").onclick = () => {{
    const target = nodes.find(n => n.is_root_candidate) || nodes[0];
    if (target) {{
      selectedId = target.id;
      fitCamera();
      zoom = Math.min(2.0, zoom * 1.18);
      renderInspector();
    }}
  }};
  document.getElementById("btnReset").onclick = fitCamera;

  renderInspector();
  requestAnimationFrame(draw);
}})();
</script>
</body>
</html>"""
    components.html(html_doc, height=effective_height, scrolling=False)
