# Streamlit dashboard

## Launch

From the project directory, install requirements and launch:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m streamlit run frontend\app.py
```

PROMETHEUS defaults to `LIVE` and `TRACE_PROMETHEUS_URL` defaults to
`http://127.0.0.1:9090`. Set `TRACE_PROMETHEUS_MODE=SYNTHETIC` only when
collecting artificial demo telemetry. Set `TRACE_PROMETHEUS_URL` to use another
trusted endpoint. REPLAY defaults to `data/replay_snapshot.json`; set
`TRACE_REPLAY_FILE` to select another validated snapshot (relative paths are
resolved from the project root). Failed LIVE or REPLAY loads never fall back
to synthetic incidents.

## Workflows

- **SYNTHETIC:** Select one of the listed, validated JSON bundles from
  `data/incidents/`, inspect its basic information, then choose **Investigate
  Incident**. The loader confines access to the bundle directory and reads
  files only.
- **PROMETHEUS:** The endpoint-health check is reported separately and does
  not count as a successful collection. Choose **Collect & Investigate
  Prometheus** to run the fixed read-only queries, convert actual samples into
  evidence, and pass them through the ordinary investigation engine. The
  dashboard reports collection status, attempted queries, samples, warnings,
  source, and timestamps. Partial results remain visible and are not described
  as complete.
- **REPLAY:** Select REPLAY, then choose **Load & Investigate Replay**. By
  default TRACE loads `data/replay_snapshot.json`; an explicitly configured
  `TRACE_REPLAY_FILE` overrides it. The bounded snapshot is validated and
  investigated offline. TRACE does not create a Prometheus client in this
  workflow.

Each successful investigation uses the same bounded engine, recommendation
builder, and validated report builder. Investigation displays detection,
severity, confidence, hypotheses, evidence provenance, causal analysis,
dependencies, timeline, uncertainty, and the planner stop reason. The JSON
Report tab previews and downloads report version 1.1 with the data mode, source,
collection time when applicable, deterministic investigation ID, and
validation status.

## Dashboard layout and visualization

The dashboard keeps the existing Streamlit application and presents eight
focused tabs:

1. **Command Center** selects a synthetic bundle or starts the selected
   Prometheus/REPLAY workflow, and shows the active source, mode, connection
   state, and latest result.
2. **Live Monitoring** shows source status and the seven normalized metrics
   in a consistent chart grid. A measured zero is distinct from a missing
   sample; a single observation is not presented as a trend.
3. **Investigation** shows detection, classification, severity, the separate
   confidence assessments, evidence quality, adaptive plan, hypotheses, and
   cautious root-cause analysis.
4. **Dependency Map** renders only backend-reported components and
   evidence-backed dependency relationships. Explicit edges and inferred
   paths have different styles; when no edge exists, the view says so rather
   than inventing one.
5. **Evidence Explorer** filters returned evidence by tool, type, hypothesis
   relationship, and text.
6. **Timeline** preserves source timestamps and visibly marks missing or
   unverified timestamps.
7. **Recommendations & Approval** presents proposals and records a human
   decision only; it performs no remediation.
8. **JSON Report** previews and downloads the validated report.

The header provides dark and light appearance choices. Colors and contrast
tokens are shared across cards, charts, status indicators, timeline, and the
dependency visualization. Evidence-derived text is escaped for display and
redacted by the existing backend boundary before it reaches these views.

Switching sources clears the previous result and monitoring snapshot. A failed
collection preserves its own status, warnings, and any partial samples but
clears the previous investigation. The REPLAY file's displayed name is
sanitized; file contents are schema-validated and sensitive labels are masked
before display.

Recommendations are proposals, not actions. A decision records a human choice
only; it performs no remediation. Approval decisions are temporary Streamlit
session state. Evidence excerpts are untrusted text displayed as text, never
executed. Arbitrary uploads, shell execution, and infrastructure changes are
not supported.

The expandable Level 1 capability matrix is an implementation inventory, not
a live health check. Availability of a Prometheus endpoint, replay file, or
Docker service is reported separately from the listed TRACE capabilities.
