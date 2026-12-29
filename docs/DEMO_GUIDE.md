# TRACE — Reproducible Hackathon Demo Guide

Follow this sequence in Windows PowerShell to demonstrate all Level 1 and
Level 2 capabilities using real application outputs.

---

## Start TRACE

```powershell
cd "$HOME\OneDrive\Desktop\TRACE"
.\.venv\Scripts\python.exe -m streamlit run frontend\app.py
```

Open the local URL printed by Streamlit (typically `http://localhost:8501`).

---

## Demo Sequence (13 Steps)

1. **Opening TRACE:**
   - Observe the Command Center masthead, **READ-ONLY** pill,
     active data source badge, connection indicator, and 6-stage workflow
     (`OBSERVE -> DETECT -> INVESTIGATE -> DIAGNOSE -> RECOMMEND -> APPROVAL`).
   - Verify the unified **Inter** typography (with **JetBrains Mono** for code, JSON, IDs, and excerpts)
     and toggle **Dark / Light** appearance in the top-right corner to verify both themes with zero white flash.

2. **Select SYNTHETIC Mode:**
   - Keep **Monitoring data source** set to `SYNTHETIC`.
   - Select `schema_mismatch.json` from **Synthetic incident bundle**.

3. **Run Investigation:**
   - Click **Investigate Incident**.
   - Confirm the 6-stage workflow updates from real backend state, and check the
     actual measured runtime (ms) and `0 LLM / 0 tok` indicator.

4. **Review Evidence, Diagnosis & Visualizations:**
   - Open **Investigation** to inspect detection, severity, uncalibrated heuristic
     confidence scores, adaptive tool steps, hypotheses, and cautious root-cause analysis.
   - Open **Dependency Map** to inspect the interactive 3D topology (solid = explicit,
     dashed = transitive; zero fabricated edges).
   - Open **Evidence Explorer** and test search/tool/type/hypothesis filters.
   - Open **Timeline** to verify preserved source timestamps and `source_timestamp_unverified` labels.

5. **Test Uncertainty & Safety Gate (Optional Highlight):**
   - Switch bundle to `unknown_incident.json` or `contradictory_evidence.json`
     and run **Investigate Incident** to show TRACE abstains cleanly and **blocks approval**
     in Level 2.

6. **Switch to PROMETHEUS Mode:**
   - Select `PROMETHEUS`. Notice prior SYNTHETIC results are **cleared immediately**
     (zero stale data leakage).
   - Confirm endpoint health status (`/-/healthy`) is shown separately from metric collection.

7. **Demonstrate Prometheus Connectivity & Live Abnormal Signal (requires Docker Desktop running):**
   ```powershell
   docker compose up --build -d
   Invoke-WebRequest "http://127.0.0.1:8000/work?records=125"
   try { Invoke-WebRequest "http://127.0.0.1:8000/work?fail=1" } catch { $_.Exception.Response.StatusCode }
   Start-Sleep -Seconds 12
   ```
   Set environment before launching Streamlit (label demo telemetry honestly as `SYNTHETIC`):
   ```powershell
   $env:TRACE_PROMETHEUS_URL = "http://127.0.0.1:9090"
   $env:TRACE_PROMETHEUS_MODE = "SYNTHETIC"
   .\.venv\Scripts\python.exe -m streamlit run frontend\app.py
   ```
   Click **Check Targets & Discover Metrics** (optional pre-flight) and then **Collect & Investigate Prometheus**.
   Inspect the **5-Stage Prometheus Diagnostics** (1. Endpoint Health, 2. Scrape Targets, 3. Metric Discovery,
   4. Collection Status, 5. Investigation Readiness), the **7-metric per-query status grid**
   (`RETRIEVED`, `ZERO OBSERVED`, or `MISSING / STALE`), warnings, and **Live Monitoring** charts
   (including real **15-Minute Range Series** from `/api/v1/query_range` when available).

   *If Docker/Prometheus is not running:* TRACE fails fast on connection refused (without wasting the 8-second
   query budget), explains the exact cause, and honestly reports `Endpoint Unavailable` and `no usable metrics`
   without falling back to Synthetic bundles.

8. **Switch to REPLAY Mode:**
   - Select `REPLAY`. Notice stale Prometheus state clears.
   - Default file: `data/replay_snapshot.json` (healthy baseline — 7 signals, `pipeline_success = 1`).

9. **Load & Investigate Replay:**
   - Click **Load & Investigate Replay**.
   - Verify TRACE reports the healthy replay honestly as healthy (does not force an incident).

10. **Review Timeline & Dependencies:**
    - Switch to **Timeline** and **Dependency Map** to show preserved timestamps and
      honest empty-edge handling when no `dependencies.inspect` edges exist.

11. **Open Level 2 Recommendation & Approval Workspace:**
    - Switch back to `SYNTHETIC`, investigate `schema_mismatch.json`, and open
      **Recommendations & Approval**.
    - Walk judges through Sections A (Incident), B (Diagnosis & Evidence),
      C (Target/Preconditions), D (Risk & Impact), E1 (Validation & Indicators),
      and E2 (Rollback & Do-Not-Proceed).

12. **Demonstrate Human Governance Decisions:**
    - Expand **F. Level 2 Governance Decision (with Notes / Reason)**.
    - Try rejecting with blank notes (blocked by validation), then record a real decision
      (**Approve**, **Reject** with reason, or **Request Further Investigation**).
    - Confirm the immutable timestamped decision appears and **no system change executes**.

13. **Export Structured Reports:**
    - Download **Approval Package (JSON)**, **Approval Brief (Markdown)**, and **Approval Decisions (.json)**.
    - Open **JSON Report** tab and download **Download JSON Report** (`trace-report.json`, v1.1)
      and **Download Full Brief (.md)**.
    - Verify the UI and exported files match identically and contain zero secrets.

---

## Stop Demo Containers (if started)

```powershell
docker compose down
```
