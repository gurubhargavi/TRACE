# TRACE — Technical Design Document (SHAASTRA 2027)

**TRACE (Trustworthy Root-cause Analysis & Change Evaluation)** is a read-only,
evidence-grounded incident detection, investigation, root-cause diagnosis, and
human-gated Level 2 remediation approval platform.

---

## 1. Architecture Overview

TRACE separates validated backend reasoning from presentation and strictly
enforces read-only access at every boundary:

```text
Data Source (SYNTHETIC | PROMETHEUS | REPLAY)
   -> Signal Ingestion & Schema Validation (Pydantic v2, extra="forbid")
   -> Central Sanitization & Redaction (secrets, tokens, emails, private IPv4)
   -> Detection Engine (normal | potential_incident | confirmed_incident | insufficient_evidence)
   -> Bounded Adaptive Planner & 6 Allowlisted Read-Only Evidence Tools
   -> Hypothesis Generation, Contradiction Tracking & Root-Cause Diagnosis
   -> Causal Analysis (explicit vs. transitive dependencies, source-clock timeline)
   -> Severity & Uncalibrated Heuristic Confidence Assessments
   -> Level 2 Remediation & Approval Package (risk, impact, validation, rollback, safety gate)
   -> Human Decision Recorder (approved | rejected+reason | request_further_investigation)
   -> Validated JSON (v1.1) & Human-Readable Markdown Reports
```

- **Backend core (preserved untouched):** `detection.py`, `classification.py`,
  `hypotheses.py`, `planner.py`, `engine.py`, `diagnosis.py`,
  `causal_analysis.py`, `evidence_quality.py`, `severity_confidence.py`,
  `recommendations.py`, `approval.py`, `reporting.py`, `monitoring/*`,
  `security/*`, `sources/*`, `tools/*`, `persistence/*`.
- **Additive Level 2 layer:** `backend/models/approval_package.py` and
  `backend/core/approval_package.py`.
- **Presentation layer:** `frontend/app.py`, `frontend/theme.py`,
  `frontend/components/charts.py`, `frontend/components/dependency_graph_3d.py`.

---

## 2. Level 1 — Agentic Investigation Workflow

TRACE implements the bounded **OBSERVE -> DETECT -> INVESTIGATE -> DIAGNOSE**
pipeline deterministically without inventing evidence or root causes:

1. **Observe:** Accepts validated incident bundles (`data/incidents/*.json`),
   loopback read-only Prometheus instant vectors (`/api/v1/query`), or offline
   `REPLAY` snapshots (`data/replay_snapshot.json` or `TRACE_REPLAY_FILE`).
   Every signal retains explicit provenance (`SYNTHETIC`, `LIVE`, or `REPLAY`).
2. **Detect:** Evaluates abnormal metrics, failure markers, baselines, and
   contradictions to distinguish genuine incidents from healthy systems,
   isolated anomalies, or insufficient evidence.
3. **Investigate:** Forms provisional hypotheses and adaptively selects from
   **six allowlisted read-only tools**: `logs.search`, `metrics.inspect`,
   `metadata.compare`, `dependencies.inspect`, `config_history.compare`, and
   `code_history.inspect`. Default limits: 6 steps, 6 tool calls, 500 records,
   10 seconds, 1 MiB input evidence.
4. **Diagnose:** Emits evidence-referenced root-cause assessments
   (`probable`, `possible`, or `inconclusive`), tracks contradictory and missing
   evidence, constructs source-timestamped timelines (unverified clocks preserved;
   missing timestamps never fabricated), and separates explicit dependency edges
   from inferred transitive paths.

When evidence is missing, stale, unknown, or conflicting, TRACE reports
uncertainty (`unknown`, `ambiguous`, `inconclusive`, or `conflicting`) rather
than guessing.

---

## 3. Data Sources & Mode Isolation

- **SYNTHETIC:** Confined loader reading 15 checked-in local JSON scenarios.
- **PROMETHEUS:** Loopback HTTP(S) GET-only client (`127.0.0.1`, `localhost`,
  `::1`), no redirects, 2 MiB response cap, 8-second total collection budget,
  120-second freshness guard, 7 fixed PromQL queries (`requests_5m`,
  `failures_5m`, `duration`, `duration_baseline`, `pipeline_success`,
  `records_processed_5m`, `queue_depth`). Health checks (`/-/healthy`) are
  reported separately from metric collection. Missing or stale metrics produce
  explicit `partial` or `unavailable` states with warnings—never silent fallback
  to Synthetic mode.
- **REPLAY:** Loads bounded JSON snapshots explicitly declaring `mode: "REPLAY"`.
  Rejects malformed JSON, duplicate keys, non-standard constants, oversized
  files (>1 MiB), wrong modes, and schema violations. Healthy replays remain
  healthy.

Switching sources clears stale investigation results, snapshots, monitoring
history, and elapsed timings so evidence never leaks across modes.

---

## 4. Level 2 — Remediation Proposals & Human Approval

Built strictly as an additive layer over validated Stage 7 `InvestigationReport`
outputs, `build_approval_package()` creates an immutable `Level2ApprovalPackage`:

- **A. Incident Context:** Unique deterministic `TRACE-PKG-*` ID, incident ID,
  investigation ID, timestamp, data mode, source, detection status, severity.
- **B. Diagnosis & Evidence:** Diagnosis status, root-cause assessment and
  category, affected components, supporting & contradictory evidence IDs,
  source timestamps, causal links, missing evidence, and limitations.
- **C. Remediation Proposal:** Target component, recommended action, rationale,
  expected outcome, preconditions, and recorded dependencies.
- **D. Risk & Impact:** Risk level (`low`, `medium`, `high`, `critical`),
  operational risks, expected impact, side effects, uncertainties/assumptions.
- **E. Validation & Rollback:** Verification steps, success/failure indicators,
  rollback considerations, and do-not-proceed conditions.
- **F. Safety-Gated Human Approval:** Three explicit choices — **Approve**,
  **Reject** (non-empty reason required), and **Request Further Investigation**.
  Proposals backed by insufficient, unknown, ambiguous, or conflicting evidence
  set `approval_allowed = False`, hard-blocking approval at both the model and
  recorder layers. Every package sets `read_only_guarantee = True` and
  `execution_blocked = True`.

Exports are available as validated JSON and human-readable Markdown.

---

## 5. Security & Trustworthiness Controls

- **Strict read-only posture:** Zero write, shell, remediation, config-mutation,
  or external deployment paths exist anywhere in the codebase.
- **Prompt-injection resistance:** Retrieved logs, metrics, tickets, and tool
  excerpts are treated strictly as `untrusted` data and never executed or used
  as instructions. Deterministic rules cannot be redirected by log text.
- **Sensitive-data redaction:** Central masking covers password/token/API-key
  assignments, provider tokens, private keys, URL credentials, emails, labeled
  phone numbers, and private IPv4 addresses. Sensitive evidence IDs receive
  consistent report-local aliases (`TRACE-REDACTED-EVIDENCE-*`).
- **Auditability:** All tool invocations record immutable in-memory audit
  events; decision records are append-only with secret-value rejection and
  timezone-aware timestamps.
- **No chain-of-thought leakage:** Only concise, evidence-cited explanations
  and structured investigation traces are exposed.

---

## 6. Evaluation Summary & Limitations

On the bundled 24-scenario synthetic evaluation suite (`python -m backend.evaluation --suite all`):

- Detection accuracy: **17/19 (89.47%)**; precision **13/13 (100%)**; recall
  **13/15 (86.67%)**; FPR **0/4 (0%)**; FNR **2/15 (13.33%)**.
- Severity accuracy: **6/6 (100%)**.
- Failure-domain classification: **15/15 (100%)**.
- Evidence relevance F1: **14/14 (100%)**; provenance completeness: **35/35 (100%)**.
- Stop-reason quality: **8/8 (100%)**.
- Root-cause accuracy and confidence calibration are reported honestly as
  `null` (unavailable without large independently adjudicated datasets).

**Known limitations:**
- The 24-scenario suite is small and in-repository; it does not establish
  production generalization.
- Confidence and severity scores are transparent heuristics, not calibrated
  probabilities.
- Prometheus integration targets 7 fixed loopback demo metrics without auth.
- Approval decisions and Level 2 governance records are in-memory per session
  (not persisted across restarts unless exported).
- Pattern-based redaction is not complete DLP (e.g., arbitrary unknown formats
  or IPv6 addresses may remain).
