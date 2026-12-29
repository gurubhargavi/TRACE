# TRACE

TRACE (Trustworthy Root-cause Analysis & Change Evaluation) is a read-only
incident detection and investigation platform. It runs reproducible
investigations against local synthetic incident bundles, explicitly configured
LIVE Prometheus metrics, or saved REPLAY snapshots. It explains its evidence,
uncertainty, likely causes, and potential impact; it never applies fixes.

## Main capabilities

TRACE provides:

- Loading and validating synthetic incident information.
- Classifying incidents and evaluating competing root-cause hypotheses.
- Explainable anomaly detection, severity, and separate confidence assessments.
- Collecting evidence from approved, read-only local sources.
- Adapting bounded investigation steps to hypotheses and evidence gaps.
- Constructing evidence-linked timelines, dependency relationships, and
  cautious causal findings.
- Producing evidence-backed diagnoses and remediation recommendations.
- Building Level 2 structured remediation & approval packages (risk, impact,
  validation, rollback, do-not-proceed conditions, and safety-gated approvals)
  as an additive layer with JSON and Markdown exports.
- Recording human approval decisions without executing remediation.
- Running investigations from the command line and exporting JSON reports.
- Providing a Streamlit dashboard for SYNTHETIC, PROMETHEUS, and REPLAY
  workflows, with mode-specific provenance and validated JSON reports, dark
  and light themes, real-data monitoring charts, and an evidence-backed 3D
  dependency view.
- Querying a fixed set of Prometheus metrics over read-only HTTP GET requests;
  retaining partial results and showing endpoint health separately from
  collection status.
- Capturing usable LIVE metric samples into a new, non-overwriting REPLAY file.

TRACE includes validated incident and monitoring models, a confined
read-only incident loader, six allowlisted read-only evidence tools, a
deterministic detection and adaptive investigation engine, evidence-linked
causal analysis, structured reports, optional local persistence, and a
Streamlit dashboard. Findings are evidence-bounded and do not prove causation.

## Technology stack

- Python 3.13
- Pydantic v2 for structured model validation
- pytest and unittest for tests
- Streamlit for the local dashboard
- Altair for data-driven charts
- Prometheus and Docker Compose for the optional local monitoring demo
- Python standard library for HTTP, JSON, and local file handling

`requirements.txt` declares Pydantic v2 and Streamlit. Pip installs their
required transitive packages from that file.

## Project structure

```text
TRACE/
├── backend/
│   ├── core/
│   │   ├── detection.py, planner.py, causal_analysis.py
│   │   ├── engine.py, classification.py, diagnosis.py
│   │   └── reporting.py, recommendations.py, results.py
│   ├── models/
│   ├── monitoring/       # Prometheus adapter and REPLAY loader
│   ├── persistence/      # opt-in sanitized local investigation records
│   ├── security/         # read-only policy, audit, masking
│   ├── sources/          # confined incident bundle loader
│   ├── tools/            # six allowlisted read-only evidence tools
│   ├── cli.py
│   └── evaluation.py
├── data/incidents/       # validated SYNTHETIC scenarios
├── data/evaluation/      # inputs and separately stored expected labels
├── data/replay_snapshot.json
├── demo/                 # local operational-metrics service
├── frontend/
│   ├── app.py            # Streamlit dashboard and source-mode workflows
│   ├── theme.py          # shared theme and presentation helpers
│   └── components/       # monitoring charts and evidence-backed 3D map
├── prometheus/           # scrape configuration
├── docs/
├── tests/
├── docker-compose.yml
└── requirements.txt
```

Generated reports and captures are written exclusively under `outputs/`;
existing files are never overwritten.

## Setup on Windows PowerShell

Open PowerShell in the TRACE project directory:

```powershell
cd "$HOME\OneDrive\Desktop\TRACE"
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
python --version
```

The version command should report Python 3.13. To leave the virtual environment,
run:

```powershell
deactivate
```

Install the application dependencies:

```powershell
python -m pip install -r requirements.txt
```

Install pytest as a test-only tool, then run either test command:

```powershell
python -m pip install pytest
python -m pytest -q
python -m unittest discover -s tests -v
```

## Command-line investigation and JSON reports

From the project directory, inspect a bundled synthetic incident. The report
is written to standard output by default:

```powershell
python -m backend.cli investigate schema_mismatch.json
```

To save the JSON report, provide a new filename (not an arbitrary path). TRACE
places it in `outputs/` and refuses to overwrite an existing file:

```powershell
python -m backend.cli investigate schema_mismatch.json --output schema-report.json
```

The CLI accepts incident bundle names contained in `data/incidents/`, runs the
same bounded read-only investigation engine, and includes the validated
investigation, Stage 6 recommendation plan, and any supplied approval records
in a versioned JSON envelope. CLI runs do not prompt for or invent approval
decisions. See [`docs/CLI_AND_REPORTS.md`](./docs/CLI_AND_REPORTS.md) for the
report fields, redaction behavior, and error handling.

To launch the dashboard after installing requirements:

```powershell
.\.venv\Scripts\python.exe -m streamlit run frontend\app.py
```

Choose SYNTHETIC to load an incident bundle, PROMETHEUS to collect from the
configured endpoint, or REPLAY to investigate a saved snapshot offline.
The dashboard separates Command Center, Live Monitoring, Investigation,
Dependency Map, Evidence Explorer, Timeline, Recommendations & Approval, and
JSON Report views. Chart and graph content is derived from validated
monitoring and investigation models; missing metrics and absent dependency
edges are shown as missing rather than fabricated.
PROMETHEUS defaults to LIVE at `http://127.0.0.1:9090`; set
`TRACE_PROMETHEUS_MODE=SYNTHETIC` only for artificial demo telemetry. REPLAY
defaults to `data/replay_snapshot.json`; `TRACE_REPLAY_FILE` can select another
snapshot. The dashboard clears investigation state when the selected source
changes. See [`docs/DASHBOARD.md`](./docs/DASHBOARD.md) and
[`docs/PROMETHEUS.md`](./docs/PROMETHEUS.md) for mode-specific workflows.

## Prometheus and replay demonstration

The local Compose stack exposes the demo service and Prometheus only on
loopback. Start it, generate actual demo-service requests, and allow Prometheus
to scrape:

```powershell
docker compose config
docker compose up --build -d
Invoke-WebRequest "http://127.0.0.1:8000/work?records=125"
Start-Sleep -Seconds 12
```

For the demonstration workload, label the fetched telemetry SYNTHETIC:

```powershell
$env:TRACE_PROMETHEUS_URL = "http://127.0.0.1:9090"
$env:TRACE_PROMETHEUS_MODE = "SYNTHETIC"
.\.venv\Scripts\python.exe -m streamlit run frontend\app.py
```

Use `TRACE_PROMETHEUS_MODE=LIVE` only when the configured endpoint contains
actual, non-synthetic system telemetry. The URL and mode are environment
configuration; no Python source edit is required. To capture a new offline
copy from usable LIVE samples, run:

```powershell
$env:TRACE_PROMETHEUS_MODE = "LIVE"
$env:TRACE_PROMETHEUS_URL = "http://127.0.0.1:9090"
.\.venv\Scripts\python.exe -m backend.cli capture-replay --output live-capture.json
$env:TRACE_REPLAY_FILE = "$PWD\outputs\live-capture.json"
.\.venv\Scripts\python.exe -m streamlit run frontend\app.py
```

Capture files are created exclusively, retain sample and collection timestamps
and source, and set both snapshot and signal modes to REPLAY. Existing files are
never overwritten. REPLAY loads only the configured bounded JSON file and
does not contact Prometheus. Stop the local stack with `docker compose down`.

To load one of the bundled synthetic incidents from the project directory:

```powershell
python -c "from backend.sources import load_incident; print(load_incident('schema_mismatch.json').incident_id)"
```

The loader only reads JSON files inside `data/incidents/`; it does not modify
the files or execute any of their contents.

The read-only registry provides `logs.search`, `metrics.inspect`,
`metadata.compare`, `dependencies.inspect`, `config_history.compare`, and
`code_history.inspect`. It validates bounded query arguments, returns
evidence-ID references, redacts common credential patterns in excerpts, and
records calls in an in-memory audit trail. See
[`docs/EVIDENCE_TOOLS.md`](./docs/EVIDENCE_TOOLS.md) for the interface and
limitations.

The Stage 5 investigation engine forms initial hypotheses, adaptively selects
relevant read-only tools, updates hypotheses from returned evidence, and
records evidence gaps and its stop reason. It supports the known synthetic
incident patterns and returns `unknown` or `ambiguous` when the evidence does
not support a single conclusion. It enforces configurable investigation
limits and retains successful results when an individual tool fails. It also
includes transparent but uncalibrated detection, classification,
root-cause-confidence, severity, and evidence-quality assessments. Phase 4
adds evidence-linked root-cause candidates, source-timestamp timelines,
explicit/inferred dependency paths, potential affected components, and
cautious causal links. Temporal order and rule matches are not proof of
causation. See
[`docs/INVESTIGATION.md`](./docs/INVESTIGATION.md) for categories, usage, and
limitations.

Stage 6 builds deterministic next-step proposals from the validated Stage 5
classification and diagnosis. Proposals cite only evidence returned by the
read-only tools; unknown, ambiguous, conflicting, and healthy results are
handled without inventing a root cause. `ApprovalRecorder` appends an
`approved`, `rejected`, or `deferred` decision for an existing proposal. It
only records the decision: it has no remediation or evidence-tool execution
path. Decision records are in memory and are lost when the process exits.
See [`docs/RECOMMENDATIONS_AND_APPROVAL.md`](./docs/RECOMMENDATIONS_AND_APPROVAL.md)
for details and a usage example.

Additional hackathon documentation:

- [`docs/TECHNICAL_DESIGN.md`](./docs/TECHNICAL_DESIGN.md) — architecture,
  Level 1 + Level 2 design, security, evaluation, and limitations
- [`docs/DEMO_GUIDE.md`](./docs/DEMO_GUIDE.md) — reproducible 13-step Windows
  PowerShell demo sequence for SYNTHETIC, PROMETHEUS, and REPLAY modes
- [`docs/USAGE_DECLARATION.md`](./docs/USAGE_DECLARATION.md) — actual runtime
  model/token/tool usage (0 LLM calls / 0 tokens), dependencies, and licenses

Investigation result masking now runs before returning engine output and before
reporting or persistence. It covers common credential assignments, provider
tokens, private-key blocks, URL credentials, email addresses, labeled phone
numbers, private IPv4 addresses, and sensitive field values; it is not
complete PII detection.
Evidence remains untrusted and the fixed read-only tool allowlist cannot be
expanded by evidence. Persist a sanitized investigation only when explicitly
requested:

```powershell
python -m backend.cli investigate schema_mismatch.json --save
python -m backend.cli history
python -m backend.cli show INV-<32-hex-characters>
```

Records are stored locally under `outputs/investigations/`; ordinary CLI and
dashboard runs do not persist automatically. Run both synthetic evaluation
suites with:

```powershell
python -m backend.evaluation --suite all
```

Known fixture labels and held-out labels are stored separately from scenario
inputs. Seven held-out scenarios exercise different synthetic patterns; the
set is small and in-repository, so its scores are not a production
generalization claim. See
[`docs/CLI_AND_REPORTS.md`](./docs/CLI_AND_REPORTS.md) and
[`docs/INVESTIGATION.md`](./docs/INVESTIGATION.md) for storage, security,
metrics, and limitations.

## Safety principles

- Use synthetic fixtures or a trusted Prometheus source with read-only
  permissions. The bundled Compose demo is synthetic and is not production
  telemetry.
- Prometheus network requests are limited to configured loopback origins and
  do not follow redirects; remote Prometheus endpoints are not currently
  supported.
- Treat incident evidence and model output as untrusted input.
- Keep evidence access read-only.
- Never execute remediation automatically.
- Human approval records a decision only; it never authorizes or triggers a
  fix.
- Do not store or expose credentials, API keys, or secrets.
