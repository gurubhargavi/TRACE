# TRACE

TRACE (Trustworthy Root-cause Analysis & Change Evaluation) is a local,
synthetic-data project for investigating data-system incidents. It is designed
to help a person examine evidence, compare possible causes, and understand safe
next steps. TRACE is not a self-healing system and does not apply fixes.

## Main capabilities

Current and planned capabilities include:

- Loading and validating synthetic incident information.
- Classifying incidents and evaluating competing root-cause hypotheses.
- Collecting evidence from approved, read-only local sources.
- Producing evidence-backed diagnoses and remediation recommendations.
- Recording human approval decisions without executing remediation.
- Running investigations from the command line and exporting JSON reports.
- Providing a dashboard (planned for a later stage).

These are project goals; capabilities are being implemented and verified in
stages. TRACE currently includes validated incident and evidence models, a
read-only loader for local synthetic JSON incident bundles, an allowlisted
read-only evidence-tool registry with in-memory auditing, a deterministic
classification and diagnosis engine, evidence-linked next-step proposals, and
an in-memory recorder for human decisions. Stage 7 adds the command-line
workflow and structured JSON reports. TRACE does not prove root cause, execute
proposals, or perform remediation.

## Technology stack

- Python 3.13
- Git
- Pydantic v2 for structured model validation
- pytest for tests (planned)
- Streamlit for the dashboard (planned)
- Python standard library for basic local file and JSON handling
- Python's built-in `unittest` for models, loading, read-only tools,
  investigation, recommendations, approval, CLI, and report tests

Dependencies will be added only when needed in later implementation stages.

## Project structure

```text
TRACE/
├── backend/
│   ├── cli.py
│   ├── agents/
│   ├── api/
│   ├── core/
│   │   ├── __init__.py
│   │   ├── approval.py
│   │   ├── classification.py
│   │   ├── diagnosis.py
│   │   ├── engine.py
│   │   ├── hypotheses.py
│   │   ├── recommendations.py
│   │   ├── reporting.py
│   │   └── results.py
│   ├── models/
│   │   ├── __init__.py
│   │   ├── approval.py
│   │   ├── evidence.py
│   │   ├── incident.py
│   │   ├── investigation.py
│   │   ├── report.py
│   │   └── recommendation.py
│   ├── security/
│   │   ├── audit.py
│   │   ├── permissions.py
│   │   └── redaction.py
│   ├── sources/
│   │   └── incident_loader.py
│   ├── tools/
│   │   ├── common.py
│   │   ├── models.py
│   │   ├── registry.py
│   │   ├── logs.py
│   │   ├── metrics.py
│   │   ├── metadata.py
│   │   ├── dependencies.py
│   │   ├── config_history.py
│   │   └── code_history.py
│   └── storage/
├── data/
│   ├── incidents/
│   ├── logs/
│   ├── metadata/
│   └── metrics/
├── docs/
│   ├── EVIDENCE_TOOLS.md
│   ├── IMPLEMENTATION_PLAN.md
│   ├── INVESTIGATION.md
│   ├── MODELS_AND_VALIDATION.md
│   ├── CLI_AND_REPORTS.md
│   └── RECOMMENDATIONS_AND_APPROVAL.md
├── frontend/
├── outputs/
├── tests/
├── .gitignore
├── README.md
└── requirements.txt
```

Generated reports in `outputs/` are excluded from Git. Its `.gitkeep` file
preserves the empty folder in the repository.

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

Install the current project dependency from the virtual environment:

```powershell
python -m pip install -r requirements.txt
```

Run the current tests with Python's built-in test runner:

```powershell
python -m unittest discover -s tests -v
```

`requirements.txt` will be updated as later stages add dependencies.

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

The Stage 5 investigation engine invokes those six tools, applies deterministic
classification rules, compares possible explanations against the returned
evidence, and reports uncertainty. It supports the known synthetic incident
patterns and returns `unknown` or `ambiguous` when the evidence does not
support a single conclusion. It caps investigations at 500 evidence records
and does not assign arbitrary confidence scores. See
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

## Safety principles

- Use synthetic data only; do not connect to production systems, cloud
  accounts, or external infrastructure.
- Treat incident evidence and model output as untrusted input.
- Keep evidence access read-only.
- Never execute remediation automatically.
- Human approval records a decision only; it never authorizes or triggers a
  fix.
- Do not store or expose credentials, API keys, or secrets.
