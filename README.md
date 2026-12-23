# TRACE

TRACE (Trustworthy Root-cause Analysis & Change Evaluation) is a local,
synthetic-data project for investigating data-system incidents. It is designed
to help a person examine evidence, compare possible causes, and understand safe
next steps. TRACE is not a self-healing system and does not apply fixes.

## Main capabilities

The planned system will:

- Load and validate synthetic incident information.
- Classify incidents and evaluate competing root-cause hypotheses.
- Collect evidence from approved, read-only local sources.
- Produce evidence-backed diagnoses and remediation recommendations.
- Record human approval decisions without executing remediation.
- Export structured JSON reports and provide a dashboard.

These are project goals; capabilities will be implemented and verified in
stages. This initial setup does not yet include application functionality.

## Technology stack

- Python 3.13
- Git
- Pydantic for data validation (planned)
- pytest for tests (planned)
- Streamlit for the dashboard (planned)
- Python standard library for basic local file and JSON handling

Dependencies will be added only when needed in later implementation stages.

## Project structure

```text
TRACE/
├── backend/
│   ├── agents/
│   ├── api/
│   ├── core/
│   ├── models/
│   ├── security/
│   ├── sources/
│   └── storage/
├── data/
│   ├── incidents/
│   ├── logs/
│   ├── metadata/
│   └── metrics/
├── docs/
│   └── IMPLEMENTATION_PLAN.md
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

No application dependencies are needed for this setup stage. Later stages will
update `requirements.txt` before adding the packages needed to run or test the
implemented features.

## Safety principles

- Use synthetic data only; do not connect to production systems, cloud
  accounts, or external infrastructure.
- Treat incident evidence and model output as untrusted input.
- Keep evidence access read-only.
- Never execute remediation automatically.
- Human approval records a decision only; it never authorizes or triggers a
  fix.
- Do not store or expose credentials, API keys, or secrets.
