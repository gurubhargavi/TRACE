# Stage 7: CLI and structured JSON reports

## Command

Run commands from the TRACE project directory with Python 3.13:

```powershell
.\.venv\Scripts\python.exe -m backend.cli investigate schema_mismatch.json
```

By default, the JSON report is written to standard output. To save one:

```powershell
.\.venv\Scripts\python.exe -m backend.cli investigate schema_mismatch.json --output schema-report.json
```

`--output` accepts a simple ASCII `.json` filename, which is created inside
`outputs/`. Existing files are never overwritten. The CLI only loads bundles
from `data/incidents/`; path traversal and missing files are rejected by the
existing bounded incident loader. Success returns exit code `0`; handled input,
investigation, report, and output errors return `2` with a safe message on
standard error.

## Report format

The versioned `InvestigationReport` JSON envelope contains:

- `report_version`: currently `"1.0"`.
- `incident_id`: the incident identifier after common-pattern redaction.
- `investigation`: the validated Stage 5 classification, hypotheses,
  diagnosis, and six read-only tool results.
- `recommendation_plan`: the deterministic Stage 6 proposals and their safe
  evidence references.
- `approval_records`: an empty array for ordinary CLI runs. The CLI does not
  ask for approval or manufacture decisions. A caller using the Python API can
  pass records already returned by `ApprovalRecorder` to
  `backend.core.reporting.build_report`.

The report does not include the full source incident or full evidence records.
It includes only the bounded Stage 4 excerpts, which retain the existing
redaction and `untrusted` marker. Treat those excerpts as untrusted text.
Common secret-like incident/evidence identifiers are redacted; sensitive
evidence IDs are replaced with deterministic report-local aliases so links remain
consistent across tool results, classification, hypotheses, and diagnosis.
Non-sensitive evidence IDs remain unchanged. Reports have no generation-time
field, so repeated reports from the same input are byte-for-byte deterministic
unless approval records with different timestamps are included.

## Safety and limitations

- The CLI calls the existing incident loader and fixed read-only tool
  allowlist; it does not execute evidence, shell commands, or remediation.
- Source incident bundles are opened read-only and are not changed.
- Output files are created exclusively under `outputs/`; existing files are
  never replaced. Generated outputs remain ignored by Git.
- Approval decisions are included only when a caller explicitly supplies
  validated Stage 6 records. Stage 6 storage remains in-memory and is not
  durable across process restarts.
- The report format is currently version `1.0`; there is no migration logic
  because this is the first report schema.

Run the CLI and report regression tests with:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```
