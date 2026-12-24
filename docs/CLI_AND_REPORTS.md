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

## Durable investigation history

Persistence is opt-in and does not change ordinary CLI or Streamlit runs:

```powershell
.\.venv\Scripts\python.exe -m backend.cli investigate schema_mismatch.json --save
.\.venv\Scripts\python.exe -m backend.cli history
.\.venv\Scripts\python.exe -m backend.cli show INV-<32-hex-characters>
```

`--save` stores the sanitized, validated report in
`outputs/investigations/`. The command prints its generated record ID to
standard error. `history` lists record IDs and timestamps; `show` validates and
prints one full record. Each record has a unique ID, incident ID, storage
timestamp, and the complete report model, including detection, hypotheses,
tool traces, evidence provenance, causal analysis, uncertainties, and stop
reason. Exclusive file creation prevents accidental replacement. Duplicate
IDs, malformed records, path traversal, oversized records, and partial writes
fail safely. Persistence stores bounded redacted excerpts and references, not
the original incident bundle or raw evidence. The directory is local and
ignored by Git; protect it according to local data-retention policy.

The existing `investigate` command remains stdout-only unless `--output` or
`--save` is explicitly supplied. Streamlit does not save records
automatically. Approval decisions remain in-memory and are not included in
persisted investigation records.

## Capture an offline replay

The CLI can capture only a usable, explicitly LIVE collection. It writes a new
snapshot under `outputs/` and refuses to replace an existing file:

```powershell
$env:TRACE_PROMETHEUS_MODE = "LIVE"
$env:TRACE_PROMETHEUS_URL = "http://127.0.0.1:9090"
.\.venv\Scripts\python.exe -m backend.cli capture-replay --output live-capture.json
$env:TRACE_REPLAY_FILE = "$PWD\outputs\live-capture.json"
```

The generated snapshot preserves source, sample values, sample timestamps,
collection timestamps, warnings, and query count. Both the snapshot and every
signal are changed to mode `REPLAY`; sensitive values are masked. The command
does not capture unavailable or empty collections and does not overwrite files.
The Streamlit REPLAY workflow reads the file without contacting Prometheus.

## Report format

New reports use schema version `1.1` and contain:

- `report_version`: `"1.1"`.
- `investigation_id`: deterministic identifier derived from the sanitized
  investigation result.
- `data_mode` and `monitoring_source`: explicit provenance for SYNTHETIC,
  LIVE, or REPLAY investigations.
- `collection_timestamp`: original monitoring collection time, or `null` for
  non-monitoring SYNTHETIC incident bundles.
- `validation_status`: `"validated"` after report-model validation.
- `incident_id`: the incident identifier after common-pattern redaction.
- `investigation`: validated detection, severity, confidence, classification,
  hypotheses, adaptive tool trace, evidence, causal analysis, uncertainties,
  and monitoring snapshot when applicable.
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
  validated Stage 6 records. They remain in-memory and are not durable across
  process restarts.
- The model accepts version `1.0` reports for compatibility; it does not rewrite
  or migrate existing files. New report builds emit `1.1`.

## Security and evaluation

Evidence and tool observations are untrusted data. The fixed registry exposes
only six allowlisted read-only tools; evidence cannot grant permissions or
trigger commands. Reports, engine results, and stored records pass through
central masking for common credentials, provider tokens, email addresses, and
sensitive fields, including labeled phone numbers and private IPv4 addresses.
This is pattern-based redaction, not complete PII detection or a guarantee that
every secret format is recognized.

Run the reproducible synthetic evaluations with:

```powershell
.\.venv\Scripts\python.exe -m backend.evaluation --suite all
.\.venv\Scripts\python.exe -m backend.evaluation --suite known
.\.venv\Scripts\python.exe -m backend.evaluation --suite held-out
```

The runner reads expected labels separately from scenario inputs and never
passes labels to the engine. It reports detection accuracy, precision, recall,
false-positive and false-negative rates, severity and failure-domain accuracy,
annotated evidence relevance, evidence provenance completeness, and labeled
stop-reason quality. Each score includes its formula and denominator.
For incident metrics, `potential_incident`, `confirmed_incident`, and `anomaly`
count as detected; `insufficient_evidence` is an abstention and counts as not
detected.
Root-cause accuracy is unavailable without independent root-cause labels;
confidence calibration is unavailable because this small synthetic set is
insufficient. The current run includes 17 known/mode scenarios and seven
held-out scenarios. The held-out patterns are in-repository and are not a
blind test; scores do not establish production generalization.

Recorded evaluation results for the current 24-scenario set:

- Detection: 17/19 labeled scenarios correct (89.47%); precision 13/13
  (100%); recall 13/15 (86.67%); false-positive rate 0/4 (0%); and
  false-negative rate 2/15 (13.33%). Abstentions count as not detected.
- Severity: 6/6 labeled scenarios correct (100%).
- Failure-domain classification: 15/15 labeled categories correct (100%).
- Evidence relevance: F1 7/7 annotated scenarios (100%).
- Evidence provenance: 35/35 cited evidence IDs traceable (100%).
- Stop-reason quality: 8/8 labeled scenarios acceptable (100%).
- Held-out category diagnosis: 5 correct, 0 incorrect, and 2 inconclusive out
  of 7 scenarios.

These are small, synthetic-set scores with authored expected labels, not
independently verified production estimates. In particular, 0/4 false
positives is too small to establish a low operational false-positive rate.
The evaluation runner reports unavailable root-cause accuracy and confidence
calibration as `null`, not zero.

Run the CLI and report regression tests with:

```powershell
python -m pytest -q
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```
