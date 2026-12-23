# TRACE Models and Validation

## What is Pydantic?

Pydantic is a Python library that checks incoming data against declared types
and rules. It can parse values such as ISO-formatted timestamps and reports
which fields failed validation.

## Why TRACE validates data

Incident bundles and evidence are untrusted input. Validation rejects malformed
or ambiguous records before later TRACE stages use them. The models only
represent and validate data: they do not execute evidence content, access
external systems, or apply remediation.

## Models

- `EvidenceRecord` represents one log, metric, metadata, configuration, or
  ticket item. Its timestamp must include a timezone, and its content must not
  be empty. Content is restricted to JSON-compatible values, rejects
  non-finite numbers, and is recursively frozen after validation.
- `Incident` represents an incident, its status and optional pipeline name,
  and a list of validated evidence records. Evidence IDs must be unique within
  the incident, including after surrounding ID whitespace is normalized.
  Evidence records are stored in an immutable sequence. Status is kept as
  non-empty text so values such as `FAILED` and `DEGRADED` are supported
  without limiting future statuses.

Both models reject unexpected fields and prevent attribute reassignment.
Evidence content is not interpreted or executed. Read-only mapping and tuple
values are converted back to ordinary JSON objects and arrays when serialized.

## Run the tests

From the project directory in PowerShell, activate the virtual environment and
run:

```powershell
.\.venv\Scripts\Activate.ps1
python -m unittest discover -s tests -v
```

The model tests use synthetic data created in memory. The loader tests read the
bundled synthetic incidents and use temporary files for malformed-input cases;
they do not modify the bundled fixtures.
