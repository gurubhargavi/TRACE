# Stage 5: Classification, hypotheses, and diagnosis

## Scope and usage

Stage 5 adds a deterministic local investigation engine. It consumes an
already-validated `Incident`, invokes the six Stage 4 read-only evidence tools,
classifies patterns supported by their returned evidence, evaluates cautious
hypotheses, and returns a structured diagnosis.

```python
from backend.core import InvestigationEngine
from backend.sources import load_incident

incident = load_incident("schema_mismatch.json")
report = InvestigationEngine().investigate(incident)
print(report.model_dump_json(indent=2))
```

Run this from the TRACE project directory with its Python 3.13 environment
active.

## Classification

The reusable rule set recognizes these evidence patterns:

- Schema mismatch
- Pipeline execution failure
- SQL transformation error
- API rate limiting
- Permission failure
- Configuration change
- Data-quality issue
- Dependency failure
- Application processing error
- Performance degradation relative to a supplied metric reference
- Healthy state when both the incident status and positive evidence support it

The categories are rule labels, not guaranteed root causes. They are supported
by explicit content or observations from the validated evidence. If no rule
matches, the result is `unknown`. If multiple categories match or success and
failure records disagree, the result stays `ambiguous`; the engine does not
silently pick a winner.

## Hypotheses and diagnosis

Each possible explanation includes its evidence IDs, any contrary evidence
IDs, an assessment (`supported`, `inconclusive`, or `conflicting`), and a
plain-language basis. The engine does not generate numerical confidence
scores. Its diagnosis separates evidence-consistent observations from
inconclusive or conflicting outcomes and states uncertainty explicitly.

Rule matches establish that evidence resembles a known pattern; they do not
prove causation. In particular, a recorded configuration change or performance
increase is not treated as proof that the change caused the incident.

## Bounded processing and safety

- The engine accepts only a validated `Incident`.
- An incident may contain at most 500 evidence records for investigation.
- Incident and evidence text is limited to a combined 1,048,576-character
  investigation budget.
- A successful run makes exactly six fixed calls to the registered read-only
  tools; each query is limited to 500 records. A tool error stops the run.
- Tool errors are surfaced; the engine does not return a partial diagnosis.
- Every classification signal, hypothesis, and diagnosis reference must point
  to evidence returned by the tools.
- Evidence is scanned as data only. Log content is never executed or followed
  as instructions.
- Source incident bundles remain read-only. The engine does not apply
  recommendations or remediation.
- Results are deterministic for the same validated incident. Audit timestamps
  remain controlled by the Stage 4 audit trail.

The classifier uses explicit string and metric patterns, not an LLM. Its
pattern catalog is intentionally explainable and may return `unknown` for
unseen evidence formats. It does not estimate probability or severity.

## Tests

From the project directory in PowerShell, run:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

The Stage 5 tests use the checked-in synthetic bundles and in-memory synthetic
records; they make no network or production-system calls.
