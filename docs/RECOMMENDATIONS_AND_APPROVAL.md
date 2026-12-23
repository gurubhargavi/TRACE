# Stage 6: Recommendations and approval recording

## Scope

Stage 6 presents proposed next steps based on the validated Stage 5
`InvestigationResult` and records human decisions. It does not perform fixes,
change evidence, contact external systems, or run commands. Stage 7's CLI and
JSON report workflow are not part of this implementation.

## Recommendations

Call `build_recommendation_plan` with an investigation result:

```python
from backend.core import InvestigationEngine, build_recommendation_plan
from backend.sources import load_incident

result = InvestigationEngine().investigate(load_incident("schema_mismatch.json"))
plan = build_recommendation_plan(result)
print(plan.model_dump_json(indent=2))
```

The engine selects from a bounded catalog of static, category-specific
proposals. Recommendations do not interpolate log text or other untrusted
evidence content. Evidence-backed proposals cite IDs from the result's
read-only tool outputs. IDs matching common secret patterns are omitted from
the proposal; in that case, TRACE asks for a separately prepared synthetic copy
with safe IDs rather than publishing the sensitive reference. An unknown
classification is explicitly labeled as insufficient evidence. Ambiguous or
conflicting findings get a reconciliation proposal, while a healthy result
gets no proposal. Recommendations are deterministic for the same investigation
result and do not contain numerical confidence scores.

Every recommendation remains in the `proposed` state and requires human
approval. These fields describe a review requirement; they do not enable
execution.

## Recording a human decision

```python
from backend.core import ApprovalRecorder

recorder = ApprovalRecorder()
record = recorder.record_decision(
    plan=plan,
    recommendation_id=plan.recommendations[0].recommendation_id,
    decision="approved",  # "approved", "rejected", or "deferred"
    reviewer_id="reviewer-01",
)
print(record.model_dump_json())
```

The recorder only accepts a recommendation ID in the supplied validated plan.
It stores immutable, append-only records with a timezone-aware timestamp and a
local reviewer identifier; it does not accept free-form notes. It holds at
most 1,000 records per recorder instance. Repeated decisions are retained as
separate records rather than silently replacing history. Secret-like reviewer
identifiers are rejected.

**Storage limitation:** records are held in memory and disappear when the
process exits. The implementation plan does not specify persistence semantics;
durable storage is not added in Stage 6.

## Safety and verification

- Recommendations are fixed text, not instructions extracted from evidence.
- Evidence is only referenced; source records are not modified.
- Approval recording invokes no tool, command, or remediation handler.
- Invalid plans, recommendation IDs, decisions, reviewer IDs, and timestamps
  fail without appending a record.

Run Stage 6 and regression tests from the project directory in PowerShell:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```
