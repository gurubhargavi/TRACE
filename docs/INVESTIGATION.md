# Stage 5: Classification, hypotheses, and diagnosis

## Scope and usage

Stage 5 adds a deterministic local investigation engine. It consumes an
already-validated `Incident`, forms provisional hypotheses from its evidence,
and adaptively selects relevant tools from the six Stage 4 read-only tools.
After each call it updates its classification and hypotheses from returned
evidence, then reports its diagnosis, remaining gaps, and stop reason.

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

Each possible explanation includes its evidence IDs, contrary evidence IDs,
missing evidence, an assessment (`supported`, `inconclusive`, or
`conflicting`), and a plain-language basis. The plan records initial
hypotheses, tool selection reasons, per-step evidence and hypothesis updates,
remaining gaps, configured limits, and why the investigation stopped. The
final diagnosis separates evidence-consistent observations from inconclusive
or conflicting outcomes and states uncertainty explicitly.

Rule matches establish that evidence resembles a known pattern; they do not
prove causation. In particular, a recorded configuration change or performance
increase is not treated as proof that the change caused the incident.

## Root-cause, timeline, and impact analysis

The result includes structured causal analysis built from the final
classification, evaluated hypotheses, detection signals, and tool-returned
evidence. A root-cause candidate is marked probable only when one supported
category has evidence from multiple evidence types. A single-source candidate
is possible; conflicting, generic, or insufficient hypotheses remain
inconclusive. The separate root-cause confidence score remains a heuristic,
not a causal probability.

Timeline events use original evidence timestamps and IDs, sorted
chronologically. Missing timestamps remain missing and are excluded from
time-filtered tool queries. Present timestamps are marked source-provided and
unverified; TRACE cannot independently establish their accuracy. No planner
step or inferred event is assigned an incident timestamp.

Dependency relationships are emitted only when the dependency tool returns
evidence containing an explicit upstream/downstream pair. Multi-edge paths are
marked inferred and cite every edge used. Components connected upstream or
downstream of the incident pipeline are potential contributors or impacts,
not confirmed outages. When no explicit edges are returned, no dependency path
or impact is inferred.

Causal-chain entries are marked probable or uncertain and cite the evidence
used to connect a category-specific record to a separate failure log. Temporal
order and category matches do not prove causation. The result retains
contributing hypotheses, reported/detected symptoms, contradictions, and
missing causal-mechanism evidence separately.

The investigation result also carries a normalized detection state, severity,
separate detection/classification/root-cause confidence heuristics, and
per-record evidence-quality assessments. These scores are transparent
heuristics and are **not calibrated probabilities**. An isolated metric
baseline deviation is reported as a potential incident, while contradictory
success/failure outcomes remain insufficient to confirm an incident. Severity
uses the highest supported category when classification is ambiguous and must
not be mistaken for confidence or measured business impact.

## Bounded processing and safety

- The engine accepts only a validated `Incident`.
- Default limits are six steps, six tool calls, 500 evidence records, 10
  seconds, and 1,048,576 bytes of input evidence. `InvestigationLimits` lets
  callers lower these ceilings; no tool is called more than once per run.
- Each step selects one allowlisted read-only tool based on current hypotheses,
  evidence gaps, and available evidence types. Tool arguments remain validated
  and bounded by the existing registry.
- A failed tool is recorded in the plan; successful results from earlier steps
  remain in the returned investigation.
- Time is checked before each synchronous local tool call and between steps.
  Tools inspect only already-loaded, size-bounded local evidence; an individual
  synchronous call cannot be preempted mid-execution.
- Every classification signal, hypothesis, and diagnosis reference must point
  to evidence returned by the tools.
- Causal conclusions, timeline entries, and dependency paths retain returned
  evidence references. Incident-reported component names are labeled as
  reported rather than independently confirmed.
- Provisional initial hypotheses may reference records in the validated input
  bundle; the final classification and diagnosis use only tool-returned
  evidence.
- Evidence is scanned as data only. Log content is never executed or followed
  as instructions.
- Evidence references and tool observations are marked `untrusted`. Their
  contents cannot change the static read-only tool registry or its permission
  policy; no language model or evidence-driven command execution is used.
- The engine sanitizes its returned result, including common password and
  token assignments, bearer and provider tokens, private-key blocks, URL
  credentials, email addresses, labeled phone numbers, private IPv4 addresses,
  and sensitive values under named fields.
  Sensitive evidence IDs receive consistent aliases where necessary.
- Redaction is pattern-based rather than a complete data-loss-prevention
  system. Unknown credential formats, indirect identifiers, and sensitive
  names, unlabeled phone numbers, IPv6 addresses, and infrastructure names may
  remain. Do not treat redaction as proof that arbitrary evidence is safe to
  disclose.
- Source incident bundles remain read-only. The engine does not apply
  recommendations or remediation.
- Planning and tool selection are deterministic for the same validated
  incident. Elapsed-time values are not included in the serialized result.
  Audit timestamps remain controlled by the Stage 4 audit trail.

The classifier uses explicit string and metric patterns, not an LLM. Its
pattern catalog is intentionally explainable and may return `unknown` for
unseen evidence formats. Confidence and severity are added by separate,
explicitly heuristic assessments; they do not claim statistical calibration
or proven causality.

## Security boundaries

The six registered evidence tools are fixed read-only local inspectors.
Unknown tools and attempts to add write, shell, or remediation operations are
rejected. Prometheus integration uses fixed HTTP GET queries. Persistence
writes are a separate, explicit local report-storage operation; they do not
modify incident bundles or monitored systems. Existing loader path confinement,
input size limits, and tool argument limits remain in force.

Prompt-injection-like text may be retained as evidence, but it is never an
instruction source. This deterministic architecture reduces the ways such
text can affect execution; it does not claim complete prompt-injection
immunity. Human review is still required for conclusions and exported data.

## Evaluation

Run the known fixture and separate held-out suites with:

```powershell
.\.venv\Scripts\python.exe -m backend.evaluation --suite all
.\.venv\Scripts\python.exe -m backend.evaluation --suite held-out
```

Inputs and ground-truth labels are separate files under
`data/evaluation/`; only incident inputs are passed to the investigation
engine. The held-out set contains seven synthetic cases with quota throttling,
duplicate records, upstream timeouts, a latency baseline change, an
unrecognized certificate inventory change, a recovered optional probe, and a
healthy watermark. The set is small and stored in the repository, so it is
not a blind external benchmark and does not establish production
generalization. Root-cause accuracy has no independent adjudicated labels;
confidence calibration is intentionally unavailable.

## Tests

From the project directory in PowerShell, run:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Tests use checked-in synthetic bundles and in-memory records; they make no
production-system calls. Phase 4 tests distinguish explicit source edges from
inferred paths. The evaluation scores are descriptive of this small synthetic
set only and are not estimates of production performance.
