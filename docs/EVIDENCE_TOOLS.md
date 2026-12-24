# Read-only evidence tools

## Scope

Stage 4 provides controlled inspection of evidence already present in a
validated `Incident`. Tools do not search arbitrary paths or external systems.
The tools themselves do not classify incidents, diagnose root causes,
recommend fixes, or perform remediation. Stage 5 composes their read-only
results in the deterministic investigation engine described in
[`INVESTIGATION.md`](./INVESTIGATION.md).

## Registry

Create a `ReadOnlyToolRegistry` and invoke a registered tool with an `Incident`
and optional query arguments:

```python
from backend.sources import load_incident
from backend.tools import ReadOnlyToolRegistry

incident = load_incident("schema_mismatch.json")
registry = ReadOnlyToolRegistry()
result = registry.invoke("logs.search", incident, {"query": "ERROR"})
print(result.model_dump_json(indent=2))
```

The registry only exposes these read-only operation names:

- `logs.search`
- `metrics.inspect`
- `metadata.compare`
- `dependencies.inspect`
- `config_history.compare`
- `code_history.inspect`

Each tool accepts the shared `EvidenceQuery` arguments: optional `component`,
`query`, timezone-aware `start_time` and `end_time`, and `limit` (1–500).
Text filters are limited to 256 characters. Unknown fields, invalid types, and
invalid ranges are rejected.

## Results and provenance

Results contain the incident ID, tool name, evidence references, and
deterministic observations. Each evidence reference preserves the evidence
identifier unless sensitive content requires a consistent alias, along with
type, optional timestamp, and source. Missing timestamps are retained as
missing; when a query has a time bound, undated evidence is excluded because
it cannot be verified against that range. References and observations are
marked `untrusted`. Excerpts are derived from, not written to, source records.
Credential assignments and sensitive-key values, authorization/cookie
headers, bearer and common provider tokens, credential-bearing database URLs,
private-key blocks, and email addresses are masked in returned data. Redaction
also masks private IPv4 addresses. It is deterministic pattern matching, not
complete secret or PII detection; IPv6 addresses and infrastructure names may
remain.
Local comparison tools may inspect in-memory configuration values to determine
whether they changed; observations and excerpts contain the masked values, not
the raw configuration.

Metric and metadata observations report comparisons or non-zero counters.
Dependency inspection reports explicit edges and downstream paths only when
those edges are present in evidence. These are evidence summaries, not severity
assignments or root-cause claims. Conflicting evidence remains attached to its
own evidence references.

## Permissions and audit

The registry applies an explicit allowlist. There are no write, shell, or
remediation tools. Unknown, unauthorized, invalid requests, and safely surfaced tool errors are
audited. The append-only `AuditTrail` is held in memory; it records operation,
incident, outcome, timestamp, and a safe fixed description, but not raw
arguments or evidence content.

The loader, models, and tools operate on local synthetic files/records only.
Tool invocation does not modify incident bundles or other source files.
