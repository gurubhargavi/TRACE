"""Read-only extraction of explicit dependency relationships from evidence."""

from collections.abc import Mapping

from backend.models import Incident
from backend.security.redaction import redact_label
from backend.tools.common import make_result, select_evidence
from backend.tools.models import EvidenceQuery, ToolObservation, ToolResult


def _names(value: object) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,)
    if isinstance(value, tuple) and all(isinstance(item, str) for item in value):
        return value
    return ()


def inspect_dependencies(incident: Incident, arguments: EvidenceQuery) -> ToolResult:
    records = select_evidence(incident, arguments, frozenset({"metadata", "configuration"}))
    edges = []
    observations = []
    for record in records:
        if not isinstance(record.content, Mapping):
            continue
        upstream = _names(record.content.get("upstream"))
        downstream = _names(record.content.get("downstream"))
        if len(upstream) == 1 and len(downstream) == 1:
            edges.append((upstream[0], downstream[0], record.evidence_id))
        dependencies = _names(record.content.get("dependencies"))
        for dependency in dependencies:
            observations.append(
                ToolObservation(
                    evidence_id=record.evidence_id,
                    kind="dependency_reference",
                    description=f"Explicit dependency recorded: {redact_label(dependency)}.",
                )
            )

    adjacency: dict[str, list[tuple[str, str]]] = {}
    for source, target, evidence_id in sorted(edges):
        adjacency.setdefault(source, []).append((target, evidence_id))
        observations.append(
            ToolObservation(
                evidence_id=evidence_id,
                kind="dependency_edge",
                description=(
                    f"Explicit dependency recorded: {redact_label(source)} -> "
                    f"{redact_label(target)}."
                ),
            )
        )

    if incident.pipeline is not None:
        pending = [incident.pipeline]
        visited = {incident.pipeline}
        while pending:
            source = pending.pop(0)
            for target, evidence_id in adjacency.get(source, []):
                if target in visited:
                    continue
                visited.add(target)
                pending.append(target)
                if source != incident.pipeline:
                    observations.append(
                        ToolObservation(
                            evidence_id=evidence_id,
                            kind="downstream_path",
                            description=(
                                f"Recorded downstream dependency path reaches "
                                f"{redact_label(target)}."
                            ),
                        )
                    )
    return make_result(
        "dependencies.inspect", incident, records, tuple(observations)
    )
