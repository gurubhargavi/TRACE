"""Shared deterministic filtering and safe evidence-reference helpers."""

import json
from collections.abc import Mapping

from backend.models import EvidenceRecord, Incident
from backend.security.redaction import redact_text, redact_value
from backend.tools.models import EvidenceQuery, EvidenceReference, ToolName, ToolObservation, ToolResult


def _content_text(record: EvidenceRecord) -> str:
    content = record.model_dump()["content"]
    if isinstance(content, str):
        return content
    return json.dumps(content, ensure_ascii=False, sort_keys=True, allow_nan=False)


def _component_matches(
    incident: Incident,
    record: EvidenceRecord,
    requested_component: str,
) -> bool:
    needle = requested_component.casefold()
    candidates = [record.source or "", incident.pipeline or ""]
    if isinstance(record.content, Mapping):
        for key in ("component", "pipeline", "service"):
            value = record.content.get(key)
            if isinstance(value, str):
                candidates.append(value)
    return any(needle in candidate.casefold() for candidate in candidates)


def select_evidence(
    incident: Incident,
    arguments: EvidenceQuery,
    evidence_types: frozenset[str],
) -> tuple[EvidenceRecord, ...]:
    """Select existing records only; stable order is timestamp then evidence ID."""
    selected = []
    for record in incident.evidence:
        if record.type not in evidence_types:
            continue
        if (
            arguments.start_time is not None
            and (
                record.timestamp is None
                or record.timestamp < arguments.start_time
            )
        ):
            continue
        if (
            arguments.end_time is not None
            and (
                record.timestamp is None
                or record.timestamp > arguments.end_time
            )
        ):
            continue
        if arguments.component is not None and not _component_matches(
            incident, record, arguments.component
        ):
            continue
        if (
            arguments.query is not None
            and arguments.query.casefold() not in _content_text(record).casefold()
        ):
            continue
        selected.append(record)
    selected.sort(
        key=lambda record: (
            record.timestamp is None,
            record.timestamp,
            record.evidence_id,
        )
    )
    return tuple(selected[: arguments.limit])


def _safe_excerpt(record: EvidenceRecord, maximum_length: int = 500) -> str:
    content = redact_value(record.model_dump()["content"])
    if isinstance(content, str):
        excerpt = content
    else:
        excerpt = json.dumps(content, ensure_ascii=False, sort_keys=True, allow_nan=False)
    if len(excerpt) > maximum_length:
        return excerpt[: maximum_length - 3] + "..."
    return excerpt


def reference_for(record: EvidenceRecord) -> EvidenceReference:
    return EvidenceReference(
        evidence_id=record.evidence_id,
        evidence_type=record.type,
        timestamp=record.timestamp,
        source=redact_text(record.source) if record.source is not None else None,
        excerpt=_safe_excerpt(record),
    )


def make_result(
    tool_name: ToolName,
    incident: Incident,
    records: tuple[EvidenceRecord, ...],
    observations: tuple[ToolObservation, ...] = (),
) -> ToolResult:
    return ToolResult(
        tool_name=tool_name,
        incident_id=redact_text(incident.incident_id),
        evidence=tuple(reference_for(record) for record in records),
        observations=tuple(
            observation.model_copy(
                update={
                    "kind": redact_text(observation.kind),
                    "description": redact_text(observation.description),
                }
            )
            for observation in observations
        ),
    )
