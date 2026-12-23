"""Read-only metadata and schema comparison."""

from collections.abc import Mapping

from backend.models import Incident
from backend.security.redaction import redact_label
from backend.tools.common import make_result, select_evidence
from backend.tools.models import EvidenceQuery, ToolObservation, ToolResult


def compare_metadata(incident: Incident, arguments: EvidenceQuery) -> ToolResult:
    records = select_evidence(incident, arguments, frozenset({"metadata"}))
    observations = []
    for record in records:
        content = record.content
        if not isinstance(content, Mapping):
            continue
        previous = content.get("previous_columns")
        current = content.get("current_columns")
        if not isinstance(previous, tuple) or not isinstance(current, tuple):
            continue
        if not all(isinstance(column, str) for column in (*previous, *current)):
            continue
        added = sorted(set(current) - set(previous))
        removed = sorted(set(previous) - set(current))
        if added or removed:
            details = []
            if added:
                details.append("added: " + ", ".join(redact_label(name) for name in added))
            if removed:
                details.append("removed: " + ", ".join(redact_label(name) for name in removed))
            observations.append(
                ToolObservation(
                    evidence_id=record.evidence_id,
                    kind="schema_difference",
                    description="Schema columns " + "; ".join(details) + ".",
                )
            )
    return make_result(
        "metadata.compare", incident, records, tuple(observations)
    )
