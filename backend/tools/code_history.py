"""Read-only inspection of synthetic deployment and change-history records."""

from collections.abc import Mapping

from backend.models import Incident
from backend.security.redaction import redact_label
from backend.tools.common import make_result, select_evidence
from backend.tools.models import EvidenceQuery, ToolObservation, ToolResult


_CHANGE_FIELDS = ("commit", "revision", "build", "deploy", "release", "version")


def inspect_code_history(incident: Incident, arguments: EvidenceQuery) -> ToolResult:
    candidates = select_evidence(
        incident, arguments, frozenset({"ticket", "configuration"})
    )
    records = []
    observations = []
    for record in candidates:
        content = record.content
        if record.type == "ticket":
            records.append(record)
            observations.append(
                ToolObservation(
                    evidence_id=record.evidence_id,
                    kind="change_record",
                    description="A ticket/change record is available for inspection.",
                )
            )
            continue
        if not isinstance(content, Mapping):
            continue
        fields = sorted(
            key
            for key in content
            if any(marker in key.casefold() for marker in _CHANGE_FIELDS)
        )
        if fields:
            records.append(record)
            observations.append(
                ToolObservation(
                    evidence_id=record.evidence_id,
                    kind="change_record",
                    description=(
                        "Change-history fields are present: "
                        + ", ".join(redact_label(field) for field in fields)
                        + "."
                    ),
                )
            )
    return make_result(
        "code_history.inspect", incident, tuple(records), tuple(observations)
    )
