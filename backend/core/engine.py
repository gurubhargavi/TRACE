"""Bounded deterministic orchestration for Stage 5 incident investigation."""

from collections.abc import Mapping

from backend.models import Incident
from backend.security.permissions import READ_ONLY_TOOL_NAMES
from backend.tools import ReadOnlyToolRegistry
from backend.tools.models import ToolResult

from backend.core.classification import classify_incident
from backend.core.diagnosis import build_diagnosis
from backend.core.hypotheses import build_hypotheses
from backend.core.results import InvestigationResult


MAX_EVIDENCE_RECORDS = 500
MAX_EVIDENCE_PER_TOOL = MAX_EVIDENCE_RECORDS
MAX_INCIDENT_TEXT_CHARS = 1_048_576
_TOOL_ORDER = tuple(sorted(READ_ONLY_TOOL_NAMES))


class InvestigationError(RuntimeError):
    """Base error for a rejected or incomplete Stage 5 investigation."""


class InvalidIncidentError(InvestigationError, TypeError):
    """Raised when the engine receives something other than a validated Incident."""


class InvestigationLimitError(InvestigationError):
    """Raised when an incident exceeds the deterministic evidence budget."""


def _incident_text_size(incident: Incident, stop_after: int) -> int:
    total = sum(
        len(value)
        for value in (
            incident.incident_id,
            incident.source,
            incident.symptom,
            incident.status,
            incident.pipeline or "",
        )
    ) + sum(
        len(record.evidence_id) + len(record.type) + len(record.source or "") + 40
        for record in incident.evidence
    )
    pending = [record.content for record in incident.evidence]
    while pending and total <= stop_after:
        value = pending.pop()
        if isinstance(value, Mapping):
            for key, nested in value.items():
                total += len(key)
                pending.append(nested)
        elif isinstance(value, (list, tuple)):
            pending.extend(value)
        elif isinstance(value, str):
            total += len(value)
        elif type(value) is int:
            total += min(stop_after + 1, value.bit_length() + 1)
        elif type(value) is float:
            total += 24
        elif type(value) is bool:
            total += 5
        elif value is None:
            total += 4
    return total


class InvestigationEngine:
    """Run fixed read-only tools, classify evidence, compare hypotheses, and diagnose."""

    def __init__(self, tool_registry: ReadOnlyToolRegistry | None = None) -> None:
        if tool_registry is not None and type(tool_registry) is not ReadOnlyToolRegistry:
            raise TypeError("tool_registry must be a TRACE ReadOnlyToolRegistry.")
        self._tool_registry = tool_registry or ReadOnlyToolRegistry()

    def investigate(self, incident: Incident) -> InvestigationResult:
        if not isinstance(incident, Incident):
            raise InvalidIncidentError("A validated Incident is required.")
        if len(incident.evidence) > MAX_EVIDENCE_RECORDS:
            raise InvestigationLimitError(
                f"Incident exceeds the {MAX_EVIDENCE_RECORDS}-record investigation limit."
            )
        if _incident_text_size(incident, MAX_INCIDENT_TEXT_CHARS) > MAX_INCIDENT_TEXT_CHARS:
            raise InvestigationLimitError(
                "Incident exceeds the investigation text-size limit."
            )

        tool_results = tuple(
            self._tool_registry.invoke(
                tool_name,
                incident,
                {"limit": MAX_EVIDENCE_PER_TOOL},
            )
            for tool_name in _TOOL_ORDER
        )
        for expected_name, result in zip(_TOOL_ORDER, tool_results):
            if not isinstance(result, ToolResult):
                raise InvestigationError("An evidence tool returned an invalid result.")
            if result.tool_name != expected_name or result.incident_id != incident.incident_id:
                raise InvestigationError("An evidence tool returned mismatched provenance.")

        classification = classify_incident(incident, tool_results)
        hypotheses = build_hypotheses(classification)
        diagnosis = build_diagnosis(classification, hypotheses)
        return InvestigationResult(
            incident_id=incident.incident_id,
            classification=classification,
            hypotheses=hypotheses,
            diagnosis=diagnosis,
            tool_results=tool_results,
        )
