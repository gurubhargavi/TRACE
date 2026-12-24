"""Sanitize complete investigation results while preserving evidence links."""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING

from pydantic import ValidationError

from backend.models.incident import Incident
from backend.security.redaction import (
    REDACTED,
    REDACTED_EVIDENCE_ID_PREFIX,
    _SENSITIVE_KEY,
    redact_label,
    redact_text,
    redact_value,
)

if TYPE_CHECKING:
    from backend.core.results import InvestigationResult
    from backend.models.monitoring import MonitoringSnapshot


_EVIDENCE_ID_COLLECTIONS = {
    "evidence_ids",
    "supporting_evidence_ids",
    "contrary_evidence_ids",
    "source_evidence_ids",
    "new_evidence_ids",
    "new_supporting_evidence_ids",
    "new_contradictory_evidence_ids",
    "contradictory_evidence_ids",
}


class InvestigationSanitizationError(ValueError):
    """Raised when a safe investigation result cannot be validated."""


def _evidence_id_aliases(evidence_ids: set[str]) -> dict[str, str]:
    sensitive_ids = sorted(
        evidence_id
        for evidence_id in evidence_ids
        if redact_text(evidence_id) != evidence_id
    )
    occupied = set(evidence_ids)
    aliases: dict[str, str] = {}
    alias_number = 1
    for evidence_id in sensitive_ids:
        while True:
            alias = f"{REDACTED_EVIDENCE_ID_PREFIX}{alias_number:04d}"
            alias_number += 1
            if alias not in occupied:
                occupied.add(alias)
                aliases[evidence_id] = alias
                break
    return aliases


def prepare_incident_for_analysis(incident: Incident) -> Incident:
    """Normalize identifiers without masking values needed for local comparisons."""
    if not isinstance(incident, Incident):
        raise TypeError("a validated incident is required")
    evidence_ids = {record.evidence_id for record in incident.evidence}
    evidence_id_map = _evidence_id_aliases(evidence_ids)
    safe_incident_id = redact_text(incident.incident_id)

    def sanitize(value: object, field_name: str | None = None) -> object:
        if field_name == "incident_id" and isinstance(value, str):
            return safe_incident_id
        if field_name == "evidence_id" and isinstance(value, str):
            return evidence_id_map.get(value, redact_text(value))
        if isinstance(value, Mapping):
            sanitized = {}
            for key, item in value.items():
                safe_key = redact_text(key) if isinstance(key, str) else key
                if safe_key in sanitized:
                    safe_key = f"{safe_key}_{len(sanitized) + 1}"
                sanitized[safe_key] = sanitize(
                    item,
                    key if isinstance(key, str) else None,
                )
            return sanitized
        if isinstance(value, (list, tuple)):
            return [sanitize(item) for item in value]
        if isinstance(value, str):
            return redact_text(value)
        return value

    try:
        return Incident.model_validate(sanitize(incident.model_dump(mode="json")))
    except ValidationError:
        raise InvestigationSanitizationError(
            "The sanitized incident failed validation."
        ) from None


def sanitize_monitoring_snapshot(
    snapshot: MonitoringSnapshot,
) -> MonitoringSnapshot:
    """Return a validated snapshot with sensitive labels and provenance masked."""
    from backend.models.monitoring import MonitoringSnapshot

    if not isinstance(snapshot, MonitoringSnapshot):
        raise TypeError("a validated MonitoringSnapshot is required")
    payload = snapshot.model_dump(mode="json")
    payload["source"] = redact_text(payload["source"])
    payload["warnings"] = [redact_text(item) for item in payload["warnings"]]
    for signal in payload["signals"]:
        signal["metric_name"] = redact_label(signal["metric_name"])
        signal["source"] = redact_text(signal["source"])
        labels = redact_value(signal["labels"])
        if not isinstance(labels, dict):
            raise InvestigationSanitizationError(
                "Monitoring labels could not be sanitized safely."
            )
        signal["labels"] = labels
    try:
        return MonitoringSnapshot.model_validate(payload)
    except ValidationError:
        raise InvestigationSanitizationError(
            "The sanitized monitoring snapshot failed validation."
        ) from None


def sanitize_investigation_result(
    result: InvestigationResult,
) -> InvestigationResult:
    """Mask sensitive strings and IDs consistently across every result section."""
    from backend.core.results import InvestigationResult

    if not isinstance(result, InvestigationResult):
        raise TypeError("a validated investigation result is required")

    evidence_ids = {
        reference.evidence_id
        for tool_result in result.tool_results
        for reference in tool_result.evidence
    }
    evidence_id_map = _evidence_id_aliases(evidence_ids)

    safe_incident_id = redact_text(result.incident_id)

    def sanitize(value: object, field_name: str | None = None) -> object:
        if field_name == "incident_id" and isinstance(value, str):
            return safe_incident_id
        if field_name == "evidence_id" and isinstance(value, str):
            return evidence_id_map.get(value, redact_text(value))
        if field_name in _EVIDENCE_ID_COLLECTIONS and isinstance(value, (list, tuple)):
            return [
                evidence_id_map.get(item, redact_text(item)) if isinstance(item, str) else item
                for item in value
            ]
        if isinstance(value, Mapping):
            sanitized = {}
            for key, item in value.items():
                safe_key = redact_text(key) if isinstance(key, str) else key
                if safe_key in sanitized:
                    safe_key = f"{safe_key}_{len(sanitized) + 1}"
                sanitized[safe_key] = (
                    REDACTED
                    if isinstance(key, str) and _SENSITIVE_KEY.search(key)
                    else sanitize(item, key if isinstance(key, str) else None)
                )
            return sanitized
        if isinstance(value, (list, tuple)):
            return [sanitize(item) for item in value]
        if isinstance(value, str):
            return redact_text(value)
        return value

    try:
        return InvestigationResult.model_validate(
            sanitize(result.model_dump(mode="json"))
        )
    except ValidationError:
        raise InvestigationSanitizationError(
            "The sanitized investigation result failed validation."
        ) from None
