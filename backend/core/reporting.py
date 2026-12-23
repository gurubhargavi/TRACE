"""Build deterministic, redacted reports from validated Stage 5–6 results."""

from collections.abc import Mapping

from pydantic import ValidationError

from backend.core.recommendations import build_recommendation_plan
from backend.core.results import InvestigationResult
from backend.models.approval import ApprovalRecord
from backend.models.report import InvestigationReport
from backend.security.redaction import redact_text


MAX_REPORT_APPROVAL_RECORDS = 1000
_EVIDENCE_ID_COLLECTIONS = {
    "evidence_ids",
    "supporting_evidence_ids",
    "contrary_evidence_ids",
}


class ReportBuildError(ValueError):
    """Raised when a safe structured report cannot be constructed."""


def _redacted_evidence_id_map(result: InvestigationResult) -> dict[str, str]:
    evidence_ids = {
        reference.evidence_id
        for tool_result in result.tool_results
        for reference in tool_result.evidence
    }
    sensitive_ids = sorted(
        evidence_id
        for evidence_id in evidence_ids
        if redact_text(evidence_id) != evidence_id
    )
    occupied = set(evidence_ids)
    aliases: dict[str, str] = {}
    next_alias_number = 1
    for evidence_id in sensitive_ids:
        while True:
            alias = f"TRACE-REDACTED-EVIDENCE-{next_alias_number:04d}"
            next_alias_number += 1
            if alias not in occupied:
                occupied.add(alias)
                aliases[evidence_id] = alias
                break
    return aliases


def _sanitize_report_value(
    value: object,
    *,
    field_name: str | None,
    incident_id: str,
    evidence_id_map: Mapping[str, str],
) -> object:
    if field_name == "incident_id" and isinstance(value, str):
        return incident_id
    if field_name == "evidence_id" and isinstance(value, str):
        return evidence_id_map.get(value, redact_text(value))
    if field_name in _EVIDENCE_ID_COLLECTIONS and isinstance(value, (list, tuple)):
        return [
            evidence_id_map.get(item, redact_text(item)) if isinstance(item, str) else item
            for item in value
        ]
    if isinstance(value, dict):
        return {
            key: _sanitize_report_value(
                item,
                field_name=key,
                incident_id=incident_id,
                evidence_id_map=evidence_id_map,
            )
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [
            _sanitize_report_value(
                item,
                field_name=None,
                incident_id=incident_id,
                evidence_id_map=evidence_id_map,
            )
            for item in value
        ]
    if isinstance(value, str):
        return redact_text(value)
    return value


def _sanitize_investigation(result: InvestigationResult) -> InvestigationResult:
    safe_incident_id = redact_text(result.incident_id)
    evidence_id_map = _redacted_evidence_id_map(result)
    raw_data = result.model_dump(mode="json")
    safe_data = _sanitize_report_value(
        raw_data,
        field_name=None,
        incident_id=safe_incident_id,
        evidence_id_map=evidence_id_map,
    )
    try:
        return InvestigationResult.model_validate(safe_data)
    except ValidationError:
        raise ReportBuildError(
            "The sanitized investigation failed report validation."
        ) from None


def build_report(
    investigation: InvestigationResult,
    *,
    approval_records: tuple[ApprovalRecord, ...] = (),
) -> InvestigationReport:
    """Create a JSON-ready report without exposing common secret patterns."""
    if not isinstance(investigation, InvestigationResult):
        raise ReportBuildError("a validated investigation result is required")
    if type(approval_records) is not tuple or len(approval_records) > MAX_REPORT_APPROVAL_RECORDS:
        raise ReportBuildError("approval records must be a tuple within the report limit")
    if any(not isinstance(record, ApprovalRecord) for record in approval_records):
        raise ReportBuildError("approval records must be validated ApprovalRecord objects")

    safe_incident_id = redact_text(investigation.incident_id)
    safe_investigation = _sanitize_investigation(investigation)
    recommendation_plan = build_recommendation_plan(investigation)

    sanitized_approvals = []
    for record in approval_records:
        if record.incident_id not in {investigation.incident_id, safe_incident_id}:
            raise ReportBuildError("an approval record belongs to a different incident")
        sanitized_approvals.append(
            ApprovalRecord(
                decision_id=record.decision_id,
                incident_id=safe_incident_id,
                recommendation_id=record.recommendation_id,
                decision=record.decision,
                reviewer_id=redact_text(record.reviewer_id),
                decided_at=record.decided_at,
            )
        )

    try:
        return InvestigationReport(
            incident_id=safe_incident_id,
            investigation=safe_investigation,
            recommendation_plan=recommendation_plan,
            approval_records=tuple(sanitized_approvals),
        )
    except ValidationError:
        raise ReportBuildError(
            "Investigation, recommendations, and decisions could not be combined safely."
        ) from None
