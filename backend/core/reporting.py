"""Build deterministic, redacted reports from validated Stage 5–6 results."""

import hashlib
import json

from pydantic import ValidationError

from backend.core.recommendations import build_recommendation_plan
from backend.core.results import InvestigationResult
from backend.models.approval import ApprovalRecord
from backend.models.report import InvestigationReport
from backend.security.sanitization import sanitize_investigation_result
from backend.security.redaction import redact_text


MAX_REPORT_APPROVAL_RECORDS = 1000


class ReportBuildError(ValueError):
    """Raised when a safe structured report cannot be constructed."""


def _sanitize_investigation(result: InvestigationResult) -> InvestigationResult:
    try:
        return sanitize_investigation_result(result)
    except ValueError:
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
    recommendation_plan = build_recommendation_plan(safe_investigation)
    stable_investigation = json.dumps(
        safe_investigation.model_dump(mode="json"),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    investigation_id = (
        "TRACE-INV-"
        + hashlib.sha256(stable_investigation.encode("utf-8")).hexdigest()[:32]
    )
    snapshot = safe_investigation.monitoring_snapshot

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
            report_version="1.1",
            investigation_id=investigation_id,
            data_mode=safe_investigation.data_mode,
            monitoring_source=(
                snapshot.source
                if snapshot is not None
                else safe_investigation.source
            ),
            collection_timestamp=(
                snapshot.collected_at if snapshot is not None else None
            ),
            validation_status="validated",
            incident_id=safe_incident_id,
            investigation=safe_investigation,
            recommendation_plan=recommendation_plan,
            approval_records=tuple(sanitized_approvals),
        )
    except ValidationError:
        raise ReportBuildError(
            "Investigation, recommendations, and decisions could not be combined safely."
        ) from None
