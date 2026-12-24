"""Structured, validated JSON report model for one TRACE investigation."""

from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StrictStr, model_validator

from backend.core.results import InvestigationResult
from backend.models.approval import ApprovalRecord
from backend.models.monitoring import DataMode
from backend.models.recommendation import RecommendationPlan


class InvestigationReport(BaseModel):
    """Public report envelope joining investigation, recommendations, and decisions."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    report_version: Literal["1.0", "1.1"] = "1.1"
    investigation_id: StrictStr | None = None
    data_mode: DataMode = "SYNTHETIC"
    monitoring_source: StrictStr = "synthetic incident bundle"
    collection_timestamp: AwareDatetime | None = None
    validation_status: Literal["validated"] = "validated"
    incident_id: StrictStr
    investigation: InvestigationResult
    recommendation_plan: RecommendationPlan
    approval_records: Annotated[tuple[ApprovalRecord, ...], Field(max_length=1000)] = ()

    @model_validator(mode="after")
    def report_sections_must_be_consistent(self) -> "InvestigationReport":
        investigation = self.investigation
        plan = self.recommendation_plan
        if self.report_version == "1.1":
            snapshot = investigation.monitoring_snapshot
            expected_source = (
                snapshot.source if snapshot is not None else investigation.source
            )
            expected_collection_time = (
                snapshot.collected_at if snapshot is not None else None
            )
            if not self.investigation_id or len(self.investigation_id) > 80:
                raise ValueError("version 1.1 reports require an investigation ID")
            if self.data_mode != investigation.data_mode:
                raise ValueError("report data mode must match the investigation")
            if self.monitoring_source != expected_source:
                raise ValueError("report source must match the investigation provenance")
            if self.collection_timestamp != expected_collection_time:
                raise ValueError("report collection timestamp must match the monitoring snapshot")
        if self.incident_id != investigation.incident_id or self.incident_id != plan.incident_id:
            raise ValueError("report sections must belong to the same incident")
        if (
            plan.classification_state != investigation.classification.state
            or plan.category != investigation.classification.category
        ):
            raise ValueError("recommendation plan must match the investigation classification")

        returned_evidence_ids = {
            reference.evidence_id
            for result in investigation.tool_results
            for reference in result.evidence
        }
        if not set(plan.source_evidence_ids).issubset(returned_evidence_ids):
            raise ValueError("report recommendation plan contains unavailable evidence")

        recommendation_ids = {
            item.recommendation_id for item in plan.recommendations
        }
        decision_ids: set[str] = set()
        for record in self.approval_records:
            if record.incident_id != self.incident_id:
                raise ValueError("approval record must belong to this incident")
            if record.recommendation_id not in recommendation_ids:
                raise ValueError("approval record must reference a report recommendation")
            if record.decision_id in decision_ids:
                raise ValueError("approval record IDs must be unique")
            decision_ids.add(record.decision_id)
        return self
