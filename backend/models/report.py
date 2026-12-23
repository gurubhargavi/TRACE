"""Structured, validated JSON report model for one TRACE investigation."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictStr, model_validator

from backend.core.results import InvestigationResult
from backend.models.approval import ApprovalRecord
from backend.models.recommendation import RecommendationPlan


class InvestigationReport(BaseModel):
    """Public report envelope joining investigation, recommendations, and decisions."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    report_version: Literal["1.0"] = "1.0"
    incident_id: StrictStr
    investigation: InvestigationResult
    recommendation_plan: RecommendationPlan
    approval_records: Annotated[tuple[ApprovalRecord, ...], Field(max_length=1000)] = ()

    @model_validator(mode="after")
    def report_sections_must_be_consistent(self) -> "InvestigationReport":
        investigation = self.investigation
        plan = self.recommendation_plan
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
