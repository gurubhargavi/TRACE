"""Validated, evidence-linked recommendations that require human review."""

from typing import Annotated, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictStr,
    field_validator,
    model_validator,
)

from backend.models.investigation import ClassificationState, IncidentCategory


RecommendationBasis = Literal["evidence_supported", "insufficient_evidence"]


class Recommendation(BaseModel):
    """A proposed next step; this model contains no execution instructions."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    recommendation_id: Annotated[StrictStr, Field(min_length=1, max_length=80)]
    incident_id: StrictStr
    category: IncidentCategory
    title: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    proposed_action: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    rationale: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    basis: RecommendationBasis
    evidence_ids: tuple[StrictStr, ...] = ()
    requires_human_approval: Literal[True] = True
    status: Literal["proposed"] = "proposed"

    @model_validator(mode="after")
    def evidence_basis_must_match_references(self) -> "Recommendation":
        if len(self.evidence_ids) != len(set(self.evidence_ids)):
            raise ValueError("recommendation evidence IDs must be unique")
        if self.basis == "evidence_supported" and not self.evidence_ids:
            raise ValueError("evidence-supported recommendations need evidence references")
        if self.basis == "insufficient_evidence" and self.evidence_ids:
            raise ValueError("insufficient-evidence recommendations cannot cite evidence")
        return self


class RecommendationPlan(BaseModel):
    """Recommendations and the exact investigation evidence available to cite."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    incident_id: StrictStr
    classification_state: ClassificationState
    category: IncidentCategory
    source_evidence_ids: Annotated[tuple[StrictStr, ...], Field(max_length=3000)]
    recommendations: Annotated[tuple[Recommendation, ...], Field(max_length=2)]

    @model_validator(mode="after")
    def recommendations_must_be_traceable(self) -> "RecommendationPlan":
        if len(self.source_evidence_ids) != len(set(self.source_evidence_ids)):
            raise ValueError("source evidence IDs must be unique")
        recommendation_ids = [item.recommendation_id for item in self.recommendations]
        if len(recommendation_ids) != len(set(recommendation_ids)):
            raise ValueError("recommendation IDs must be unique")
        available_ids = set(self.source_evidence_ids)
        for item in self.recommendations:
            if item.incident_id != self.incident_id:
                raise ValueError("recommendations must belong to this incident")
            if item.category != self.category:
                raise ValueError("recommendations must match the plan category")
            if not set(item.evidence_ids).issubset(available_ids):
                raise ValueError("recommendation references unavailable evidence")
        return self
