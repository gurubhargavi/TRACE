"""Additive Level 2 remediation approval package models (read-only, non-executing)."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictStr,
    field_validator,
    model_validator,
)

from backend.models.monitoring import DataMode
from backend.security.redaction import redact_text


RiskLevel = Literal["low", "medium", "high", "critical"]
PackageDecisionChoice = Literal[
    "approved",
    "rejected",
    "request_further_investigation",
]


class RiskImpactAssessment(BaseModel):
    """Operational risk, impact, side-effect, and assumption summary."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    risk_level: RiskLevel
    operational_risks: tuple[StrictStr, ...] = Field(min_length=1)
    expected_impact: StrictStr = Field(min_length=1)
    potential_side_effects: tuple[StrictStr, ...] = Field(min_length=1)
    uncertainties_and_assumptions: tuple[StrictStr, ...] = Field(min_length=1)


class ValidationRollbackPlan(BaseModel):
    """Verification, success/failure signals, rollback, and stop conditions."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    verification_steps: tuple[StrictStr, ...] = Field(min_length=1)
    success_indicators: tuple[StrictStr, ...] = Field(min_length=1)
    failure_indicators: tuple[StrictStr, ...] = Field(min_length=1)
    rollback_considerations: tuple[StrictStr, ...] = Field(min_length=1)
    do_not_proceed_conditions: tuple[StrictStr, ...] = Field(min_length=1)


class RemediationProposalPackage(BaseModel):
    """Enriched Level 2 proposal linked strictly to a Stage 6 recommendation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    recommendation_id: Annotated[StrictStr, Field(min_length=1, max_length=80)]
    title: Annotated[StrictStr, Field(min_length=1, max_length=160)]
    recommended_action: Annotated[StrictStr, Field(min_length=1, max_length=1024)]
    why_recommended: Annotated[StrictStr, Field(min_length=1, max_length=1024)]
    target_component: Annotated[StrictStr, Field(min_length=1, max_length=256)]
    expected_outcome: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    basis: Literal["evidence_supported", "insufficient_evidence"]
    supporting_evidence_ids: tuple[StrictStr, ...] = ()
    preconditions: tuple[StrictStr, ...] = Field(min_length=1)
    dependencies: tuple[StrictStr, ...] = ()
    risk_impact: RiskImpactAssessment
    validation_rollback: ValidationRollbackPlan
    approval_allowed: StrictBool
    approval_blocked_reason: StrictStr | None = None
    requires_human_approval: Literal[True] = True
    execution_blocked: Literal[True] = True

    @model_validator(mode="after")
    def validate_safety_gate(self) -> "RemediationProposalPackage":
        if not self.approval_allowed and not self.approval_blocked_reason:
            raise ValueError(
                "proposals that block approval must explain why approval is blocked"
            )
        if self.basis == "insufficient_evidence" and self.approval_allowed:
            raise ValueError(
                "insufficient-evidence proposals cannot allow operational approval"
            )
        return self


class ApprovalPackageDecision(BaseModel):
    """Immutable human decision recorded against a Level 2 approval package."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    decision_id: Annotated[StrictStr, Field(pattern=r"^PKG-DEC-\d{6}$")]
    package_id: Annotated[StrictStr, Field(min_length=1, max_length=80)]
    incident_id: StrictStr
    recommendation_id: StrictStr
    decision: PackageDecisionChoice
    reviewer_id: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    decided_at: AwareDatetime
    notes: Annotated[StrictStr, Field(max_length=1000)] = ""

    @field_validator("reviewer_id", "notes", mode="before")
    @classmethod
    def normalize_text(cls, value: object) -> object:
        return value.strip() if isinstance(value, str) else value

    @field_validator("reviewer_id")
    @classmethod
    def reject_secret_like_reviewer(cls, value: str) -> str:
        if redact_text(value) != value:
            raise ValueError("reviewer_id must not contain secret-like values")
        return value

    @model_validator(mode="after")
    def reject_secret_or_missing_reason(self) -> "ApprovalPackageDecision":
        if self.decision == "rejected" and not self.notes:
            raise ValueError("rejecting a proposal requires a rejection reason")
        if self.notes and redact_text(self.notes) != self.notes:
            raise ValueError("decision notes must not contain secret-like values")
        return self


class EvidenceTimestampRef(BaseModel):
    """Traceable source timestamp paired with a returned evidence ID."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    evidence_id: StrictStr
    evidence_type: StrictStr
    source: StrictStr
    timestamp: AwareDatetime | None
    timestamp_status: Literal["source_timestamp_unverified", "missing"]


class Level2ApprovalPackage(BaseModel):
    """Complete read-only Level 2 remediation recommendation & approval package."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    package_version: Literal["1.0"] = "1.0"
    package_id: Annotated[StrictStr, Field(pattern=r"^TRACE-PKG-[0-9a-f]{32}$")]
    incident_id: StrictStr
    investigation_id: StrictStr
    created_at: AwareDatetime
    data_mode: DataMode
    monitoring_source: StrictStr
    incident_summary: StrictStr
    detection_status: StrictStr
    severity_level: StrictStr
    severity_score: float | None = None
    classification_category: StrictStr
    classification_state: StrictStr
    confidence_summary: dict[StrictStr, StrictStr]
    diagnosis_status: StrictStr
    root_cause_assessment: StrictStr
    root_cause_category: StrictStr
    root_cause_summary: StrictStr
    affected_components: tuple[StrictStr, ...] = ()
    supporting_evidence_ids: tuple[StrictStr, ...] = ()
    contradictory_evidence_ids: tuple[StrictStr, ...] = ()
    evidence_timestamps: tuple[EvidenceTimestampRef, ...] = ()
    causal_relationships: tuple[StrictStr, ...] = ()
    missing_evidence: tuple[StrictStr, ...] = ()
    limitations: tuple[StrictStr, ...] = ()
    proposals: tuple[RemediationProposalPackage, ...] = ()
    decisions: Annotated[tuple[ApprovalPackageDecision, ...], Field(max_length=1000)] = ()
    read_only_guarantee: Literal[True] = True
    execution_blocked: Literal[True] = True
    notice: StrictStr = (
        "TRACE Level 2 prepares structured remediation proposals and records human "
        "decisions only. Approval never executes automated changes on any system."
    )

    @model_validator(mode="after")
    def validate_decision_links(self) -> "Level2ApprovalPackage":
        proposal_map = {item.recommendation_id: item for item in self.proposals}
        seen_ids: set[str] = set()
        for decision in self.decisions:
            if decision.decision_id in seen_ids:
                raise ValueError("approval package decision IDs must be unique")
            seen_ids.add(decision.decision_id)
            if decision.package_id != self.package_id:
                raise ValueError("decision package_id must match this package")
            if decision.incident_id != self.incident_id:
                raise ValueError("decision incident_id must match this package")
            proposal = proposal_map.get(decision.recommendation_id)
            if proposal is None:
                raise ValueError("decision references an unknown proposal")
            if decision.decision == "approved" and not proposal.approval_allowed:
                raise ValueError(
                    "decision cannot approve a proposal blocked by safety checks"
                )
        return self
