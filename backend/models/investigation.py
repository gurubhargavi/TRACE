"""Immutable result models for deterministic incident investigations."""

from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    StrictStr,
    field_validator,
    model_validator,
)


IncidentCategory = Literal[
    "schema_mismatch",
    "pipeline_execution_failure",
    "sql_transformation_error",
    "api_rate_limit",
    "permission_failure",
    "configuration_change",
    "data_quality_issue",
    "dependency_failure",
    "application_code_defect",
    "performance_degradation",
    "healthy_system",
    "unknown",
]

ClassificationState = Literal["classified", "ambiguous", "unknown"]
SignalPolarity = Literal["supporting", "contradicting"]
HypothesisAssessment = Literal["supported", "inconclusive", "conflicting"]
DiagnosisStatus = Literal[
    "evidence_consistent",
    "inconclusive",
    "conflicting",
    "no_issue_indicated",
]


class EvidenceSignal(BaseModel):
    """One deterministic rule match linked to the evidence that triggered it."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    evidence_id: StrictStr
    category: IncidentCategory
    rule_id: StrictStr
    polarity: SignalPolarity = "supporting"
    description: StrictStr

    @field_validator("evidence_id", "rule_id", "description")
    @classmethod
    def reject_blank_text(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("must not be empty")
        return value


class ClassificationResult(BaseModel):
    """Category decision, supporting signals, and explicit uncertainty."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    incident_id: StrictStr
    state: ClassificationState
    category: IncidentCategory
    candidates: tuple[IncidentCategory, ...] = ()
    signals: tuple[EvidenceSignal, ...] = ()
    uncertainties: tuple[StrictStr, ...] = ()

    @model_validator(mode="after")
    def classification_state_must_match_evidence(self) -> "ClassificationResult":
        if len(self.candidates) != len(set(self.candidates)):
            raise ValueError("classification candidates must be unique")
        if self.state == "classified":
            if (
                self.category == "unknown"
                or self.candidates != (self.category,)
                or not self.signals
            ):
                raise ValueError("a classified result must select exactly one known category")
        elif self.state == "unknown":
            if (
                self.category != "unknown"
                or self.candidates
                or self.signals
                or not self.uncertainties
            ):
                raise ValueError("an unknown result cannot claim a supported category")
        elif self.category != "unknown" or not self.candidates or not self.signals:
            raise ValueError("an ambiguous result must preserve its supported candidates")
        if any(signal.category not in self.candidates for signal in self.signals):
            raise ValueError("classification signals must match a candidate category")
        return self


class Hypothesis(BaseModel):
    """A cautious possible explanation with support and contrary references."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    hypothesis_id: StrictStr
    category: IncidentCategory
    statement: StrictStr
    assessment: HypothesisAssessment
    supporting_evidence_ids: tuple[StrictStr, ...] = ()
    contrary_evidence_ids: tuple[StrictStr, ...] = ()
    missing_evidence: tuple[StrictStr, ...] = ()
    explanation: StrictStr

    @field_validator("hypothesis_id", "statement", "explanation")
    @classmethod
    def reject_blank_text(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("must not be empty")
        return value

    @model_validator(mode="after")
    def evidence_references_must_be_unique(self) -> "Hypothesis":
        if len(self.supporting_evidence_ids) != len(set(self.supporting_evidence_ids)):
            raise ValueError("supporting evidence IDs must be unique")
        if len(self.contrary_evidence_ids) != len(set(self.contrary_evidence_ids)):
            raise ValueError("contrary evidence IDs must be unique")
        if len(self.missing_evidence) != len(set(self.missing_evidence)):
            raise ValueError("hypothesis evidence gaps must be unique")
        if self.assessment == "conflicting" and (
            not self.supporting_evidence_ids or not self.contrary_evidence_ids
        ):
            raise ValueError("a conflicting hypothesis needs supporting and contrary evidence")
        if (
            self.assessment != "conflicting"
            and not self.supporting_evidence_ids
            and not (self.category == "unknown" and self.assessment == "inconclusive")
        ):
            raise ValueError("a non-conflicting hypothesis needs supporting evidence")
        return self


class Diagnosis(BaseModel):
    """Bounded investigation conclusion; never implies automatic remediation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: DiagnosisStatus
    summary: StrictStr
    hypothesis_ids: tuple[StrictStr, ...] = ()
    evidence_ids: tuple[StrictStr, ...] = ()
    uncertainties: tuple[StrictStr, ...] = ()

    @field_validator("summary")
    @classmethod
    def reject_blank_summary(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("summary must not be empty")
        return value

    @model_validator(mode="after")
    def references_must_be_unique(self) -> "Diagnosis":
        if len(self.hypothesis_ids) != len(set(self.hypothesis_ids)):
            raise ValueError("diagnosis hypothesis IDs must be unique")
        if len(self.evidence_ids) != len(set(self.evidence_ids)):
            raise ValueError("diagnosis evidence IDs must be unique")
        return self


