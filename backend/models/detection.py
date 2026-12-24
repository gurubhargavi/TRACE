"""Normalized detection, severity, confidence, and evidence-quality models."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictStr, model_validator


DetectionStatus = Literal[
    "normal",
    "anomaly",
    "potential_incident",
    "confirmed_incident",
    "insufficient_evidence",
]
AnomalyStatus = Literal[
    "normal",
    "isolated_anomaly",
    "corroborated_anomaly",
    "persistent_anomaly",
]
SeverityLevel = Literal["SEV-1", "SEV-2", "SEV-3", "SEV-4", "INFORMATIONAL"]
ConfidenceBand = Literal["low", "medium", "high"]
EvidenceQualityLevel = Literal["low", "medium", "high"]


class AnomalySignal(BaseModel):
    """One explainable deviation or abnormal signal."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    evidence_id: StrictStr
    rule_id: StrictStr
    metric_or_marker: StrictStr
    status: AnomalyStatus
    observed_value: StrictStr
    reference_value: StrictStr | None = None
    deviation_percent: float | None = Field(default=None, ge=-1000000, le=1000000)
    explanation: StrictStr


class DetectionResult(BaseModel):
    """Transparent incident-detection result without hidden heuristics."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: DetectionStatus
    explanation: StrictStr
    reasons: tuple[StrictStr, ...] = ()
    signals: tuple[AnomalySignal, ...] = ()
    missing_evidence: tuple[StrictStr, ...] = ()


class ConfidenceAssessment(BaseModel):
    """Heuristic confidence for one distinct investigation conclusion."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    score: float = Field(ge=0, le=100)
    band: ConfidenceBand
    methodology: StrictStr
    reasons: tuple[StrictStr, ...] = ()
    evidence_ids: tuple[StrictStr, ...] = ()

    @model_validator(mode="after")
    def evidence_ids_must_be_unique(self) -> "ConfidenceAssessment":
        if len(self.evidence_ids) != len(set(self.evidence_ids)):
            raise ValueError("confidence evidence IDs must be unique")
        return self


class SeverityAssessment(BaseModel):
    """Transparent severity assessment for human review."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    level: SeverityLevel
    score: float = Field(ge=0, le=100)
    reasons: tuple[StrictStr, ...] = ()
    evidence_ids: tuple[StrictStr, ...] = ()


class EvidenceQualityAssessment(BaseModel):
    """One evidence record's documented quality factors."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    evidence_id: StrictStr
    level: EvidenceQualityLevel
    score: float = Field(ge=0, le=100)
    factors: tuple[StrictStr, ...] = ()


class EvidenceQualityResult(BaseModel):
    """Collection-level evidence quality, not a calibrated statistical score."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    overall_score: float = Field(ge=0, le=100)
    overall_level: EvidenceQualityLevel
    assessments: tuple[EvidenceQualityAssessment, ...] = ()
    missing_evidence: tuple[StrictStr, ...] = ()
