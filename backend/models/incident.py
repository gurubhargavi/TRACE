"""Validated representation of a synthetic data-system incident."""

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    StrictStr,
    field_serializer,
    field_validator,
    model_validator,
)

from backend.models.evidence import EvidenceRecord


class Incident(BaseModel):
    """Incident details and the evidence records supplied with the incident."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    incident_id: StrictStr
    source: StrictStr
    timestamp: AwareDatetime
    symptom: StrictStr
    pipeline: StrictStr | None = None
    status: StrictStr
    evidence: tuple[EvidenceRecord, ...]

    @field_serializer("evidence", return_type=list[EvidenceRecord])
    def serialize_evidence(self, value: tuple[EvidenceRecord, ...]) -> list[EvidenceRecord]:
        return list(value)

    @field_validator("incident_id", mode="before")
    @classmethod
    def normalize_incident_id(cls, value: object) -> object:
        return value.strip() if isinstance(value, str) else value

    @field_validator("incident_id", "source", "symptom", "status", "pipeline")
    @classmethod
    def reject_empty_text(cls, value: str | None) -> str | None:
        if value is not None and not value.strip():
            raise ValueError("must not be empty")
        return value

    @field_validator("evidence", mode="before")
    @classmethod
    def require_evidence_list(cls, value: object) -> object:
        if type(value) is not list:
            raise ValueError("evidence must be a list")
        return value

    @model_validator(mode="after")
    def evidence_ids_must_be_unique(self) -> "Incident":
        evidence_ids = [record.evidence_id for record in self.evidence]
        if len(evidence_ids) != len(set(evidence_ids)):
            raise ValueError("evidence IDs must be unique within an incident")
        return self
