"""Validated request and result models shared by evidence inspection tools."""

from typing import Annotated, Literal

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StrictStr,
    field_validator,
    model_validator,
)

from backend.models.evidence import EvidenceType


ToolName = Literal[
    "logs.search",
    "metrics.inspect",
    "metadata.compare",
    "dependencies.inspect",
    "config_history.compare",
    "code_history.inspect",
]


class EvidenceQuery(BaseModel):
    """Common bounded filters accepted by all read-only inspection tools."""

    model_config = ConfigDict(extra="forbid")

    component: StrictStr | None = None
    query: StrictStr | None = None
    start_time: AwareDatetime | None = None
    end_time: AwareDatetime | None = None
    limit: Annotated[int, Field(strict=True, ge=1, le=500)] = 100

    @field_validator("component", "query")
    @classmethod
    def reject_blank_filters(cls, value: str | None) -> str | None:
        if value is not None and not value.strip():
            raise ValueError("filter must not be empty")
        if value is not None and len(value) > 256:
            raise ValueError("filter must not exceed 256 characters")
        return value

    @model_validator(mode="after")
    def time_range_must_be_ordered(self) -> "EvidenceQuery":
        if (
            self.start_time is not None
            and self.end_time is not None
            and self.start_time > self.end_time
        ):
            raise ValueError("start_time must not be later than end_time")
        return self


class EvidenceReference(BaseModel):
    """Safe reference to an original evidence record, retaining its provenance."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    evidence_id: StrictStr
    evidence_type: EvidenceType
    timestamp: AwareDatetime | None = None
    source: StrictStr | None
    excerpt: StrictStr
    trust_level: Literal["untrusted"] = "untrusted"


class ToolObservation(BaseModel):
    """A deterministic descriptive observation tied to one source evidence ID."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    evidence_id: StrictStr
    kind: StrictStr
    description: StrictStr
    trust_level: Literal["untrusted"] = "untrusted"


class ToolResult(BaseModel):
    """Structured, provenance-preserving output from one read-only tool."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tool_name: ToolName
    incident_id: StrictStr
    evidence: tuple[EvidenceReference, ...]
    observations: tuple[ToolObservation, ...] = ()

    @property
    def reference_count(self) -> int:
        return len(self.evidence)

    @model_validator(mode="after")
    def observations_must_reference_returned_evidence(self) -> "ToolResult":
        evidence_ids = {reference.evidence_id for reference in self.evidence}
        if any(
            observation.evidence_id not in evidence_ids
            for observation in self.observations
        ):
            raise ValueError("tool observations must reference returned evidence")
        return self
