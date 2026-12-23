"""Immutable records of human decisions about proposed recommendations."""

from typing import Annotated, Literal

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StrictStr,
    field_validator,
)

from backend.security.redaction import redact_text


ApprovalChoice = Literal["approved", "rejected", "deferred"]


class ApprovalRecord(BaseModel):
    """A human decision record; it cannot execute or authorize a remediation."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        hide_input_in_errors=True,
    )

    decision_id: Annotated[StrictStr, Field(pattern=r"^DEC-\d{6}$")]
    incident_id: StrictStr
    recommendation_id: StrictStr
    decision: ApprovalChoice
    reviewer_id: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    decided_at: AwareDatetime

    @field_validator("reviewer_id", mode="before")
    @classmethod
    def normalize_reviewer_id(cls, value: object) -> object:
        return value.strip() if isinstance(value, str) else value

    @field_validator("reviewer_id")
    @classmethod
    def reject_secret_like_reviewer_id(cls, value: str) -> str:
        if redact_text(value) != value:
            raise ValueError("reviewer_id must not contain secret-like values")
        return value
