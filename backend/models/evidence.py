"""Validated, immutable representation of one incident evidence item."""

import math
from types import MappingProxyType
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, StrictStr, field_serializer, field_validator


EvidenceType = Literal["log", "metric", "metadata", "configuration", "ticket"]
type JsonValue = str | int | float | bool | None | list[JsonValue] | dict[str, JsonValue]
type EvidenceContent = str | int | float | bool | list[JsonValue] | dict[str, JsonValue]


def _validate_json_value(value: object, path: str = "content") -> None:
    if value is None or type(value) in (str, int, bool):
        return
    if type(value) is float:
        if not math.isfinite(value):
            raise ValueError(f"{path} must not contain NaN or Infinity")
        return
    if type(value) is list:
        for index, item in enumerate(value):
            _validate_json_value(item, f"{path}[{index}]")
        return
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError(f"{path} object keys must be strings")
            _validate_json_value(item, f"{path}.{key}")
        return
    raise ValueError(f"{path} contains a non-JSON value of type {type(value).__name__}")


def _freeze_json_value(value: JsonValue) -> object:
    if type(value) is list:
        return tuple(_freeze_json_value(item) for item in value)
    if type(value) is dict:
        return MappingProxyType(
            {key: _freeze_json_value(item) for key, item in value.items()}
        )
    return value


def _thaw_json_value(value: object) -> object:
    if isinstance(value, MappingProxyType):
        return {key: _thaw_json_value(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw_json_value(item) for item in value]
    return value


class EvidenceRecord(BaseModel):
    """A single piece of evidence as supplied by a local incident bundle."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    evidence_id: StrictStr
    type: EvidenceType
    timestamp: AwareDatetime | None = None
    content: EvidenceContent
    source: StrictStr | None = None

    @field_validator("evidence_id", mode="before")
    @classmethod
    def normalize_evidence_id(cls, value: object) -> object:
        return value.strip() if isinstance(value, str) else value

    @field_validator("evidence_id", "source")
    @classmethod
    def reject_empty_text(cls, value: str | None) -> str | None:
        if value is not None and not value.strip():
            raise ValueError("must not be empty")
        return value

    @field_validator("content", mode="before")
    @classmethod
    def validate_content(cls, value: object) -> object:
        if value is None:
            raise ValueError("content must not be empty")
        _validate_json_value(value)
        if isinstance(value, str) and not value.strip():
            raise ValueError("content must not be empty")
        if type(value) in (dict, list) and not value:
            raise ValueError("content must not be empty")
        return value

    @field_validator("content")
    @classmethod
    def make_content_immutable(cls, value: JsonValue) -> object:
        return _freeze_json_value(value)

    @field_serializer("content", return_type=EvidenceContent)
    def serialize_content(self, value: object) -> object:
        return _thaw_json_value(value)
