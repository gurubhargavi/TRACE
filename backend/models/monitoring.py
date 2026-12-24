"""Validated monitoring-source models and explicit data provenance."""

import hashlib
import json
import math
from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StrictStr, field_validator, model_validator


DataMode = Literal["LIVE", "REPLAY", "SYNTHETIC"]
MonitoringStatus = Literal["connected", "partial", "unavailable"]


def monitoring_evidence_id(group: str, labels: dict[str, str]) -> str:
    """Create a stable reference without copying potentially sensitive labels."""
    if not labels:
        return f"PROM-{group}"
    label_data = json.dumps(labels, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(label_data.encode("utf-8")).hexdigest()[:12]
    return f"PROM-{group}-{digest}"


class MonitoringSignal(BaseModel):
    """One validated, timestamped sample from an explicitly identified source."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    metric_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    value: float
    labels: dict[StrictStr, StrictStr] = Field(default_factory=dict)
    timestamp: AwareDatetime
    collected_at: AwareDatetime
    source: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    mode: DataMode

    @field_validator("value")
    @classmethod
    def value_must_be_finite(cls, value: float) -> float:
        if not math.isfinite(value):
            raise ValueError("metric value must be finite")
        return value

    @field_validator("labels")
    @classmethod
    def labels_must_be_bounded(cls, value: dict[str, str]) -> dict[str, str]:
        if len(value) > 32:
            raise ValueError("metric labels exceed the limit")
        if any(len(key) > 128 or len(item) > 256 for key, item in value.items()):
            raise ValueError("metric label exceeds the length limit")
        return value


class MonitoringSnapshot(BaseModel):
    """Bounded collection outcome; partial and unavailable states are explicit."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    mode: DataMode
    status: MonitoringStatus
    source: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    collected_at: AwareDatetime
    signals: tuple[MonitoringSignal, ...] = Field(max_length=1000)
    warnings: tuple[StrictStr, ...] = ()
    queries_attempted: int = Field(ge=0, le=50)

    @model_validator(mode="after")
    def signals_match_snapshot_provenance(self) -> "MonitoringSnapshot":
        if any(signal.mode != self.mode or signal.source != self.source for signal in self.signals):
            raise ValueError("monitoring signals must match snapshot source and mode")
        if self.status == "connected" and not self.signals:
            raise ValueError("connected snapshots must contain at least one signal")
        if self.status == "unavailable" and self.signals:
            raise ValueError("unavailable snapshots cannot contain signals")
        return self


class MonitoringConnectionStatus(BaseModel):
    """Current source connectivity for dashboard visibility."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    mode: DataMode
    connected: bool
    source: StrictStr
    checked_at: AwareDatetime
    message: StrictStr
