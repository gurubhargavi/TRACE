"""In-memory structured audit trail for read-only tool invocations."""

from datetime import datetime, timezone
from threading import Lock
from typing import Callable, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, StrictStr

from backend.security.redaction import redact_text


AuditOutcome = Literal["success", "denied", "invalid", "error"]


class AuditEvent(BaseModel):
    """One tool invocation record; raw arguments and evidence are never stored."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_id: StrictStr
    timestamp: AwareDatetime
    tool_name: StrictStr
    incident_id: StrictStr | None
    outcome: AuditOutcome
    detail: StrictStr


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class AuditTrail:
    """Append-only in-memory audit events with an injectable clock for tests."""

    def __init__(self, clock: Callable[[], datetime] = _utc_now) -> None:
        self._clock = clock
        self._events: list[AuditEvent] = []
        self._lock = Lock()

    @property
    def events(self) -> tuple[AuditEvent, ...]:
        with self._lock:
            return tuple(self._events)

    def record(
        self,
        *,
        tool_name: str,
        incident_id: str | None,
        outcome: AuditOutcome,
        detail: str,
    ) -> AuditEvent:
        with self._lock:
            event = AuditEvent(
                event_id=f"AUD-{len(self._events) + 1:06d}",
                timestamp=self._clock(),
                tool_name=tool_name,
                incident_id=redact_text(incident_id) if incident_id is not None else None,
                outcome=outcome,
                detail=detail,
            )
            self._events.append(event)
            return event
