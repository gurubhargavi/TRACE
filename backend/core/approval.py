"""Append-only in-memory recording of human recommendation decisions."""

from datetime import datetime, timezone
from threading import Lock
from typing import Callable

from pydantic import ValidationError

from backend.models.approval import ApprovalChoice, ApprovalRecord
from backend.models.recommendation import RecommendationPlan


MAX_APPROVAL_RECORDS = 1000


class ApprovalRecordError(ValueError):
    """Raised when a human decision cannot be safely recorded."""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class ApprovalRecorder:
    """Store decisions only; recording never invokes remediation or evidence tools."""

    def __init__(self, clock: Callable[[], datetime] = _utc_now) -> None:
        self._clock = clock
        self._records: list[ApprovalRecord] = []
        self._lock = Lock()

    @property
    def records(self) -> tuple[ApprovalRecord, ...]:
        with self._lock:
            return tuple(self._records)

    def record_decision(
        self,
        *,
        plan: RecommendationPlan,
        recommendation_id: str,
        decision: ApprovalChoice,
        reviewer_id: str,
    ) -> ApprovalRecord:
        """Append a validated decision for a recommendation present in the plan."""
        if not isinstance(plan, RecommendationPlan):
            raise ApprovalRecordError("a validated recommendation plan is required")
        if not isinstance(recommendation_id, str) or not any(
            item.recommendation_id == recommendation_id
            for item in plan.recommendations
        ):
            raise ApprovalRecordError("recommendation is not present in the supplied plan")

        with self._lock:
            if len(self._records) >= MAX_APPROVAL_RECORDS:
                raise ApprovalRecordError("decision record limit reached; no decision was recorded")
            decision_id = f"DEC-{len(self._records) + 1:06d}"
            try:
                record = ApprovalRecord.model_validate(
                    {
                        "decision_id": decision_id,
                        "incident_id": plan.incident_id,
                        "recommendation_id": recommendation_id,
                        "decision": decision,
                        "reviewer_id": reviewer_id,
                        "decided_at": self._clock(),
                    }
                )
            except ValidationError:
                raise ApprovalRecordError(
                    "decision input is invalid; no decision was recorded"
                ) from None
            self._records.append(record)
            return record
