"""Read-only log search and repeated/error signal summaries."""

import re
from collections import Counter

from backend.models import Incident
from backend.tools.common import _content_text, make_result, select_evidence
from backend.tools.models import EvidenceQuery, ToolObservation, ToolResult


_ERROR_MARKER = re.compile(r"\b(error|exception|failed|failure)\b", re.IGNORECASE)


def search_logs(incident: Incident, arguments: EvidenceQuery) -> ToolResult:
    records = select_evidence(incident, arguments, frozenset({"log"}))
    normalized_text = {
        record.evidence_id: _content_text(record).strip().casefold() for record in records
    }
    counts = Counter(normalized_text.values())
    observations = []
    for record in records:
        text = _content_text(record)
        if _ERROR_MARKER.search(text):
            observations.append(
                ToolObservation(
                    evidence_id=record.evidence_id,
                    kind="error_signal",
                    description="Log content contains an error or failure marker.",
                )
            )
        if counts[normalized_text[record.evidence_id]] > 1:
            observations.append(
                ToolObservation(
                    evidence_id=record.evidence_id,
                    kind="repeated_log",
                    description="An identical log message appears multiple times in this result.",
                )
            )
    return make_result("logs.search", incident, records, tuple(observations))
