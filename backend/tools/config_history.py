"""Read-only comparison of explicitly paired configuration values."""

import json
from collections.abc import Mapping

from backend.models import Incident
from backend.security.redaction import redact_label, redact_value
from backend.tools.common import make_result, select_evidence
from backend.tools.models import EvidenceQuery, ToolObservation, ToolResult


def _render_safe(key: str, value: object) -> str:
    redacted_fields = redact_value({key: value})
    if not isinstance(redacted_fields, dict):
        raise TypeError("redaction must return an object for keyed configuration values")
    redacted = redacted_fields[key]
    if isinstance(redacted, (dict, list)):
        return json.dumps(redacted, ensure_ascii=False, sort_keys=True, allow_nan=False)
    return str(redacted)


def compare_configuration(incident: Incident, arguments: EvidenceQuery) -> ToolResult:
    records = select_evidence(incident, arguments, frozenset({"configuration"}))
    observations = []
    for record in records:
        if not isinstance(record.content, Mapping):
            continue
        content = record.content
        for key, current in sorted(content.items()):
            if not key.startswith("current_"):
                continue
            setting = key[len("current_") :]
            previous_key = f"previous_{setting}"
            if previous_key not in content or content[previous_key] == current:
                continue
            observations.append(
                ToolObservation(
                    evidence_id=record.evidence_id,
                    kind="configuration_difference",
                    description=(
                        f"Configuration '{redact_label(setting)}' changed from "
                        f"{_render_safe(setting, content[previous_key])} to "
                        f"{_render_safe(setting, current)}."
                    ),
                )
            )
    return make_result(
        "config_history.compare", incident, records, tuple(observations)
    )
