"""Read-only metric inspection with traceable comparisons and counter signals."""

from collections.abc import Mapping
from numbers import Real

from backend.models import EvidenceRecord, Incident
from backend.security.redaction import REDACTED, redact_label, redact_value
from backend.tools.common import make_result, select_evidence
from backend.tools.models import EvidenceQuery, ToolObservation, ToolResult


_REFERENCE_PREFIXES = ("previous_", "usual_", "baseline_", "normal_")
_NONZERO_SIGNAL_WORDS = ("fail", "error", "throttl", "timeout", "null")


def _numeric_leaves(value: object, prefix: str = "") -> dict[str, int | float]:
    values: dict[str, int | float] = {}
    if isinstance(value, Mapping):
        for key, nested in value.items():
            path = f"{prefix}.{key}" if prefix else key
            values.update(_numeric_leaves(nested, path))
    elif isinstance(value, tuple):
        for index, nested in enumerate(value):
            values.update(_numeric_leaves(nested, f"{prefix}[{index}]"))
    elif isinstance(value, Real) and not isinstance(value, bool):
        values[prefix] = value
    return values


def _metric_observations(record: EvidenceRecord) -> list[ToolObservation]:
    values = _numeric_leaves(record.content)
    observations = []
    for key, current in sorted(values.items()):
        leaf = key.rsplit(".", 1)[-1]
        safe_leaf = redact_label(leaf)
        if leaf.startswith("current_"):
            suffix = leaf[len("current_") :]
            for reference_prefix in _REFERENCE_PREFIXES:
                reference_key = f"{key.rsplit('.', 1)[0]}.{reference_prefix}{suffix}" if "." in key else f"{reference_prefix}{suffix}"
                if reference_key in values and values[reference_key] != current:
                    safe_name = redact_label(suffix)
                    observations.append(
                        ToolObservation(
                            evidence_id=record.evidence_id,
                            kind="metric_comparison",
                            description=(
                                f"Metric '{safe_name}' differs between the current and "
                                f"{reference_prefix[:-1]} values."
                            ),
                        )
                    )
                    break
        if current != 0 and any(word in leaf.casefold() for word in _NONZERO_SIGNAL_WORDS):
            safe_metric = safe_leaf
            if safe_metric == REDACTED:
                safe_metric = "sensitive metric"
            observations.append(
                ToolObservation(
                    evidence_id=record.evidence_id,
                    kind="nonzero_counter",
                    description=f"Metric '{safe_metric}' has a non-zero value.",
                )
            )
    return observations


def inspect_metrics(incident: Incident, arguments: EvidenceQuery) -> ToolResult:
    records = select_evidence(incident, arguments, frozenset({"metric"}))
    observations = tuple(
        observation
        for record in records
        for observation in _metric_observations(record)
    )
    return make_result("metrics.inspect", incident, records, observations)
