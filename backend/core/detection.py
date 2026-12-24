"""Explainable, normalized detection for synthetic and replay evidence."""

import json
import re
from collections.abc import Mapping

from backend.models import Incident
from backend.models.detection import AnomalySignal, DetectionResult
from backend.models.investigation import ClassificationResult
from backend.tools.models import ToolResult


_ERROR_MARKER = re.compile(r"\b(error|exception|failed|failure|denied|unavailable|timeout)\b", re.I)
_SUCCESS_MARKER = re.compile(r"\b(?:completed successfully|successfully completed|run succeeded)\b", re.I)
_FAILURE_COUNTERS = {"failed_runs", "failure_count", "error_count", "errors"}


def _numeric_fields(value: object, prefix: str = "") -> dict[str, int | float]:
    result: dict[str, int | float] = {}
    if isinstance(value, Mapping):
        for key, nested in value.items():
            path = f"{prefix}.{key}" if prefix else key
            result.update(_numeric_fields(nested, path))
    elif isinstance(value, (list, tuple)):
        for index, nested in enumerate(value):
            result.update(_numeric_fields(nested, f"{prefix}[{index}]"))
    elif type(value) in (int, float):
        result[prefix.casefold()] = value
    return result


def _content_text(record_content: object) -> str:
    if isinstance(record_content, str):
        return record_content
    return json.dumps(record_content, ensure_ascii=False, sort_keys=True, default=str)


def detect_incident(
    incident: Incident,
    classification: ClassificationResult,
    tool_results: tuple[ToolResult, ...],
    *,
    performance_deviation_percent: float = 20.0,
) -> DetectionResult:
    """Detect normal, anomalous, incident, or insufficient-evidence states."""
    if performance_deviation_percent <= 0:
        raise ValueError("performance_deviation_percent must be greater than zero")

    returned_ids = {
        reference.evidence_id
        for result in tool_results
        for reference in result.evidence
    }
    records = tuple(record for record in incident.evidence if record.evidence_id in returned_ids)
    signals: list[AnomalySignal] = []
    failure_ids: set[str] = set()
    success_ids: set[str] = set()

    for record in records:
        text = _content_text(record.content)
        if record.type == "log":
            if _ERROR_MARKER.search(text):
                failure_ids.add(record.evidence_id)
                signals.append(
                    AnomalySignal(
                        evidence_id=record.evidence_id,
                        rule_id="error_or_failure_marker",
                        metric_or_marker="log status",
                        status="isolated_anomaly",
                        observed_value="error/failure marker",
                        explanation="The log contains an explicit error, failure, denial, unavailable, or timeout marker.",
                    )
                )
            if _SUCCESS_MARKER.search(text):
                success_ids.add(record.evidence_id)
        elif record.type == "metric":
            numeric = _numeric_fields(record.content)
            for key, value in sorted(numeric.items()):
                leaf = key.rsplit(".", 1)[-1]
                if leaf in _FAILURE_COUNTERS and value > 0:
                    failure_ids.add(record.evidence_id)
                    signals.append(
                        AnomalySignal(
                            evidence_id=record.evidence_id,
                            rule_id="nonzero_failure_counter",
                            metric_or_marker=leaf,
                            status="isolated_anomaly",
                            observed_value=str(value),
                            reference_value="0",
                            deviation_percent=(value / 1) * 100,
                            explanation="A failure or error counter is non-zero.",
                        )
                    )
                if (
                    value > 0
                    and any(marker in leaf for marker in ("throttl", "null", "invalid"))
                ):
                    signals.append(
                        AnomalySignal(
                            evidence_id=record.evidence_id,
                            rule_id="abnormal_counter",
                            metric_or_marker=leaf,
                            status="isolated_anomaly",
                            observed_value=str(value),
                            reference_value="0",
                            deviation_percent=(value / 1) * 100,
                            explanation="A throttling, null, or invalid-record counter is non-zero.",
                        )
                    )
                if leaf.endswith("_runs") or leaf == "completed_runs":
                    if leaf == "completed_runs" and value > 0:
                        success_ids.add(record.evidence_id)

            for key, observed in sorted(numeric.items()):
                leaf = key.rsplit(".", 1)[-1]
                if not leaf.startswith("current_"):
                    continue
                suffix = leaf[len("current_"):]
                parent = key.rsplit(".", 1)[0] if "." in key else ""
                for prefix in ("previous_", "usual_", "baseline_", "normal_"):
                    reference_key = f"{parent}.{prefix}{suffix}" if parent else f"{prefix}{suffix}"
                    if reference_key not in numeric:
                        continue
                    reference = numeric[reference_key]
                    if reference == 0:
                        continue
                    deviation = ((observed - reference) / abs(reference)) * 100
                    if deviation >= performance_deviation_percent:
                        signals.append(
                            AnomalySignal(
                                evidence_id=record.evidence_id,
                                rule_id="baseline_deviation",
                                metric_or_marker=suffix,
                                status="isolated_anomaly",
                                observed_value=str(observed),
                                reference_value=str(reference),
                                deviation_percent=deviation,
                                explanation=(
                                    f"{suffix} is {deviation:.1f}% above "
                                    f"the supplied {prefix[:-1]} reference."
                                ),
                            )
                        )

    signalled_ids = {signal.evidence_id for signal in signals}
    if classification.category != "healthy_system":
        for classification_signal in classification.signals:
            if (
                classification_signal.polarity != "supporting"
                or classification_signal.evidence_id in signalled_ids
            ):
                continue
            signals.append(
                AnomalySignal(
                    evidence_id=classification_signal.evidence_id,
                    rule_id=f"classification_{classification_signal.rule_id}",
                    metric_or_marker=classification_signal.category,
                    status="isolated_anomaly",
                    observed_value="category-specific evidence pattern",
                    explanation=classification_signal.description,
                )
            )
            signalled_ids.add(classification_signal.evidence_id)

    if not records:
        return DetectionResult(
            status="insufficient_evidence",
            explanation="No evidence was available to establish whether an incident occurred.",
            reasons=("The incident contains no returned evidence records.",),
            missing_evidence=(
                "At least one relevant log, metric, metadata, configuration, or ticket record.",
            ),
        )

    if incident.status.strip().upper() == "HEALTHY" and success_ids and not failure_ids and not signals:
        return DetectionResult(
            status="normal",
            explanation="The supplied evidence reports success and contains no abnormal signal.",
            reasons=("The incident status is HEALTHY.", "No returned evidence recorded an error or deviation."),
            signals=tuple(signals),
        )

    if failure_ids and success_ids:
        return DetectionResult(
            status="insufficient_evidence",
            explanation="Contradictory failure and success evidence disagree, so an incident cannot be confirmed.",
            reasons=("A failure outcome and a contradictory successful outcome were both returned.",),
            signals=tuple(signals),
            missing_evidence=("Evidence resolving the contradictory run or timestamp scope.",),
        )

    abnormal_ids = {signal.evidence_id for signal in signals}
    if len(abnormal_ids) >= 2:
        signals = [
            signal.model_copy(update={"status": "corroborated_anomaly"})
            for signal in signals
        ]
        return DetectionResult(
            status="confirmed_incident",
            explanation="Independent abnormal evidence from multiple records supports a confirmed incident.",
            reasons=tuple(
                dict.fromkeys(
                    signal.explanation for signal in signals
                )
            ),
            signals=tuple(signals),
        )

    anomaly_signals = tuple(signals)
    if anomaly_signals:
        return DetectionResult(
            status="potential_incident",
            explanation="An abnormal signal is present, but independent corroboration is insufficient.",
            reasons=tuple(dict.fromkeys(signal.explanation for signal in anomaly_signals)),
            signals=anomaly_signals,
            missing_evidence=(
                "A second independent abnormal evidence record or a repeated observation.",
            ),
        )

    if classification.state == "unknown":
        return DetectionResult(
            status="insufficient_evidence",
            explanation="Evidence exists, but no explainable anomaly or supported incident pattern was established.",
            reasons=("No existing rule matched the returned evidence.",),
            missing_evidence=(
                "Relevant logs from the affected component.",
                "Metrics covering the incident time window.",
                "Configuration or dependency context.",
            ),
        )

    return DetectionResult(
        status="anomaly",
        explanation="The evidence is abnormal, but no stronger incident state could be established.",
        reasons=("No incident-specific rule established an abnormal signal.",),
        signals=tuple(signals),
    )
