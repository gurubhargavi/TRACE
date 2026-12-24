"""Deterministic, evidence-linked incident classification rules."""

import json
import re
from collections.abc import Mapping

from backend.models import Incident
from backend.models.investigation import (
    ClassificationResult,
    EvidenceSignal,
    IncidentCategory,
)
from backend.tools.models import ToolResult


CATEGORY_ORDER: tuple[IncidentCategory, ...] = (
    "schema_mismatch",
    "pipeline_execution_failure",
    "sql_transformation_error",
    "api_rate_limit",
    "permission_failure",
    "configuration_change",
    "data_quality_issue",
    "dependency_failure",
    "application_code_defect",
    "performance_degradation",
    "healthy_system",
)

_ERROR_MARKER = re.compile(r"\b(error|exception|failed|failure|denied)\b", re.IGNORECASE)
_SUCCESS_MARKER = re.compile(
    r"\b(?:completed successfully|successfully completed|run succeeded)\b",
    re.IGNORECASE,
)
_SCHEMA_MARKER = re.compile(
    r"\b(?:column|field|schema)\b.{0,80}\b(?:missing|not found|does not exist|mismatch|invalid)\b"
    r"|\b(?:missing|not found|does not exist|mismatch|invalid)\b.{0,80}\b(?:column|field|schema)\b",
    re.IGNORECASE,
)
_RATE_LIMIT_MARKER = re.compile(
    r"\b(?:http(?:\s+status)?\s*)?429\b|rate[- ]limit|throttl",
    re.IGNORECASE,
)
_PERMISSION_MARKER = re.compile(
    r"\b(?:401|403)\b|permission denied|access denied|unauthorized|forbidden",
    re.IGNORECASE,
)
_SQL_MARKER = re.compile(
    r"\bsql\b.{0,100}\b(?:compil\w*|syntax|unexpected token|parse\w*)\b"
    r"|\b(?:compil\w*|syntax|parse\w*)\b.{0,100}\bsql\b",
    re.IGNORECASE,
)
_QUALITY_MARKER = re.compile(
    r"\bnulls?\b|\bnull_[a-z0-9_]*\b|data quality|validation(?: check)?|"
    r"duplicate (?:rows?|records?)|constraint violation|invalid (?:rows?|records?)|"
    r"missing (?:data|values?|rows?|records?|fields?|locations?)",
    re.IGNORECASE,
)
_DEPENDENCY_MARKER = re.compile(
    r"\b(?:upstream|downstream|dependency|dependent service)\b.{0,100}"
    r"\b(?:timed? out|timeout|unavailable|connection refused|failed|failure|error)\b"
    r"|\b(?:timed? out|timeout|unavailable|connection refused)\b.{0,100}"
    r"\b(?:upstream|downstream|dependency|dependent service)\b",
    re.IGNORECASE,
)
_CODE_DEFECT_MARKER = re.compile(
    r"\b(?:typeerror|attributeerror|nameerror|indexerror|traceback)\b"
    r"|\bunexpected\s+(?:none|null)\s+value\b.{0,100}"
    r"\b(?:format\w*|process\w*|access\w*|convert\w*)\b",
    re.IGNORECASE,
)
_PERFORMANCE_NAME = re.compile(r"(duration|latency|processing|elapsed)", re.IGNORECASE)
_FAILURE_COUNTER = re.compile(r"^(failed_runs?|failure_count|error_count|errors)$")


def _json_compatible(value: object) -> object:
    if isinstance(value, Mapping):
        return {key: _json_compatible(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_compatible(item) for item in value]
    return value


def _content_text(record_content: object) -> str:
    if isinstance(record_content, str):
        return record_content
    return json.dumps(
        _json_compatible(record_content),
        ensure_ascii=False,
        sort_keys=True,
        allow_nan=False,
    )


def _numeric_fields(value: object, prefix: str = "") -> dict[str, int | float]:
    result: dict[str, int | float] = {}
    if isinstance(value, Mapping):
        for key, nested in value.items():
            path = f"{prefix}.{key}" if prefix else key
            result.update(_numeric_fields(nested, path))
    elif isinstance(value, tuple):
        for index, nested in enumerate(value):
            result.update(_numeric_fields(nested, f"{prefix}[{index}]"))
    elif type(value) in (int, float):
        result[prefix.casefold()] = value
    return result


def _has_failure_counter(record_content: object) -> bool:
    return any(
        _FAILURE_COUNTER.fullmatch(key.rsplit(".", 1)[-1]) and value > 0
        for key, value in _numeric_fields(record_content).items()
    )


def _has_completed_success(record_content: object) -> bool:
    values = _numeric_fields(record_content)
    for completed_key, completed_value in values.items():
        if completed_key.rsplit(".", 1)[-1] != "completed_runs" or completed_value <= 0:
            continue
        parent = completed_key.rsplit(".", 1)[0] if "." in completed_key else ""
        sibling_values = {
            key.rsplit(".", 1)[-1]: value
            for key, value in values.items()
            if (key.rsplit(".", 1)[0] if "." in key else "") == parent
        }
        counters = {
            key: value
            for key, value in sibling_values.items()
            if _FAILURE_COUNTER.fullmatch(key)
        }
        if counters and all(value == 0 for value in counters.values()):
            return True
    return False


def _has_increased_performance_metric(record_content: object) -> bool:
    values = _numeric_fields(record_content)
    reference_prefixes = ("previous_", "usual_", "baseline_", "normal_")
    for key, current in values.items():
        leaf = key.rsplit(".", 1)[-1]
        if not leaf.startswith("current_"):
            continue
        metric_name = leaf[len("current_") :]
        if not _PERFORMANCE_NAME.search(metric_name):
            continue
        parent = key.rsplit(".", 1)[0] if "." in key else ""
        for prefix in reference_prefixes:
            reference = f"{parent}.{prefix}{metric_name}" if parent else f"{prefix}{metric_name}"
            if reference in values and current > values[reference]:
                return True
    return False


def _observation_ids(tool_results: tuple[ToolResult, ...], tool: str, kind: str) -> set[str]:
    return {
        observation.evidence_id
        for result in tool_results
        if result.tool_name == tool
        for observation in result.observations
        if observation.kind == kind
    }


def _build_result(
    incident: Incident,
    signals: list[EvidenceSignal],
    candidates: list[IncidentCategory],
    *,
    state: str,
    uncertainties: tuple[str, ...] = (),
) -> ClassificationResult:
    if state == "classified":
        category = candidates[0]
    else:
        category = "unknown"
    return ClassificationResult(
        incident_id=incident.incident_id,
        state=state,
        category=category,
        candidates=tuple(candidates),
        signals=tuple(
            sorted(
                signals,
                key=lambda signal: (
                    CATEGORY_ORDER.index(signal.category),
                    signal.evidence_id,
                    signal.rule_id,
                    signal.polarity,
                ),
            )
        ),
        uncertainties=uncertainties,
    )


def classify_incident(
    incident: Incident,
    tool_results: tuple[ToolResult, ...],
    *,
    inspect_all_evidence: bool = False,
) -> ClassificationResult:
    """Classify tool-returned evidence, or provisionally inspect the input bundle."""
    returned_ids = {
        reference.evidence_id
        for result in tool_results
        for reference in result.evidence
    }
    if inspect_all_evidence:
        returned_ids.update(record.evidence_id for record in incident.evidence)
    records = tuple(
        record for record in incident.evidence if record.evidence_id in returned_ids
    )

    records_by_id = {record.evidence_id: record for record in records}
    failure_ids = {
        record.evidence_id
        for record in records
        if (
            record.type == "log"
            and _ERROR_MARKER.search(_content_text(record.content))
        )
        or (record.type == "metric" and _has_failure_counter(record.content))
    }
    success_ids = {
        record.evidence_id
        for record in records
        if (
            record.type == "log" and _SUCCESS_MARKER.search(_content_text(record.content))
        )
        or (record.type == "metric" and _has_completed_success(record.content))
    }

    if failure_ids and success_ids:
        signals = []
        for evidence_id in sorted(failure_ids):
            failure_record = records_by_id[evidence_id]
            failure_description = (
                "A log records an error or failed execution outcome."
                if failure_record.type == "log"
                else "A metric records a non-zero failure or error counter."
            )
            signals.extend(
                (
                    EvidenceSignal(
                        evidence_id=evidence_id,
                        category="pipeline_execution_failure",
                        rule_id="conflicting_run_outcome",
                        polarity="supporting",
                        description=failure_description,
                    ),
                    EvidenceSignal(
                        evidence_id=evidence_id,
                        category="healthy_system",
                        rule_id="conflicting_run_outcome",
                        polarity="contradicting",
                        description="A log error conflicts with a healthy-run interpretation.",
                    ),
                )
            )
        for evidence_id in sorted(success_ids):
            signals.extend(
                (
                    EvidenceSignal(
                        evidence_id=evidence_id,
                        category="pipeline_execution_failure",
                        rule_id="conflicting_run_outcome",
                        polarity="contradicting",
                        description="A metric or log records a successful run outcome.",
                    ),
                    EvidenceSignal(
                        evidence_id=evidence_id,
                        category="healthy_system",
                        rule_id="conflicting_run_outcome",
                        polarity="supporting",
                        description="A metric or log records a successful run outcome.",
                    ),
                )
            )
        return _build_result(
            incident,
            signals,
            ["pipeline_execution_failure", "healthy_system"],
            state="ambiguous",
            uncertainties=("Failure and success evidence disagree; neither is discarded.",),
        )

    signals: list[EvidenceSignal] = []
    seen_signals: set[tuple[str, IncidentCategory, str]] = set()

    def add_signal(
        evidence_id: str,
        category: IncidentCategory,
        rule_id: str,
        description: str,
    ) -> None:
        key = (evidence_id, category, rule_id)
        if key in seen_signals:
            return
        seen_signals.add(key)
        signals.append(
            EvidenceSignal(
                evidence_id=evidence_id,
                category=category,
                rule_id=rule_id,
                description=description,
            )
        )

    schema_diff_ids = _observation_ids(tool_results, "metadata.compare", "schema_difference")
    config_diff_ids = _observation_ids(
        tool_results, "config_history.compare", "configuration_difference"
    )
    specific_categories: set[IncidentCategory] = set()

    for record in records:
        text = _content_text(record.content)
        if record.evidence_id in schema_diff_ids or (
            record.type in {"log", "metadata"} and _SCHEMA_MARKER.search(text)
        ):
            add_signal(
                record.evidence_id,
                "schema_mismatch",
                "schema_change_or_missing_field",
                "Evidence records a missing or changed schema field.",
            )
            specific_categories.add("schema_mismatch")
        if record.type in {"log", "metric"} and (
            _RATE_LIMIT_MARKER.search(text)
            or any(
                "throttl" in key.rsplit(".", 1)[-1] and value > 0
                for key, value in _numeric_fields(record.content).items()
            )
        ):
            add_signal(
                record.evidence_id,
                "api_rate_limit",
                "http_429_or_throttling",
                "Evidence records an HTTP 429 or throttling signal.",
            )
            specific_categories.add("api_rate_limit")
        if record.type in {"log", "configuration"} and _PERMISSION_MARKER.search(text):
            add_signal(
                record.evidence_id,
                "permission_failure",
                "access_denied_signal",
                "Evidence records a denied or unauthorized access signal.",
            )
            specific_categories.add("permission_failure")
        if record.type == "log" and _SQL_MARKER.search(text):
            add_signal(
                record.evidence_id,
                "sql_transformation_error",
                "sql_compilation_or_syntax_signal",
                "Evidence records a SQL compilation, parsing, or syntax failure.",
            )
            specific_categories.add("sql_transformation_error")
        if record.type in {"log", "metric", "metadata"} and _QUALITY_MARKER.search(text):
            add_signal(
                record.evidence_id,
                "data_quality_issue",
                "invalid_or_missing_data_signal",
                "Evidence records a null, validation, or data-quality signal.",
            )
            specific_categories.add("data_quality_issue")
        if record.type in {"log", "metric"} and _DEPENDENCY_MARKER.search(text):
            add_signal(
                record.evidence_id,
                "dependency_failure",
                "dependency_unavailable_or_timeout",
                "Evidence records an upstream or downstream dependency failure signal.",
            )
            specific_categories.add("dependency_failure")
        if record.type == "log" and _CODE_DEFECT_MARKER.search(text):
            add_signal(
                record.evidence_id,
                "application_code_defect",
                "application_exception_or_unexpected_value",
                "Evidence records an application exception or unexpected processing value.",
            )
            specific_categories.add("application_code_defect")

    for evidence_id in sorted(config_diff_ids & returned_ids):
        add_signal(
            evidence_id,
            "configuration_change",
            "paired_configuration_values_differ",
            "Evidence records different previous and current configuration values.",
        )
        specific_categories.add("configuration_change")

    performance_ids = {
        record.evidence_id
        for record in records
        if record.type == "metric" and _has_increased_performance_metric(record.content)
    }
    if config_diff_ids:
        for evidence_id in sorted(performance_ids):
            add_signal(
                evidence_id,
                "configuration_change",
                "configuration_and_metric_change_coexist",
                "A performance metric differs alongside a recorded configuration change; causation is unproven.",
            )
            specific_categories.add("configuration_change")
    elif performance_ids:
        for evidence_id in sorted(performance_ids):
            add_signal(
                evidence_id,
                "performance_degradation",
                "performance_metric_exceeds_reference",
                "A duration, latency, or processing metric exceeds its supplied reference.",
            )
        specific_categories.add("performance_degradation")

    for record in records:
        if any(signal.evidence_id == record.evidence_id for signal in signals):
            continue
        if record.type == "log" and record.evidence_id in failure_ids:
            add_signal(
                record.evidence_id,
                "pipeline_execution_failure",
                "explicit_execution_error",
                "A log records an error or failed execution outcome.",
            )
            specific_categories.add("pipeline_execution_failure")
        elif record.type == "metric" and _has_failure_counter(record.content):
            add_signal(
                record.evidence_id,
                "pipeline_execution_failure",
                "nonzero_failure_counter",
                "A metric records a non-zero failure or error counter.",
            )
            specific_categories.add("pipeline_execution_failure")

    if (
        incident.status.strip().upper() == "HEALTHY"
        and success_ids
        and not failure_ids
        and not specific_categories
    ):
        for evidence_id in sorted(success_ids):
            add_signal(
                evidence_id,
                "healthy_system",
                "positive_health_evidence",
                "Evidence records a successful run or zero-failure completion.",
            )
        specific_categories.add("healthy_system")

    candidates = [category for category in CATEGORY_ORDER if category in specific_categories]
    if not candidates:
        return _build_result(
            incident,
            [],
            [],
            state="unknown",
            uncertainties=("No supported incident signal was found in the returned evidence.",),
        )
    if len(candidates) == 1:
        return _build_result(incident, signals, candidates, state="classified")
    return _build_result(
        incident,
        signals,
        candidates,
        state="ambiguous",
        uncertainties=(
            "Independent evidence supports more than one category; no single category was selected.",
        ),
    )
