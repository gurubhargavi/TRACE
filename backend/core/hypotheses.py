"""Generate bounded, cautious hypotheses from classified evidence signals."""

from backend.models.investigation import (
    ClassificationResult,
    Hypothesis,
    IncidentCategory,
)


_STATEMENTS: dict[IncidentCategory, str] = {
    "schema_mismatch": "A schema or column mismatch may explain the reported pipeline failure.",
    "pipeline_execution_failure": "The pipeline recorded an execution failure; its underlying cause is undetermined.",
    "sql_transformation_error": "A SQL compilation or syntax issue may explain the transformation failure.",
    "api_rate_limit": "Request throttling may explain reduced availability of the dependent API.",
    "permission_failure": "A denied access request may explain the reported read failure.",
    "configuration_change": "A recorded configuration change may be related to changed processing behavior.",
    "data_quality_issue": "Invalid or missing values may explain the observed validation issue.",
    "dependency_failure": "An upstream dependency delay or failure may explain the downstream symptom.",
    "application_code_defect": "An application processing exception may explain the worker failure.",
    "performance_degradation": "Processing is slower than its supplied reference; the evidence does not identify a cause.",
    "healthy_system": "The supplied evidence indicates a healthy run.",
    "unknown": "Available evidence does not establish a specific incident explanation.",
}

_INCONCLUSIVE_CATEGORIES = {
    "pipeline_execution_failure",
    "configuration_change",
    "performance_degradation",
}

_EVIDENCE_GAPS = {
    "schema_mismatch": (
        ("metadata", "A read-only schema comparison."),
        ("log", "A related pipeline error or outcome log."),
        ("metric", "A metric describing processing impact."),
        ("configuration", "Configuration history for the affected pipeline."),
        ("ticket", "A deployment or change-history record."),
    ),
    "pipeline_execution_failure": (
        ("log", "A pipeline execution log."),
        ("metric", "Run outcome and processing metrics."),
        ("configuration", "Recent configuration history."),
        ("ticket", "Deployment or change-history records."),
        ("metadata", "Pipeline or schema context."),
    ),
    "sql_transformation_error": (
        ("log", "A transformation error log."),
        ("configuration", "Transformation configuration history."),
        ("ticket", "Deployment or code-change records."),
        ("metric", "Processing impact metrics."),
    ),
    "api_rate_limit": (
        ("log", "An API response or throttling log."),
        ("metric", "Request and throttling metrics."),
        ("metadata", "The affected dependency context."),
    ),
    "permission_failure": (
        ("log", "An access-denial log."),
        ("configuration", "Permission-related configuration history."),
        ("metadata", "The affected resource context."),
    ),
    "configuration_change": (
        ("configuration", "A before-and-after configuration comparison."),
        ("ticket", "A deployment or change-history record."),
        ("log", "A log linking the change to the symptom."),
        ("metric", "Processing metrics around the reported change."),
    ),
    "data_quality_issue": (
        ("metric", "A validation, null, or invalid-record metric."),
        ("metadata", "Schema or data-quality context."),
        ("log", "A related validation log."),
    ),
    "dependency_failure": (
        ("metadata", "Explicit upstream/downstream dependency context."),
        ("log", "A dependency availability or timeout log."),
        ("metric", "Dependency and processing metrics."),
    ),
    "application_code_defect": (
        ("log", "An application exception log."),
        ("ticket", "A deployment or code-change record."),
        ("configuration", "Relevant runtime configuration history."),
        ("metric", "Worker or processing impact metrics."),
    ),
    "performance_degradation": (
        ("metric", "A current metric and comparable baseline."),
        ("log", "A time-bounded worker or service log."),
        ("metadata", "The affected processing component context."),
    ),
    "healthy_system": (
        ("log", "A successful-run log."),
        ("metric", "A successful-run or health metric."),
    ),
}


def build_hypotheses(
    classification: ClassificationResult,
    *,
    available_evidence_types: frozenset[str] = frozenset(),
) -> tuple[Hypothesis, ...]:
    """Create at most one hypothesis per supported category, without scoring."""
    hypotheses = []
    for category in classification.candidates:
        if category == "healthy_system" and classification.state != "ambiguous":
            continue
        category_signals = [
            signal for signal in classification.signals if signal.category == category
        ]
        supporting_ids = tuple(
            sorted(
                {
                    signal.evidence_id
                    for signal in category_signals
                    if signal.polarity == "supporting"
                }
            )
        )
        contrary_ids = tuple(
            sorted(
                {
                    signal.evidence_id
                    for signal in category_signals
                    if signal.polarity == "contradicting"
                }
            )
        )
        if not supporting_ids:
            continue

        if contrary_ids:
            assessment = "conflicting"
            explanation = (
                "Supporting and contrary records disagree; neither is treated as authoritative."
            )
        elif category in _INCONCLUSIVE_CATEGORIES:
            assessment = "inconclusive"
            explanation = (
                "The evidence supports the observed condition but does not establish its cause."
            )
        else:
            assessment = "supported"
            explanation = (
                "The linked records match the category rule; this supports plausibility, not proof of cause."
            )

        hypotheses.append(
            Hypothesis(
                hypothesis_id=f"HYP-{category}",
                category=category,
                statement=_STATEMENTS[category],
                assessment=assessment,
                supporting_evidence_ids=supporting_ids,
                contrary_evidence_ids=contrary_ids,
                missing_evidence=tuple(
                    description
                    for evidence_type, description in _EVIDENCE_GAPS.get(category, ())
                    if evidence_type not in available_evidence_types
                ),
                explanation=explanation,
            )
        )
    return tuple(hypotheses)
