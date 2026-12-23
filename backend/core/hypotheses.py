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


def build_hypotheses(classification: ClassificationResult) -> tuple[Hypothesis, ...]:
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
                explanation=explanation,
            )
        )
    return tuple(hypotheses)
