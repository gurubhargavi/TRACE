"""Produce a traceable diagnosis without claiming unsupported causality."""

from backend.models.investigation import (
    ClassificationResult,
    Diagnosis,
    Hypothesis,
)


_CATEGORY_LABELS = {
    "schema_mismatch": "schema mismatch",
    "pipeline_execution_failure": "pipeline execution failure",
    "sql_transformation_error": "SQL transformation error",
    "api_rate_limit": "API rate limiting",
    "permission_failure": "permission failure",
    "configuration_change": "configuration change",
    "data_quality_issue": "data-quality issue",
    "dependency_failure": "dependency failure",
    "application_code_defect": "application processing error",
    "performance_degradation": "performance degradation",
    "healthy_system": "healthy system state",
    "unknown": "unknown incident",
}


def build_diagnosis(
    classification: ClassificationResult,
    hypotheses: tuple[Hypothesis, ...],
) -> Diagnosis:
    """Summarize the rule-based findings and retain their evidence references."""
    evidence_ids = {
        signal.evidence_id for signal in classification.signals
    }
    for hypothesis in hypotheses:
        evidence_ids.update(hypothesis.supporting_evidence_ids)
        evidence_ids.update(hypothesis.contrary_evidence_ids)

    hypothesis_ids = tuple(hypothesis.hypothesis_id for hypothesis in hypotheses)
    if any(hypothesis.assessment == "conflicting" for hypothesis in hypotheses):
        status = "conflicting"
        summary = "Evidence supports competing incident interpretations; no single diagnosis is selected."
        uncertainties = (
            "The available records disagree about the incident outcome.",
            "A human should resolve the conflicting evidence before drawing a root-cause conclusion.",
        )
    elif classification.state == "unknown":
        status = "inconclusive"
        summary = "Available evidence is insufficient to identify an incident category or root cause."
        uncertainties = classification.uncertainties + (
            "No diagnosis is inferred from the incident description alone.",
        )
    elif classification.category == "healthy_system":
        status = "no_issue_indicated"
        summary = "Supplied evidence reports a healthy state; no failure diagnosis is supported."
        uncertainties = (
            "This conclusion is limited to the evidence supplied with the incident.",
        )
    elif classification.state == "ambiguous":
        status = "inconclusive"
        summary = "More than one incident category has supporting evidence; no single diagnosis is selected."
        uncertainties = classification.uncertainties + (
            "The classification rules do not rank competing categories.",
        )
    elif hypotheses and hypotheses[0].assessment == "supported":
        label = _CATEGORY_LABELS[classification.category]
        status = "evidence_consistent"
        summary = (
            f"Evidence is consistent with a possible {label}; this does not prove causation."
        )
        uncertainties = (
            "Rule matches describe evidence patterns and do not establish causal proof.",
        )
    else:
        label = _CATEGORY_LABELS[classification.category]
        status = "inconclusive"
        summary = (
            f"Evidence indicates {label}, but does not establish its underlying cause."
        )
        uncertainties = (
            "Additional validated evidence would be needed to support a root-cause conclusion.",
        )

    return Diagnosis(
        status=status,
        summary=summary,
        hypothesis_ids=hypothesis_ids,
        evidence_ids=tuple(sorted(evidence_ids)),
        uncertainties=uncertainties,
    )
