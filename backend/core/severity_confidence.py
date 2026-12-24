"""Transparent severity and separate confidence assessments."""

from backend.models.detection import (
    ConfidenceAssessment,
    DetectionResult,
    SeverityAssessment,
)
from backend.models.investigation import ClassificationResult, Diagnosis
from backend.tools.models import ToolResult


def assess_severity(
    incident_status: str,
    category: str,
    detection: DetectionResult,
    tool_results: tuple[ToolResult, ...],
    classification: ClassificationResult | None = None,
) -> SeverityAssessment:
    """Assign an explainable severity; it does not imply calibrated incident impact."""
    evidence_ids = tuple(
        sorted(
            {
                reference.evidence_id
                for result in tool_results
                for reference in result.evidence
            }
        )
    )
    reasons: list[str] = []

    if detection.status == "normal":
        level = "INFORMATIONAL"
        score = 10.0
        reasons.extend(
            (
                "No abnormal signal was detected.",
                "The incident evidence did not establish service disruption.",
            )
        )
    elif detection.status == "insufficient_evidence":
        level = "SEV-4"
        score = 25.0
        reasons.extend(
            (
                "The incident could not be confirmed.",
                "Severity is low because impact cannot be established from the evidence.",
            )
        )
    elif detection.status == "potential_incident":
        level = "SEV-4"
        score = 35.0
        reasons.append("A potential incident is present, but confirmation and scope are incomplete.")
    else:
        candidates = set(classification.candidates) if classification is not None else set()
        if category != "unknown":
            candidates.add(category)
        critical_categories = {
            "dependency_failure",
            "permission_failure",
            "pipeline_execution_failure",
            "schema_mismatch",
            "sql_transformation_error",
            "data_quality_issue",
        }
        elevated_categories = {
            "api_rate_limit",
            "application_code_defect",
            "configuration_change",
            "performance_degradation",
        }
        if candidates & critical_categories:
            level = "SEV-2"
            score = 75.0
            reasons.append(
                "At least one supported candidate category can disrupt processing or downstream data."
            )
        elif candidates & elevated_categories:
            level = "SEV-3"
            score = 55.0
            reasons.append(
                "Supported candidate categories indicate degraded operation or a bounded processing defect."
            )
        else:
            level = "SEV-4"
            score = 30.0
            reasons.append("The category is unknown, so operational impact cannot be established.")
        if classification is not None and classification.state == "ambiguous":
            reasons.append(
                "Severity uses the highest supported candidate category while diagnosis remains ambiguous."
            )

    if incident_status.strip().upper() in {"FAILED", "CRITICAL"}:
        if level == "SEV-3":
            level = "SEV-2"
            score = max(score, 70)
        elif level == "SEV-4":
            level = "SEV-3"
            score = max(score, 50)
        reasons.append(f"The supplied incident status is {incident_status.upper()}.")

    return SeverityAssessment(
        level=level,
        score=score,
        reasons=tuple(reasons),
        evidence_ids=evidence_ids,
    )


def _confidence(
    score: float,
    methodology: str,
    reasons: tuple[str, ...],
    evidence_ids: tuple[str, ...],
) -> ConfidenceAssessment:
    if score >= 70:
        band = "high"
    elif score >= 40:
        band = "medium"
    else:
        band = "low"
    return ConfidenceAssessment(
        score=score,
        band=band,
        methodology=methodology,
        reasons=reasons,
        evidence_ids=evidence_ids,
    )


def assess_confidence(
    detection: DetectionResult,
    classification: ClassificationResult,
    diagnosis: Diagnosis,
    tool_results: tuple[ToolResult, ...],
) -> tuple[ConfidenceAssessment, ConfidenceAssessment, ConfidenceAssessment]:
    evidence_ids = tuple(
        sorted(
            {
                reference.evidence_id
                for result in tool_results
                for reference in result.evidence
            }
        )
    )

    if detection.status == "confirmed_incident":
        detection_score = 75
        detection_reasons = ("Independent abnormal evidence from multiple records was returned.",)
    elif detection.status == "potential_incident":
        detection_score = 45
        detection_reasons = ("An abnormal signal was found, but it was not confirmed.",)
    elif detection.status == "normal":
        detection_score = 80
        detection_reasons = ("Healthy status and positive evidence were returned.",)
    elif detection.status == "anomaly":
        detection_score = 35
        detection_reasons = ("An anomaly was present but could not be promoted to a confirmed incident.",)
    else:
        detection_score = 20
        detection_reasons = ("Detection is blocked by missing or contradictory evidence.",)
    detection_confidence = _confidence(
        detection_score,
        "Transparent heuristic: corroboration, contradiction, and missing-evidence factors; not calibrated.",
        detection_reasons,
        evidence_ids,
    )

    if classification.state == "classified":
        classification_score = 65
        classification_reasons = ("Exactly one category has supporting evidence.",)
        if classification.category == "healthy_system":
            classification_score = 75
            classification_reasons = ("Exactly one healthy-system category has positive supporting evidence.",)
        if len({signal.evidence_id for signal in detection.signals}) >= 2:
            classification_score += 10
            classification_reasons += ("Multiple evidence records support the category.",)
    elif classification.state == "ambiguous":
        classification_score = 25
        classification_reasons = ("Multiple categories have independent supporting evidence.",)
    else:
        classification_score = 15
        classification_reasons = ("No category was supported by the existing rules.",)
    classification_confidence = _confidence(
        classification_score,
        "Transparent heuristic: candidate count, support, contradiction, and unknown-state factors; not calibrated.",
        classification_reasons,
        evidence_ids,
    )

    if diagnosis.status == "evidence_consistent":
        root_score = 45
        root_reasons = ("Evidence is consistent with a category, but the system does not prove causation.",)
    elif diagnosis.status == "no_issue_indicated":
        root_score = 80
        root_reasons = ("The evidence supports no identified root cause because no issue was indicated.",)
    elif diagnosis.status == "conflicting":
        root_score = 10
        root_reasons = ("Contradictory evidence prevents a root-cause conclusion.",)
    else:
        root_score = 20
        root_reasons = ("The evidence does not establish an underlying root cause.",)
    root_cause_confidence = _confidence(
        root_score,
        "Transparent heuristic: diagnosis status and contradiction; not calibrated as a causal probability.",
        root_reasons,
        evidence_ids,
    )

    return detection_confidence, classification_confidence, root_cause_confidence
