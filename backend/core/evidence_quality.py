"""Heuristic evidence-quality assessment; not a calibrated trust model."""

from backend.models import Incident
from backend.models.detection import EvidenceQualityAssessment, EvidenceQualityResult
from backend.models.investigation import ClassificationResult, Hypothesis
from backend.tools.models import ToolResult


def _level(score: float) -> str:
    if score >= 70:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


def assess_evidence_quality(
    incident: Incident,
    classification: ClassificationResult,
    hypotheses: tuple[Hypothesis, ...],
    tool_results: tuple[ToolResult, ...],
) -> EvidenceQualityResult:
    """Assess source, freshness, relevance, consistency, and corroboration heuristically."""
    references = tuple(
        reference
        for result in tool_results
        for reference in result.evidence
    )
    if not references:
        return EvidenceQualityResult(
            overall_score=0,
            overall_level="low",
            assessments=(),
            missing_evidence=("At least one relevant evidence record.",),
        )

    supporting_ids = {
        evidence_id
        for hypothesis in hypotheses
        for evidence_id in hypothesis.supporting_evidence_ids
    }
    contrary_ids = {
        evidence_id
        for hypothesis in hypotheses
        for evidence_id in hypothesis.contrary_evidence_ids
    }
    sources = {
        reference.source
        for reference in references
        if reference.source
    }

    assessments: list[EvidenceQualityAssessment] = []
    for reference in references:
        score = 35.0
        factors: list[str] = []

        if reference.source:
            score += 15
            factors.append("Source provenance is present.")

        if reference.timestamp is None:
            factors.append("Evidence timestamp is missing; recency cannot be assessed.")
        else:
            age_seconds = abs(
                (reference.timestamp - incident.timestamp).total_seconds()
            )
            if age_seconds <= 24 * 60 * 60:
                score += 15
                factors.append("Evidence is within 24 hours of the incident.")
            else:
                factors.append("Evidence timestamp is outside a 24-hour freshness window.")

        if reference.evidence_id in supporting_ids:
            score += 25
            factors.append("Evidence supports a generated hypothesis.")
        elif reference.evidence_id in contrary_ids:
            score += 15
            factors.append("Evidence provides a documented contrary interpretation.")
        elif reference.evidence_id in {signal.evidence_id for signal in classification.signals}:
            score += 20
            factors.append("Evidence is linked to a classification signal.")
        else:
            factors.append("Evidence is not directly linked to a retained hypothesis.")

        if len(sources) >= 2:
            score += 10
            factors.append("Evidence is corroborated by independent named sources.")
        if reference.evidence_id in contrary_ids:
            score -= 15
            factors.append("Evidence conflicts with another retained interpretation.")

        score = max(0, min(100, score))
        assessments.append(
            EvidenceQualityAssessment(
                evidence_id=reference.evidence_id,
                level=_level(score),
                score=score,
                factors=tuple(factors),
            )
        )

    overall = sum(item.score for item in assessments) / len(assessments)
    missing: tuple[str, ...] = ()
    if len(sources) < 2:
        missing += ("Independent corroborating evidence from another source.",)
    if not supporting_ids:
        missing += ("Evidence that directly supports a single retained hypothesis.",)
    if len(references) < 2:
        missing += ("Additional relevant evidence from another evidence category.",)

    return EvidenceQualityResult(
        overall_score=overall,
        overall_level=_level(overall),
        assessments=tuple(assessments),
        missing_evidence=missing,
    )
