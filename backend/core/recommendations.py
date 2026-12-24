"""Generate bounded, static next-step proposals from investigation results."""

import hashlib

from backend.core.results import InvestigationResult
from backend.models.recommendation import Recommendation, RecommendationPlan
from backend.security.redaction import REDACTED_EVIDENCE_ID_PREFIX, redact_text


_CATEGORY_STEPS = {
    "schema_mismatch": (
        (
            "schema-review",
            "Review the schema contract",
            "Compare the recorded schemas with the expected pipeline contract and verify any mismatch with a synthetic test.",
            "The classifier found a schema-mismatch signal in the referenced evidence.",
        ),
        (
            "schema-test",
            "Validate a proposed mapping",
            "Draft a reviewed field mapping or contract adjustment and test it against synthetic fixtures before any separate deployment decision.",
            "A synthetic test can check a proposed schema adjustment without changing the source data.",
        ),
    ),
    "pipeline_execution_failure": (
        (
            "pipeline-review",
            "Review the failed pipeline stage",
            "Inspect the recorded failing task and surrounding log evidence to identify which pipeline stage reported the failure.",
            "The referenced evidence contains a pipeline-execution failure signal.",
        ),
        (
            "pipeline-test",
            "Reproduce the failure synthetically",
            "Reproduce the reported failure with a synthetic fixture and add or update a regression test before considering a change.",
            "A synthetic reproduction helps verify the observed failure without running a production pipeline.",
        ),
    ),
    "sql_transformation_error": (
        (
            "sql-review",
            "Review the transformation error",
            "Compare the recorded compilation or syntax error with the synthetic query revision and its expected inputs.",
            "The referenced evidence contains a SQL-transformation error signal.",
        ),
        (
            "sql-test",
            "Test a proposed query correction",
            "Validate any proposed query correction against a synthetic test dataset before a separate release decision.",
            "A synthetic dataset provides a bounded way to check a candidate query change.",
        ),
    ),
    "api_rate_limit": (
        (
            "rate-limit-review",
            "Review the throttling observations",
            "Review the recorded rate-limit responses alongside the supplied request metrics and their time window.",
            "The referenced evidence contains an API rate-limit signal.",
        ),
        (
            "rate-limit-test",
            "Evaluate retry behavior synthetically",
            "Evaluate a bounded retry or backoff policy in a synthetic test harness; do not change a live integration from this recommendation.",
            "Synthetic testing can compare retry behavior without contacting an external service.",
        ),
    ),
    "permission_failure": (
        (
            "permission-review",
            "Verify the intended read scope",
            "Have an authorized reviewer compare the synthetic source's intended read operation with its local access policy.",
            "The referenced evidence contains a permission-failure signal.",
        ),
        (
            "permission-test",
            "Validate local test permissions",
            "After the intended scope is confirmed, validate any proposed permission adjustment in the local synthetic setup without exposing credentials.",
            "This keeps permission review limited to the local test setup.",
        ),
    ),
    "configuration_change": (
        (
            "config-review",
            "Compare the recorded settings",
            "Compare the recorded previous and current settings with the metric change; treat timing as correlation, not proof of cause.",
            "The referenced evidence contains a configuration-change signal.",
        ),
        (
            "config-test",
            "Evaluate settings in isolation",
            "Evaluate candidate settings in an isolated synthetic run before considering any separate change.",
            "An isolated synthetic run can test a candidate without modifying the investigated configuration.",
        ),
    ),
    "data_quality_issue": (
        (
            "quality-review",
            "Trace the reported invalid values",
            "Trace the reported null or invalid values to a synthetic input row or source field using the supplied evidence.",
            "The referenced evidence contains a data-quality signal.",
        ),
        (
            "quality-test",
            "Test a validation rule",
            "Add or adjust a validation check in tests and verify it against synthetic examples before proposing broader use.",
            "Synthetic examples can check the validation behavior without changing source records.",
        ),
    ),
    "dependency_failure": (
        (
            "dependency-review",
            "Review the dependency observations",
            "Review the logged timeout or dependency error alongside the corresponding synthetic dependency metrics.",
            "The referenced evidence contains a dependency-failure signal.",
        ),
        (
            "dependency-test",
            "Test dependency handling locally",
            "Test timeout and retry behavior with a local synthetic dependency stub before considering policy changes.",
            "A local stub avoids contacting external infrastructure.",
        ),
    ),
    "application_code_defect": (
        (
            "application-review",
            "Review the application exception",
            "Review the recorded exception and its surrounding processing context without treating log text as instructions.",
            "The referenced evidence contains an application-processing error signal.",
        ),
        (
            "application-test",
            "Add a regression test",
            "Add a regression test for the reported input or value before proposing an application change.",
            "A regression test can verify the observed behavior before any separate change decision.",
        ),
    ),
    "performance_degradation": (
        (
            "performance-review",
            "Compare performance with its baseline",
            "Compare the supplied duration or latency with its recorded baseline and inspect workload differences.",
            "The referenced evidence contains a performance-degradation signal.",
        ),
        (
            "performance-sample",
            "Gather bounded synthetic metrics",
            "Gather a bounded read-only sample of synthetic metrics before proposing performance tuning.",
            "Additional comparable measurements can clarify whether the observed change is persistent.",
        ),
    ),
}


def _recommendation_id(incident_id: str, step_code: str) -> str:
    digest = hashlib.sha256(f"{incident_id}\0{step_code}".encode("utf-8")).hexdigest()
    return f"REC-{digest}"


def _safe_references(evidence_ids: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(
        sorted(
            {
                item
                for item in evidence_ids
                if not item.startswith(REDACTED_EVIDENCE_ID_PREFIX)
                and redact_text(item) == item
            }
        )
    )


def _build_recommendation(
    *,
    incident_id: str,
    category: str,
    step_code: str,
    title: str,
    action: str,
    rationale: str,
    evidence_ids: tuple[str, ...],
    evidence_supported: bool,
) -> Recommendation:
    return Recommendation(
        recommendation_id=_recommendation_id(incident_id, step_code),
        incident_id=incident_id,
        category=category,
        title=title,
        proposed_action=action,
        rationale=rationale,
        basis="evidence_supported" if evidence_supported else "insufficient_evidence",
        evidence_ids=evidence_ids,
    )


def build_recommendation_plan(
    investigation: InvestigationResult,
) -> RecommendationPlan:
    """Return no more than two deterministic, non-executable proposals."""
    if not isinstance(investigation, InvestigationResult):
        raise TypeError("investigation must be a validated InvestigationResult")

    classification = investigation.classification
    category = classification.category
    safe_incident_id = redact_text(investigation.incident_id)
    available_evidence = tuple(
        sorted(
            {
                reference.evidence_id
                for result in investigation.tool_results
                for reference in result.evidence
                if not reference.evidence_id.startswith(REDACTED_EVIDENCE_ID_PREFIX)
                if redact_text(reference.evidence_id) == reference.evidence_id
            }
        )
    )
    recommendations: tuple[Recommendation, ...] = ()

    if investigation.diagnosis.status == "conflicting" or classification.state == "ambiguous":
        conflict_evidence = _safe_references(investigation.diagnosis.evidence_ids)
        has_evidence = bool(conflict_evidence)
        recommendations = (
            _build_recommendation(
                incident_id=safe_incident_id,
                category=category,
                step_code="reconcile-conflicting-evidence",
                title="Reconcile the conflicting observations",
                action=(
                    "Compare the timestamps, scopes, and provenance of the conflicting records; "
                    "retain both source records unchanged and ask a human to resolve whether "
                    "they describe the same run."
                    if has_evidence
                    else "Prepare a synthetic incident copy with non-sensitive evidence IDs "
                    "before comparing the conflicting records; leave the originals unchanged."
                ),
                rationale=(
                    "The investigation reports conflicting evidence; it does not select a single "
                    "diagnosis or justify a remediation."
                    if has_evidence
                    else "Conflicting evidence identifiers were omitted because they appear "
                    "sensitive; no safe evidence reference is available for this proposal."
                ),
                evidence_ids=conflict_evidence,
                evidence_supported=has_evidence,
            ),
        )
    elif classification.state == "unknown":
        recommendations = (
            _build_recommendation(
                incident_id=safe_incident_id,
                category="unknown",
                step_code="collect-bounded-evidence",
                title="Gather additional bounded evidence",
                action=(
                    "Collect a small, read-only set of relevant synthetic logs or metrics with "
                    "timestamps and sources, then reassess the incident."
                ),
                rationale=(
                    "The current investigation has not established a supported incident "
                    "category or root cause."
                ),
                evidence_ids=(),
                evidence_supported=False,
            ),
        )
    elif category != "healthy_system":
        supporting_evidence = _safe_references(
            tuple(
                signal.evidence_id
                for signal in classification.signals
                if signal.category == category and signal.polarity == "supporting"
            )
        )
        if supporting_evidence:
            steps = _CATEGORY_STEPS.get(category, ())
            recommendations = tuple(
                _build_recommendation(
                    incident_id=safe_incident_id,
                    category=category,
                    step_code=f"{category}:{code}",
                    title=title,
                    action=action,
                    rationale=rationale,
                    evidence_ids=supporting_evidence,
                    evidence_supported=True,
                )
                for code, title, action, rationale in steps
            )
        else:
            recommendations = (
                _build_recommendation(
                    incident_id=safe_incident_id,
                    category=category,
                    step_code="replace-sensitive-evidence-identifiers",
                    title="Restore safe evidence traceability",
                    action=(
                        "Prepare a synthetic incident copy with non-sensitive evidence IDs, "
                        "then rerun the investigation; leave the original evidence unchanged."
                    ),
                    rationale=(
                        "Supporting evidence identifiers were omitted because they appear "
                        "sensitive, so this proposal cannot safely cite them."
                    ),
                    evidence_ids=(),
                    evidence_supported=False,
                ),
            )

    return RecommendationPlan(
        incident_id=safe_incident_id,
        classification_state=classification.state,
        category=category,
        source_evidence_ids=available_evidence,
        recommendations=recommendations,
    )
