"""Deterministic tool selection and hypothesis updates for bounded investigations."""

from backend.models import Incident
from backend.models.investigation import ClassificationResult, Hypothesis
from backend.models.planning import HypothesisState, PlannedToolName


_CATEGORY_TOOLS: dict[str, tuple[tuple[PlannedToolName, str], ...]] = {
    "schema_mismatch": (
        ("metadata.compare", "Compare supplied schema evidence for the suspected mismatch."),
        ("logs.search", "Check related logs for a missing-field or failed-run signal."),
        ("metrics.inspect", "Measure processing impact using supplied metric evidence."),
        ("dependencies.inspect", "Check whether the affected pipeline has recorded dependencies."),
        ("config_history.compare", "Check configuration values that may affect the schema."),
        ("code_history.inspect", "Check supplied deployment or change records for a related update."),
    ),
    "pipeline_execution_failure": (
        ("logs.search", "Inspect execution logs for a direct failure outcome."),
        ("metrics.inspect", "Check run counters and processing impact."),
        ("dependencies.inspect", "Check recorded upstream or downstream dependencies."),
        ("config_history.compare", "Check recent configuration differences."),
        ("code_history.inspect", "Check supplied deployment or ticket history."),
        ("metadata.compare", "Check pipeline metadata for a structural mismatch."),
    ),
    "sql_transformation_error": (
        ("logs.search", "Inspect logs for SQL compilation or syntax evidence."),
        ("config_history.compare", "Check transformation-related configuration changes."),
        ("code_history.inspect", "Check supplied deployment or code-change records."),
        ("metrics.inspect", "Check processing impact metrics."),
    ),
    "api_rate_limit": (
        ("logs.search", "Inspect API logs for throttling or HTTP 429 responses."),
        ("metrics.inspect", "Check request and throttling counters."),
        ("dependencies.inspect", "Check the affected service's dependency context."),
    ),
    "permission_failure": (
        ("logs.search", "Inspect logs for denied or unauthorized access."),
        ("config_history.compare", "Check permission-related configuration changes."),
        ("dependencies.inspect", "Check the affected resource's dependency context."),
        ("metadata.compare", "Check metadata describing the affected resource."),
    ),
    "configuration_change": (
        ("config_history.compare", "Compare recorded before-and-after configuration."),
        ("code_history.inspect", "Inspect supplied release, deployment, or ticket history."),
        ("logs.search", "Check whether logs connect a change with the symptom."),
        ("metrics.inspect", "Check processing metrics around the reported change."),
    ),
    "data_quality_issue": (
        ("metrics.inspect", "Check invalid, null, and validation counters."),
        ("metadata.compare", "Check schema context related to the data-quality signal."),
        ("logs.search", "Inspect logs for related validation failures."),
    ),
    "dependency_failure": (
        ("dependencies.inspect", "Inspect explicit upstream and downstream relationships."),
        ("logs.search", "Inspect dependency timeout or availability logs."),
        ("metrics.inspect", "Check dependency and processing metrics."),
        ("metadata.compare", "Check supplied pipeline metadata for dependency context."),
    ),
    "application_code_defect": (
        ("logs.search", "Inspect logs for application exceptions."),
        ("code_history.inspect", "Check supplied deployment and change records."),
        ("config_history.compare", "Check runtime configuration differences."),
        ("metrics.inspect", "Check worker and processing impact metrics."),
    ),
    "performance_degradation": (
        ("metrics.inspect", "Compare current performance metrics with supplied baselines."),
        ("logs.search", "Inspect time-bounded worker or service logs."),
        ("dependencies.inspect", "Check whether a recorded dependency may affect latency."),
        ("metadata.compare", "Check supplied component context for the affected metric."),
    ),
    "healthy_system": (
        ("logs.search", "Verify the supplied successful-run log evidence."),
        ("metrics.inspect", "Verify available run and health metrics."),
    ),
}

_UNKNOWN_TOOL_BY_EVIDENCE = {
    "log": ("logs.search", "Inspect supplied logs because no category is established yet."),
    "metric": ("metrics.inspect", "Inspect supplied metrics because no category is established yet."),
    "metadata": ("metadata.compare", "Compare supplied metadata to seek a specific signal."),
    "configuration": (
        "config_history.compare",
        "Compare supplied configuration because no category is established yet.",
    ),
    "ticket": (
        "code_history.inspect",
        "Inspect supplied change records because no category is established yet.",
    ),
}
_UNKNOWN_TOOL_ORDER: tuple[PlannedToolName, ...] = (
    "logs.search",
    "metrics.inspect",
    "metadata.compare",
    "dependencies.inspect",
    "config_history.compare",
    "code_history.inspect",
)


def select_next_tool(
    incident: Incident,
    initial_hypotheses: tuple[Hypothesis, ...],
    current_hypotheses: tuple[Hypothesis, ...],
    classification: ClassificationResult,
    attempted_tools: frozenset[str],
) -> tuple[PlannedToolName, str] | None:
    """Choose one uncalled read-only tool relevant to current evidence gaps."""
    hypothesis_by_category: dict[str, Hypothesis] = {}
    for hypothesis in initial_hypotheses:
        hypothesis_by_category.setdefault(hypothesis.category, hypothesis)
    for hypothesis in current_hypotheses:
        hypothesis_by_category[hypothesis.category] = hypothesis
    categories = list(hypothesis_by_category)
    categories.extend(
        category
        for category in classification.candidates
        if category not in hypothesis_by_category
    )

    for category in categories:
        hypothesis = hypothesis_by_category.get(category)
        for tool_name, reason in _CATEGORY_TOOLS.get(category, ()):
            if tool_name in attempted_tools:
                continue
            if hypothesis is not None and hypothesis.missing_evidence:
                reason += " Remaining gap: " + hypothesis.missing_evidence[0]
            return tool_name, reason

    relevant = {
        evidence_type
        for record in incident.evidence
        for evidence_type in (record.type,)
    }
    candidates: dict[PlannedToolName, str] = {}
    for evidence_type in ("log", "metric", "metadata", "configuration", "ticket"):
        if evidence_type not in relevant:
            continue
        tool = _UNKNOWN_TOOL_BY_EVIDENCE.get(evidence_type)
        if tool is not None:
            candidates[tool[0]] = tool[1]
        if evidence_type in {"metadata", "configuration"}:
            candidates.setdefault(
                "dependencies.inspect",
                "Inspect supplied metadata and configuration for dependency context.",
            )
        if evidence_type in {"configuration", "ticket"}:
            candidates.setdefault(
                "code_history.inspect",
                "Inspect supplied configuration or ticket records for change context.",
            )
    for tool_name in _UNKNOWN_TOOL_ORDER:
        if tool_name in candidates and tool_name not in attempted_tools:
            return tool_name, candidates[tool_name]
    return None


def hypothesis_state(hypothesis: Hypothesis | None) -> HypothesisState:
    if hypothesis is None:
        return "not_present"
    return hypothesis.assessment


def updates_between(
    before: tuple[Hypothesis, ...],
    after: tuple[Hypothesis, ...],
) -> tuple[tuple[str, HypothesisState, HypothesisState, tuple[str, ...], tuple[str, ...]], ...]:
    """Return only hypothesis changes introduced by a tool's new evidence."""
    before_by_id = {hypothesis.hypothesis_id: hypothesis for hypothesis in before}
    after_by_id = {hypothesis.hypothesis_id: hypothesis for hypothesis in after}
    updates = []
    for hypothesis_id in sorted(before_by_id.keys() | after_by_id.keys()):
        previous = before_by_id.get(hypothesis_id)
        current = after_by_id.get(hypothesis_id)
        old_support = set(previous.supporting_evidence_ids) if previous else set()
        old_contrary = set(previous.contrary_evidence_ids) if previous else set()
        new_support = set(current.supporting_evidence_ids) if current else set()
        new_contrary = set(current.contrary_evidence_ids) if current else set()
        if (
            previous is not None
            and current is not None
            and previous.assessment == current.assessment
            and old_support == new_support
            and old_contrary == new_contrary
            and previous.missing_evidence == current.missing_evidence
        ):
            continue
        updates.append(
            (
                hypothesis_id,
                hypothesis_state(previous),
                hypothesis_state(current),
                tuple(sorted(new_support - old_support)),
                tuple(sorted(new_contrary - old_contrary)),
            )
        )
    return tuple(updates)
