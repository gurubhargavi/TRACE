"""Bounded deterministic orchestration for Stage 5 incident investigation."""

import json
from collections.abc import Mapping
from time import monotonic

from backend.models import Incident
from backend.security.redaction import redact_text
from backend.security.sanitization import (
    prepare_incident_for_analysis,
    sanitize_investigation_result,
)
from backend.tools import EvidenceToolError, ReadOnlyToolRegistry
from backend.tools.models import ToolResult

from backend.core.classification import classify_incident
from backend.core.causal_analysis import analyze_causality
from backend.core.diagnosis import build_diagnosis
from backend.core.hypotheses import build_hypotheses
from backend.core.planner import select_next_tool, updates_between
from backend.core.results import InvestigationResult
from backend.core.detection import detect_incident
from backend.core.evidence_quality import assess_evidence_quality
from backend.core.severity_confidence import assess_confidence, assess_severity
from backend.models.investigation import Hypothesis
from backend.models.monitoring import MonitoringSnapshot
from backend.models.planning import (
    HypothesisUpdate,
    InvestigationLimits,
    InvestigationPlan,
    InvestigationStep,
)


MAX_EVIDENCE_RECORDS = 500
MAX_EVIDENCE_PER_TOOL = MAX_EVIDENCE_RECORDS
MAX_INCIDENT_TEXT_CHARS = 1_048_576


class InvestigationError(RuntimeError):
    """Base error for a rejected or incomplete Stage 5 investigation."""


class InvalidIncidentError(InvestigationError, TypeError):
    """Raised when the engine receives something other than a validated Incident."""


class InvestigationLimitError(InvestigationError):
    """Raised when an incident exceeds the deterministic evidence budget."""


def _incident_text_size(incident: Incident, stop_after: int) -> int:
    total = sum(
        len(value)
        for value in (
            incident.incident_id,
            incident.source,
            incident.symptom,
            incident.status,
            incident.pipeline or "",
        )
    ) + sum(
        len(record.evidence_id) + len(record.type) + len(record.source or "") + 40
        for record in incident.evidence
    )
    pending = [record.content for record in incident.evidence]
    while pending and total <= stop_after:
        value = pending.pop()
        if isinstance(value, Mapping):
            for key, nested in value.items():
                total += len(key)
                pending.append(nested)
        elif isinstance(value, (list, tuple)):
            pending.extend(value)
        elif isinstance(value, str):
            total += len(value)
        elif type(value) is int:
            total += min(stop_after + 1, value.bit_length() + 1)
        elif type(value) is float:
            total += 24
        elif type(value) is bool:
            total += 5
        elif value is None:
            total += 4
    return total


def _evidence_size_bytes(incident: Incident) -> int:
    evidence_json = json.dumps(
        [record.model_dump(mode="json") for record in incident.evidence],
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    )
    return len(evidence_json.encode("utf-8"))


def _initial_hypotheses(incident: Incident) -> tuple[Hypothesis, ...]:
    provisional = classify_incident(
        incident,
        (),
        inspect_all_evidence=True,
    )
    hypotheses = build_hypotheses(provisional)
    if hypotheses:
        return hypotheses
    return (
        Hypothesis(
            hypothesis_id="HYP-unknown",
            category="unknown",
            statement=(
                "The supplied evidence may indicate an unrecognized condition; "
                "no incident category is established yet."
            ),
            assessment="inconclusive",
            missing_evidence=(
                "Relevant logs and metrics for the incident window.",
                "Applicable metadata, dependency, configuration, or change history.",
            ),
            explanation=(
                "This provisional hypothesis preserves uncertainty until relevant "
                "read-only tools inspect the supplied evidence."
            ),
        ),
    )


def _available_evidence_types(tool_results: list[ToolResult]) -> frozenset[str]:
    return frozenset(
        reference.evidence_type
        for result in tool_results
        for reference in result.evidence
    )


def _remaining_gaps(
    classification,
    hypotheses: tuple,
) -> tuple[str, ...]:
    gaps = [
        gap
        for hypothesis in hypotheses
        for gap in hypothesis.missing_evidence
    ]
    if classification.state == "unknown":
        gaps.extend(classification.uncertainties)
        if not gaps:
            gaps.append("No tool-returned evidence currently supports an incident category.")
    return tuple(dict.fromkeys(gaps))


def _evidence_is_sufficient(classification, hypotheses: tuple) -> bool:
    return (
        classification.state == "classified"
        and len(hypotheses) == 1
        and hypotheses[0].assessment == "supported"
        and not hypotheses[0].missing_evidence
    )


def _update_models(before: tuple, after: tuple) -> tuple[HypothesisUpdate, ...]:
    return tuple(
        HypothesisUpdate(
            hypothesis_id=hypothesis_id,
            before=old_state,
            after=new_state,
            new_supporting_evidence_ids=new_support,
            new_contradictory_evidence_ids=new_contradictory,
            explanation=(
                "The tool's returned evidence changed the hypothesis assessment or "
                "its evidence references."
            ),
        )
        for (
            hypothesis_id,
            old_state,
            new_state,
            new_support,
            new_contradictory,
        ) in updates_between(before, after)
    )


def _bounded_tool_result(
    result: ToolResult,
    known_evidence_ids: set[str],
    maximum_evidence_records: int,
) -> tuple[ToolResult, tuple[str, ...], bool]:
    accepted = []
    added_ids = []
    truncated = False
    for reference in result.evidence:
        if reference.evidence_id not in known_evidence_ids:
            if len(known_evidence_ids) >= maximum_evidence_records:
                truncated = True
                continue
            known_evidence_ids.add(reference.evidence_id)
            added_ids.append(reference.evidence_id)
        accepted.append(reference)
    accepted_ids = {reference.evidence_id for reference in accepted}
    bounded = result.model_copy(
        update={
            "evidence": tuple(accepted),
            "observations": tuple(
                observation
                for observation in result.observations
                if observation.evidence_id in accepted_ids
            ),
        }
    )
    return bounded, tuple(added_ids), truncated


class InvestigationEngine:
    """Plan bounded read-only investigations from hypotheses and evidence gaps."""

    def __init__(
        self,
        tool_registry: ReadOnlyToolRegistry | None = None,
        *,
        limits: InvestigationLimits | None = None,
    ) -> None:
        if tool_registry is not None and type(tool_registry) is not ReadOnlyToolRegistry:
            raise TypeError("tool_registry must be a TRACE ReadOnlyToolRegistry.")
        if limits is not None and not isinstance(limits, InvestigationLimits):
            raise TypeError("limits must be a validated InvestigationLimits object.")
        self._tool_registry = tool_registry or ReadOnlyToolRegistry()
        self._limits = limits or InvestigationLimits()

    def investigate(
        self,
        incident: Incident,
        *,
        monitoring_snapshot: MonitoringSnapshot | None = None,
    ) -> InvestigationResult:
        if not isinstance(incident, Incident):
            raise InvalidIncidentError("A validated Incident is required.")
        if monitoring_snapshot is not None and not isinstance(
            monitoring_snapshot, MonitoringSnapshot
        ):
            raise TypeError("monitoring_snapshot must be a validated MonitoringSnapshot.")
        max_evidence_records = min(
            self._limits.max_evidence_records,
            MAX_EVIDENCE_RECORDS,
        )
        if len(incident.evidence) > max_evidence_records:
            raise InvestigationLimitError(
                f"Incident exceeds the {max_evidence_records}-record investigation limit."
            )
        if _incident_text_size(incident, MAX_INCIDENT_TEXT_CHARS) > MAX_INCIDENT_TEXT_CHARS:
            raise InvestigationLimitError(
                "Incident exceeds the investigation text-size limit."
            )
        evidence_size_bytes = _evidence_size_bytes(incident)
        if evidence_size_bytes > self._limits.max_evidence_bytes:
            raise InvestigationLimitError(
                "Incident evidence exceeds the configured evidence-size limit."
            )

        incident = prepare_incident_for_analysis(incident)
        started_at = monotonic()
        initial_hypotheses = _initial_hypotheses(incident)
        tool_results: list[ToolResult] = []
        steps: list[InvestigationStep] = []
        attempted_tools: set[str] = set()
        known_evidence_ids: set[str] = set()
        failure_count = 0
        evidence_limit_hit = False
        classification = classify_incident(incident, ())
        hypotheses = build_hypotheses(classification)
        stop_reason = "no_useful_step"
        stop_detail = "No uncalled allowlisted tool addresses the remaining evidence gaps."

        while True:
            elapsed = monotonic() - started_at
            if elapsed >= self._limits.max_execution_seconds:
                stop_reason = "time_budget_exhausted"
                stop_detail = "The configured investigation time budget was exhausted."
                break

            selection = select_next_tool(
                incident,
                initial_hypotheses,
                hypotheses,
                classification,
                frozenset(attempted_tools),
            )
            if selection is None:
                if _evidence_is_sufficient(classification, hypotheses):
                    stop_reason = "evidence_sufficient"
                    stop_detail = (
                        "One supported hypothesis remains, its evidence gaps are resolved, "
                        "and no useful uncalled tool remains."
                    )
                elif failure_count and not tool_results:
                    stop_reason = "all_tools_failed"
                    stop_detail = "Every selected read-only tool failed before returning evidence."
                elif failure_count:
                    stop_reason = "no_useful_step"
                    stop_detail = (
                        "No uncalled allowlisted tool remains; successful evidence was retained "
                        f"despite {failure_count} tool failure(s)."
                    )
                else:
                    stop_reason = "no_useful_step"
                    stop_detail = (
                        "No uncalled allowlisted tool addresses the remaining evidence gaps."
                    )
                break

            if (
                len(steps) >= self._limits.max_steps
                or len(steps) >= self._limits.max_tool_calls
                or len(known_evidence_ids) >= max_evidence_records
            ):
                stop_reason = "limits_reached"
                if len(steps) >= self._limits.max_steps:
                    stop_detail = "The configured investigation-step limit was reached."
                elif len(steps) >= self._limits.max_tool_calls:
                    stop_detail = "The configured tool-call limit was reached."
                else:
                    stop_detail = "The configured retrieved-evidence record limit was reached."
                break

            tool_name, selection_reason = selection
            attempted_tools.add(tool_name)
            step_result: ToolResult | None = None
            failure_detail: str | None = None
            new_evidence_ids: tuple[str, ...] = ()
            evidence_ids: tuple[str, ...] = ()
            updates: tuple[HypothesisUpdate, ...] = ()

            try:
                result = self._tool_registry.invoke(
                    tool_name,
                    incident,
                    {
                        "limit": min(
                            MAX_EVIDENCE_PER_TOOL,
                            max_evidence_records,
                        ),
                    },
                )
                if not isinstance(result, ToolResult):
                    raise InvestigationError("An evidence tool returned an invalid result.")
                if (
                    result.tool_name != tool_name
                    or result.incident_id != redact_text(incident.incident_id)
                ):
                    raise InvestigationError("An evidence tool returned mismatched provenance.")
                step_result, new_evidence_ids, evidence_limit_hit = _bounded_tool_result(
                    result,
                    known_evidence_ids,
                    max_evidence_records,
                )
                evidence_ids = tuple(
                    reference.evidence_id for reference in step_result.evidence
                )
                tool_results.append(step_result)
            except (EvidenceToolError, PermissionError) as exc:
                failure_count += 1
                failure_detail = redact_text(str(exc))[:300] or (
                    "The read-only tool failed without returning evidence."
                )

            if step_result is not None:
                prior_hypotheses = hypotheses
                classification = classify_incident(incident, tuple(tool_results))
                hypotheses = build_hypotheses(
                    classification,
                    available_evidence_types=_available_evidence_types(tool_results),
                )
                updates = _update_models(prior_hypotheses, hypotheses)

            steps.append(
                InvestigationStep(
                    step_number=len(steps) + 1,
                    tool_name=tool_name,
                    selection_reason=selection_reason,
                    status="succeeded" if step_result is not None else "failed",
                    evidence_ids=evidence_ids,
                    new_evidence_ids=new_evidence_ids,
                    hypothesis_updates=updates,
                    detail=failure_detail,
                )
            )

            if evidence_limit_hit:
                stop_reason = "limits_reached"
                stop_detail = (
                    "The configured retrieved-evidence record limit truncated this tool result."
                )
                break

        gaps = _remaining_gaps(classification, hypotheses)
        if stop_reason == "no_useful_step" and failure_count and not tool_results:
            stop_reason = "all_tools_failed"
            stop_detail = "Every selected read-only tool failed before returning evidence."

        investigation_plan = InvestigationPlan(
            limits=self._limits,
            source_evidence_ids=tuple(record.evidence_id for record in incident.evidence),
            initial_hypotheses=initial_hypotheses,
            steps=tuple(steps),
            remaining_evidence_gaps=gaps,
            stop_reason=stop_reason,
            stop_detail=stop_detail,
            evidence_record_count=len(known_evidence_ids),
            evidence_size_bytes=evidence_size_bytes,
        )

        diagnosis = build_diagnosis(classification, hypotheses)
        final_tool_results = tuple(tool_results)
        detection = detect_incident(incident, classification, final_tool_results)
        causal_analysis = analyze_causality(
            incident,
            classification,
            hypotheses,
            detection,
            final_tool_results,
        )
        severity = assess_severity(
            incident.status,
            classification.category,
            detection,
            final_tool_results,
            classification=classification,
        )
        detection_confidence, classification_confidence, root_cause_confidence = (
            assess_confidence(
                detection,
                classification,
                diagnosis,
                final_tool_results,
            )
        )
        evidence_quality = assess_evidence_quality(
            incident,
            classification,
            hypotheses,
            final_tool_results,
        )
        return sanitize_investigation_result(
            InvestigationResult(
                incident_id=incident.incident_id,
                classification=classification,
                hypotheses=hypotheses,
                diagnosis=diagnosis,
                tool_results=final_tool_results,
                investigation_plan=investigation_plan,
                causal_analysis=causal_analysis,
                detection=detection,
                severity=severity,
                detection_confidence=detection_confidence,
                classification_confidence=classification_confidence,
                root_cause_confidence=root_cause_confidence,
                evidence_quality=evidence_quality,
                monitoring_snapshot=monitoring_snapshot,
                data_mode=(
                    monitoring_snapshot.mode
                    if monitoring_snapshot is not None
                    else "SYNTHETIC"
                ),
                source=(
                    monitoring_snapshot.source
                    if monitoring_snapshot is not None
                    else incident.source
                ),
            )
        )
