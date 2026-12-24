"""Build cautious root-cause, timeline, and dependency findings from evidence."""

from collections import defaultdict, deque
from collections.abc import Mapping

from backend.models import Incident
from backend.models.causal import (
    AffectedComponent,
    CausalAnalysis,
    CausalLink,
    ContributingFactor,
    DependencyRelationship,
    ObservedSymptom,
    RootCauseFinding,
    TimelineEvent,
)
from backend.models.detection import DetectionResult
from backend.models.investigation import ClassificationResult, Hypothesis
from backend.security.redaction import redact_label, redact_text
from backend.tools.models import ToolResult


def _single_component(value: object) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    if (
        isinstance(value, tuple)
        and len(value) == 1
        and isinstance(value[0], str)
        and value[0].strip()
    ):
        return value[0].strip()
    return None


def _root_cause_finding(
    classification: ClassificationResult,
    hypotheses: tuple[Hypothesis, ...],
    incident: Incident,
) -> RootCauseFinding:
    if classification.state != "classified":
        supporting_ids = tuple(
            sorted(
                {
                    evidence_id
                    for hypothesis in hypotheses
                    for evidence_id in hypothesis.supporting_evidence_ids
                }
            )
        )
        contradictory_ids = tuple(
            sorted(
                {
                    evidence_id
                    for hypothesis in hypotheses
                    for evidence_id in hypothesis.contrary_evidence_ids
                }
            )
        )
        description = (
            "Competing evidence prevents selecting one root-cause category."
            if classification.state == "ambiguous"
            else "Available evidence does not establish a root-cause category."
        )
        return RootCauseFinding(
            category="unknown",
            assessment="inconclusive",
            description=description,
            supporting_evidence_ids=supporting_ids,
            contradictory_evidence_ids=contradictory_ids,
            missing_evidence=classification.uncertainties
            or ("Evidence that distinguishes competing explanations.",),
        )
    if classification.category == "healthy_system":
        hypothesis = next(
            (
                item
                for item in hypotheses
                if item.category == classification.category
            ),
            None,
        )
        return RootCauseFinding(
            category="healthy_system",
            assessment="inconclusive",
            description=(
                "The evidence indicates a healthy state; no incident root cause is indicated."
            ),
            supporting_evidence_ids=(
                hypothesis.supporting_evidence_ids if hypothesis is not None else ()
            ),
            contradictory_evidence_ids=(
                hypothesis.contrary_evidence_ids if hypothesis is not None else ()
            ),
        )

    hypothesis = next(
        (
            item
            for item in hypotheses
            if item.category == classification.category
        ),
        None,
    )
    if hypothesis is None:
        return RootCauseFinding(
            category=classification.category,
            assessment="inconclusive",
            description=(
                "The classification has no corresponding evaluated hypothesis; "
                "a root cause is not declared."
            ),
            missing_evidence=("A supported hypothesis linked to returned evidence.",),
        )

    records_by_id = {record.evidence_id: record for record in incident.evidence}
    independent_types = {
        records_by_id[evidence_id].type
        for evidence_id in hypothesis.supporting_evidence_ids
        if evidence_id in records_by_id
    }
    if hypothesis.assessment == "conflicting" or hypothesis.assessment == "inconclusive":
        assessment = "inconclusive"
    elif len(hypothesis.supporting_evidence_ids) >= 2 and len(independent_types) >= 2:
        assessment = "probable"
    elif hypothesis.supporting_evidence_ids:
        assessment = "possible"
    else:
        assessment = "inconclusive"

    if assessment == "probable":
        description = (
            f"Independent evidence supports {classification.category} as the most "
            "probable explanation; causation is not proven."
        )
    elif assessment == "possible":
        description = (
            f"Evidence supports {classification.category} as a possible explanation, "
            "but independent corroboration is limited."
        )
    else:
        description = (
            f"Evidence indicates {classification.category}, but does not establish "
            "it as the root cause."
        )

    missing = list(hypothesis.missing_evidence)
    missing.append("Evidence directly demonstrating the causal mechanism.")
    return RootCauseFinding(
        category=classification.category,
        assessment=assessment,
        description=description,
        supporting_evidence_ids=hypothesis.supporting_evidence_ids,
        contradictory_evidence_ids=hypothesis.contrary_evidence_ids,
        missing_evidence=tuple(dict.fromkeys(missing)),
    )


def _dependency_relationships(
    incident: Incident,
    tool_results: tuple[ToolResult, ...],
) -> tuple[tuple[DependencyRelationship, ...], bool]:
    explicit_evidence_ids = {
        observation.evidence_id
        for result in tool_results
        if result.tool_name == "dependencies.inspect"
        for observation in result.observations
        if observation.kind == "dependency_edge"
    }
    edge_evidence: dict[tuple[str, str], set[str]] = defaultdict(set)
    records_by_id = {record.evidence_id: record for record in incident.evidence}
    for evidence_id in sorted(explicit_evidence_ids):
        record = records_by_id.get(evidence_id)
        if record is None or not isinstance(record.content, Mapping):
            continue
        upstream = _single_component(record.content.get("upstream"))
        downstream = _single_component(record.content.get("downstream"))
        if upstream is not None and downstream is not None and upstream != downstream:
            edge_evidence[(upstream, downstream)].add(evidence_id)

    direct = {
        pair: tuple(sorted(evidence_ids))
        for pair, evidence_ids in edge_evidence.items()
    }
    relationships = [
        DependencyRelationship(
            upstream_component=redact_label(upstream),
            downstream_component=redact_label(downstream),
            assessment="explicitly_recorded",
            evidence_ids=evidence_ids,
        )
        for (upstream, downstream), evidence_ids in sorted(direct.items())
    ]

    adjacency: dict[str, list[tuple[str, tuple[str, ...]]]] = defaultdict(list)
    for (upstream, downstream), evidence_ids in sorted(direct.items()):
        adjacency[upstream].append((downstream, evidence_ids))

    transitive: dict[tuple[str, str], tuple[str, ...]] = {}
    transitive_truncated = False
    nodes = sorted(
        {component for edge in direct for component in edge}
    )
    for start in nodes:
        queue = deque([(start, (), frozenset({start}))])
        best_path_to: set[str] = {start}
        while queue:
            current, path_evidence, visited = queue.popleft()
            for target, edge_ids in adjacency.get(current, ()):
                if target in visited or target in best_path_to:
                    continue
                best_path_to.add(target)
                combined_evidence = tuple(
                    sorted(set(path_evidence).union(edge_ids))
                )
                if len(combined_evidence) >= 2 and (start, target) not in direct:
                    if len(transitive) < 500:
                        transitive[(start, target)] = combined_evidence
                    else:
                        transitive_truncated = True
                queue.append(
                    (target, combined_evidence, visited.union({target}))
                )

    relationships.extend(
        DependencyRelationship(
            upstream_component=redact_label(upstream),
            downstream_component=redact_label(downstream),
            assessment="inferred_transitive",
            evidence_ids=evidence_ids,
        )
        for (upstream, downstream), evidence_ids in sorted(transitive.items())
    )
    return tuple(relationships), transitive_truncated


def _affected_components(
    incident: Incident,
    relationships: tuple[DependencyRelationship, ...],
) -> tuple[AffectedComponent, ...]:
    if incident.pipeline is None:
        return ()

    pipeline = incident.pipeline
    components: dict[tuple[str, str], tuple[set[str], str]] = {}
    for relationship in relationships:
        if relationship.downstream_component == redact_label(pipeline):
            key = (relationship.upstream_component, "potential_upstream_contributor")
            ids, _ = components.setdefault(
                key,
                (
                    set(),
                    "This recorded upstream dependency could contribute to the reported "
                    "pipeline if unavailable; impact is not confirmed.",
                ),
            )
            ids.update(relationship.evidence_ids)
        if relationship.upstream_component == redact_label(pipeline):
            key = (relationship.downstream_component, "potential_downstream_impact")
            ids, _ = components.setdefault(
                key,
                (
                    set(),
                    "A failure of the reported pipeline could affect downstream data "
                    "availability or freshness; impact is not confirmed.",
                ),
            )
            ids.update(relationship.evidence_ids)

    result = [
        AffectedComponent(
            component=redact_label(pipeline),
            role="reported_incident_component",
            impact="reported",
            explanation=(
                "Incident metadata names this pipeline; this does not independently "
                "confirm operational impact."
            ),
        )
    ]
    for (component, role), (evidence_ids, explanation) in sorted(components.items()):
        result.append(
            AffectedComponent(
                component=component,
                role=role,
                impact="potential",
                explanation=explanation,
                evidence_ids=tuple(sorted(evidence_ids)),
            )
        )
    return tuple(result)


def _timeline(
    incident: Incident,
    classification: ClassificationResult,
    detection: DetectionResult,
    tool_results: tuple[ToolResult, ...],
) -> tuple[tuple[TimelineEvent, ...], tuple[str, ...]]:
    returned_ids = {
        reference.evidence_id
        for result in tool_results
        for reference in result.evidence
    }
    records_by_id = {
        record.evidence_id: record
        for record in incident.evidence
        if record.evidence_id in returned_ids
    }
    summaries: dict[str, list[str]] = defaultdict(list)
    event_types: dict[str, str] = {}

    for signal in classification.signals:
        summaries[signal.evidence_id].append(
            f"{signal.category} classification: {signal.description}"
        )
        event_types[signal.evidence_id] = "signal"
    for signal in detection.signals:
        summaries[signal.evidence_id].append(signal.explanation)
        event_types[signal.evidence_id] = "signal"
    for result in tool_results:
        for observation in result.observations:
            summaries[observation.evidence_id].append(observation.description)
            if observation.kind in {"schema_difference", "configuration_difference"}:
                event_types[observation.evidence_id] = "state_change"
            elif observation.evidence_id not in event_types:
                event_types[observation.evidence_id] = "finding"

    events = []
    uncertainties = []
    for evidence_id in sorted(returned_ids):
        record = records_by_id.get(evidence_id)
        if record is None:
            events.append(
                TimelineEvent(
                    timestamp=None,
                    timestamp_status="missing",
                    event_type="evidence",
                    summary="Returned evidence has no matching timestamped source record.",
                    evidence_ids=(evidence_id,),
                )
            )
            uncertainties.append(
                "At least one returned evidence record has no source timestamp."
            )
            continue
        lines = tuple(dict.fromkeys(summaries.get(evidence_id, ())))
        if not lines:
            lines = (f"Read-only tools returned {record.type} evidence.",)
        events.append(
            TimelineEvent(
                timestamp=record.timestamp,
                timestamp_status=(
                    "missing" if record.timestamp is None else "source_timestamp_unverified"
                ),
                event_type=event_types.get(evidence_id, "evidence"),
                summary=" ".join(lines),
                evidence_ids=(evidence_id,),
            )
        )

    events.sort(
        key=lambda event: (
            event.timestamp is None,
            event.timestamp or incident.timestamp,
            event.evidence_ids,
        )
    )
    if events and not any(event.timestamp is None for event in events):
        uncertainties.append(
            "Source timestamps are preserved but their accuracy is not independently verified."
        )
    elif any(event.timestamp is None for event in events):
        uncertainties.append(
            "One or more evidence timestamps are missing; those events are not placed in chronological order."
        )
    if not events:
        uncertainties.append(
            "No timestamped tool-returned evidence was available; no event order is inferred."
        )
    return tuple(events), tuple(dict.fromkeys(uncertainties))


def _causal_chain(
    incident: Incident,
    root_cause: RootCauseFinding,
    detection: DetectionResult,
    tool_results: tuple[ToolResult, ...],
) -> tuple[CausalLink, ...]:
    if (
        root_cause.category in {"unknown", "healthy_system"}
        or not root_cause.supporting_evidence_ids
    ):
        return ()

    log_evidence_ids = {
        reference.evidence_id
        for result in tool_results
        for reference in result.evidence
        if reference.evidence_type == "log"
    }
    symptom_ids = {
        signal.evidence_id
        for signal in detection.signals
        if signal.evidence_id in log_evidence_ids
    }
    cause_ids = set(root_cause.supporting_evidence_ids) - symptom_ids
    if not cause_ids or not symptom_ids:
        return ()

    records_by_id = {record.evidence_id: record for record in incident.evidence}
    time_ordered = any(
        records_by_id[cause_id].timestamp is not None
        and records_by_id[symptom_id].timestamp is not None
        and records_by_id[cause_id].timestamp < records_by_id[symptom_id].timestamp
        for cause_id in cause_ids
        for symptom_id in symptom_ids
        if cause_id in records_by_id and symptom_id in records_by_id
    )
    assessment = (
        "probable"
        if root_cause.assessment == "probable" and time_ordered
        else "uncertain"
    )
    if time_ordered:
        explanation = (
            "The category-specific evidence precedes a separate failure log, but "
            "pattern matching and temporal order do not prove causation."
        )
    else:
        explanation = (
            "Evidence supports the candidate category and a separate failure log, "
            "but causal ordering or mechanism is not established."
        )
    return (
        CausalLink(
            cause=root_cause.description,
            effect="Reported symptom: " + redact_text(incident.symptom),
            assessment=assessment,
            explanation=explanation,
            evidence_ids=tuple(sorted(cause_ids.union(symptom_ids))),
        ),
    )


def analyze_causality(
    incident: Incident,
    classification: ClassificationResult,
    hypotheses: tuple[Hypothesis, ...],
    detection: DetectionResult,
    tool_results: tuple[ToolResult, ...],
) -> CausalAnalysis:
    """Derive evidence-linked causal findings without claiming proven causation."""
    root_cause = _root_cause_finding(classification, hypotheses, incident)
    contributing_factors = tuple(
        ContributingFactor(
            category=hypothesis.category,
            assessment=(
                "possible"
                if hypothesis.assessment == "supported"
                else "inconclusive"
            ),
            description=hypothesis.statement,
            supporting_evidence_ids=hypothesis.supporting_evidence_ids,
            contradictory_evidence_ids=hypothesis.contrary_evidence_ids,
        )
        for hypothesis in hypotheses
        if hypothesis.category != root_cause.category
    )
    symptoms = [
        ObservedSymptom(
            source="incident_report",
            description="Reported symptom: " + redact_text(incident.symptom),
        )
    ]
    symptom_descriptions: dict[str, list[str]] = defaultdict(list)
    for signal in detection.signals:
        symptom_descriptions[signal.evidence_id].append(signal.explanation)
    symptoms.extend(
        ObservedSymptom(
            source="detected_signal",
            description=" ".join(dict.fromkeys(descriptions)),
            evidence_ids=(evidence_id,),
        )
        for evidence_id, descriptions in sorted(symptom_descriptions.items())
    )

    relationships, dependency_analysis_truncated = _dependency_relationships(
        incident,
        tool_results,
    )
    timeline, timeline_uncertainties = _timeline(
        incident,
        classification,
        detection,
        tool_results,
    )
    causal_chain = _causal_chain(
        incident,
        root_cause,
        detection,
        tool_results,
    )

    uncertainties = list(timeline_uncertainties)
    uncertainties.append(
        "Evidence patterns and temporal ordering do not by themselves prove causation."
    )
    if not relationships:
        uncertainties.append(
            "No explicit dependency edges were returned; no dependency path or impact is inferred."
        )
    else:
        uncertainties.append(
            "Recorded dependency edges do not independently verify runtime reachability or impact."
        )
    if dependency_analysis_truncated:
        uncertainties.append(
            "The transitive dependency analysis reached its 500-path output bound."
        )
    if not causal_chain:
        uncertainties.append(
            "No independent cause-and-symptom evidence pair was available for a causal link."
        )
    if root_cause.assessment == "inconclusive":
        uncertainties.append(root_cause.description)

    return CausalAnalysis(
        root_cause=root_cause,
        contributing_factors=contributing_factors,
        symptoms=tuple(symptoms),
        timeline=timeline,
        dependency_relationships=relationships,
        affected_components=_affected_components(incident, relationships),
        causal_chain=causal_chain,
        dependency_analysis_truncated=dependency_analysis_truncated,
        uncertainties=tuple(dict.fromkeys(uncertainties)),
    )
