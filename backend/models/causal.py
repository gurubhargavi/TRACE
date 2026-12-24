"""Evidence-linked root-cause, timeline, and dependency analysis models."""

from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StrictStr, model_validator

from backend.models.investigation import IncidentCategory


RootCauseAssessment = Literal["probable", "possible", "inconclusive"]
TimelineEventType = Literal["signal", "state_change", "finding", "evidence"]
TimestampStatus = Literal["source_timestamp_unverified", "missing"]
DependencyAssessment = Literal["explicitly_recorded", "inferred_transitive"]
ComponentRole = Literal[
    "reported_incident_component",
    "potential_upstream_contributor",
    "potential_downstream_impact",
]
ComponentImpact = Literal["reported", "potential"]
CausalLinkAssessment = Literal["probable", "uncertain"]


def _unique_evidence_ids(model: BaseModel, field_names: tuple[str, ...]) -> None:
    for field_name in field_names:
        evidence_ids = getattr(model, field_name)
        if len(evidence_ids) != len(set(evidence_ids)):
            raise ValueError(f"{field_name} must contain unique evidence IDs")


class RootCauseFinding(BaseModel):
    """Most plausible explanation, explicitly bounded by available evidence."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    category: IncidentCategory
    assessment: RootCauseAssessment
    description: StrictStr
    supporting_evidence_ids: tuple[StrictStr, ...] = ()
    contradictory_evidence_ids: tuple[StrictStr, ...] = ()
    missing_evidence: tuple[StrictStr, ...] = ()

    @model_validator(mode="after")
    def evidence_references_must_be_unique(self) -> "RootCauseFinding":
        _unique_evidence_ids(
            self,
            ("supporting_evidence_ids", "contradictory_evidence_ids"),
        )
        return self


class ContributingFactor(BaseModel):
    """A supported or possible factor kept separate from the root cause."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    category: IncidentCategory
    assessment: Literal["possible", "inconclusive"]
    description: StrictStr
    supporting_evidence_ids: tuple[StrictStr, ...]
    contradictory_evidence_ids: tuple[StrictStr, ...] = ()

    @model_validator(mode="after")
    def evidence_references_must_be_unique(self) -> "ContributingFactor":
        _unique_evidence_ids(
            self,
            ("supporting_evidence_ids", "contradictory_evidence_ids"),
        )
        return self


class ObservedSymptom(BaseModel):
    """A reported or detected symptom, distinct from a causal explanation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    source: Literal["incident_report", "detected_signal"]
    description: StrictStr
    evidence_ids: tuple[StrictStr, ...] = ()

    @model_validator(mode="after")
    def evidence_references_must_be_unique(self) -> "ObservedSymptom":
        _unique_evidence_ids(self, ("evidence_ids",))
        return self


class TimelineEvent(BaseModel):
    """An event anchored to an original evidence timestamp when available."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    timestamp: AwareDatetime | None
    timestamp_status: TimestampStatus
    event_type: TimelineEventType
    summary: StrictStr
    evidence_ids: tuple[StrictStr, ...]

    @model_validator(mode="after")
    def timestamp_status_must_match_value(self) -> "TimelineEvent":
        if (self.timestamp is None) != (self.timestamp_status == "missing"):
            raise ValueError("timeline timestamp status must match timestamp availability")
        _unique_evidence_ids(self, ("evidence_ids",))
        if not self.evidence_ids:
            raise ValueError("timeline events must reference source evidence")
        return self


class DependencyRelationship(BaseModel):
    """A directly recorded edge or an explicitly marked transitive inference."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    upstream_component: StrictStr
    downstream_component: StrictStr
    assessment: DependencyAssessment
    evidence_ids: tuple[StrictStr, ...]

    @model_validator(mode="after")
    def relationship_must_be_traceable(self) -> "DependencyRelationship":
        _unique_evidence_ids(self, ("evidence_ids",))
        if not self.evidence_ids:
            raise ValueError("dependency relationships need evidence references")
        if self.upstream_component == self.downstream_component:
            raise ValueError("dependency relationship cannot point to itself")
        return self


class AffectedComponent(BaseModel):
    """A reported component or evidence-linked potential impact."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    component: StrictStr
    role: ComponentRole
    impact: ComponentImpact
    explanation: StrictStr
    evidence_ids: tuple[StrictStr, ...] = ()

    @model_validator(mode="after")
    def potential_impact_needs_evidence(self) -> "AffectedComponent":
        _unique_evidence_ids(self, ("evidence_ids",))
        if self.impact == "potential" and not self.evidence_ids:
            raise ValueError("potential component impact needs evidence references")
        return self


class CausalLink(BaseModel):
    """A cautious evidence-linked relation; it never asserts proven causation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    cause: StrictStr
    effect: StrictStr
    assessment: CausalLinkAssessment
    explanation: StrictStr
    evidence_ids: tuple[StrictStr, ...]

    @model_validator(mode="after")
    def relation_must_be_traceable(self) -> "CausalLink":
        _unique_evidence_ids(self, ("evidence_ids",))
        if not self.evidence_ids:
            raise ValueError("causal links need supporting evidence references")
        return self


class CausalAnalysis(BaseModel):
    """Root cause, causal chain, incident timeline, and supported impact."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    root_cause: RootCauseFinding
    contributing_factors: Annotated[tuple[ContributingFactor, ...], Field(max_length=11)] = ()
    symptoms: Annotated[tuple[ObservedSymptom, ...], Field(max_length=501)] = ()
    timeline: Annotated[tuple[TimelineEvent, ...], Field(max_length=500)] = ()
    dependency_relationships: Annotated[
        tuple[DependencyRelationship, ...], Field(max_length=1000)
    ] = ()
    affected_components: Annotated[tuple[AffectedComponent, ...], Field(max_length=501)] = ()
    causal_chain: Annotated[tuple[CausalLink, ...], Field(max_length=500)] = ()
    dependency_analysis_truncated: bool = False
    uncertainties: tuple[StrictStr, ...] = ()

    @model_validator(mode="after")
    def timeline_must_be_chronological(self) -> "CausalAnalysis":
        timestamps = [
            event.timestamp for event in self.timeline if event.timestamp is not None
        ]
        if timestamps != sorted(timestamps):
            raise ValueError("timeline events must be ordered by their source timestamps")
        return self
