"""Validated models describing one bounded, adaptive investigation run."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr, model_validator

from backend.models.investigation import Hypothesis


PlannedToolName = Literal[
    "logs.search",
    "metrics.inspect",
    "metadata.compare",
    "dependencies.inspect",
    "config_history.compare",
    "code_history.inspect",
]
StepStatus = Literal["succeeded", "failed"]
StopReason = Literal[
    "evidence_sufficient",
    "limits_reached",
    "time_budget_exhausted",
    "no_useful_step",
    "all_tools_failed",
]
HypothesisState = Literal["supported", "inconclusive", "conflicting", "not_present"]


class InvestigationLimits(BaseModel):
    """Caller-configurable ceilings for deterministic local investigation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    max_steps: Annotated[StrictInt, Field(ge=1, le=6)] = 6
    max_tool_calls: Annotated[StrictInt, Field(ge=1, le=6)] = 6
    max_evidence_records: Annotated[StrictInt, Field(ge=1, le=500)] = 500
    max_execution_seconds: Annotated[float, Field(gt=0, le=60)] = 10.0
    max_evidence_bytes: Annotated[StrictInt, Field(ge=1, le=1_048_576)] = 1_048_576


class HypothesisUpdate(BaseModel):
    """One evidence-backed change in a hypothesis between planner steps."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    hypothesis_id: StrictStr
    before: HypothesisState
    after: HypothesisState
    new_supporting_evidence_ids: tuple[StrictStr, ...] = ()
    new_contradictory_evidence_ids: tuple[StrictStr, ...] = ()
    explanation: StrictStr


class InvestigationStep(BaseModel):
    """One selected allowlisted tool call and its observed outcome."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    step_number: Annotated[StrictInt, Field(ge=1, le=6)]
    tool_name: PlannedToolName
    selection_reason: StrictStr
    status: StepStatus
    evidence_ids: tuple[StrictStr, ...] = ()
    new_evidence_ids: tuple[StrictStr, ...] = ()
    hypothesis_updates: tuple[HypothesisUpdate, ...] = ()
    detail: StrictStr | None = None

    @model_validator(mode="after")
    def outcome_must_match_detail(self) -> "InvestigationStep":
        if self.status == "failed" and not self.detail:
            raise ValueError("failed tool steps must explain the failure")
        if self.status == "succeeded" and self.detail is not None:
            raise ValueError("successful tool steps cannot contain a failure detail")
        if len(self.evidence_ids) != len(set(self.evidence_ids)):
            raise ValueError("step evidence IDs must be unique")
        if len(self.new_evidence_ids) != len(set(self.new_evidence_ids)):
            raise ValueError("new step evidence IDs must be unique")
        if not set(self.new_evidence_ids).issubset(self.evidence_ids):
            raise ValueError("new evidence must have been returned in the step")
        return self


class InvestigationPlan(BaseModel):
    """Complete plan, execution trace, evidence gaps, and bounded stop decision."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    limits: InvestigationLimits
    source_evidence_ids: tuple[StrictStr, ...]
    initial_hypotheses: Annotated[tuple[Hypothesis, ...], Field(max_length=11)]
    steps: Annotated[tuple[InvestigationStep, ...], Field(max_length=6)]
    remaining_evidence_gaps: tuple[StrictStr, ...] = ()
    stop_reason: StopReason
    stop_detail: StrictStr
    evidence_record_count: Annotated[StrictInt, Field(ge=0, le=500)]
    evidence_size_bytes: Annotated[StrictInt, Field(ge=0, le=1_048_576)]

    @model_validator(mode="after")
    def execution_must_respect_limits(self) -> "InvestigationPlan":
        if len(self.steps) > self.limits.max_steps:
            raise ValueError("investigation exceeded its step limit")
        if len(self.steps) > self.limits.max_tool_calls:
            raise ValueError("investigation exceeded its tool-call limit")
        tool_names = [step.tool_name for step in self.steps]
        if len(tool_names) != len(set(tool_names)):
            raise ValueError("a tool cannot be called more than once per investigation")
        if len(self.source_evidence_ids) != len(set(self.source_evidence_ids)):
            raise ValueError("source evidence IDs must be unique")
        source_ids = set(self.source_evidence_ids)
        if self.evidence_record_count > len(source_ids):
            raise ValueError("retrieved evidence count exceeds the source evidence count")
        if any(
            evidence_id not in source_ids
            for step in self.steps
            for evidence_id in step.evidence_ids
        ):
            raise ValueError("tool steps must reference source evidence")
        if any(
            evidence_id not in set(self.source_evidence_ids)
            for hypothesis in self.initial_hypotheses
            for evidence_id in (
                *hypothesis.supporting_evidence_ids,
                *hypothesis.contrary_evidence_ids,
            )
        ):
            raise ValueError("initial hypotheses must reference source evidence")
        return self
