"""Validated Stage 5 report model with evidence and hypothesis traceability."""

from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StrictStr, model_validator

from backend.models.investigation import (
    ClassificationResult,
    Diagnosis,
    Hypothesis,
)
from backend.tools.models import ToolResult


class InvestigationResult(BaseModel):
    """Complete, deterministic output from one bounded investigation run."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    incident_id: StrictStr
    classification: ClassificationResult
    hypotheses: Annotated[tuple[Hypothesis, ...], Field(max_length=11)]
    diagnosis: Diagnosis
    tool_results: Annotated[tuple[ToolResult, ...], Field(max_length=6)]

    @model_validator(mode="after")
    def all_output_references_must_be_traceable(self) -> "InvestigationResult":
        if len(self.tool_results) != 6:
            raise ValueError("a complete investigation must include all six read-only tools")
        if self.classification.incident_id != self.incident_id:
            raise ValueError("classification must belong to this incident")
        if len({result.tool_name for result in self.tool_results}) != len(self.tool_results):
            raise ValueError("tool results must have unique tool names")
        if any(result.incident_id != self.incident_id for result in self.tool_results):
            raise ValueError("tool results must belong to this incident")

        returned_evidence_ids = {
            reference.evidence_id
            for result in self.tool_results
            for reference in result.evidence
        }
        referenced_evidence_ids = {
            signal.evidence_id for signal in self.classification.signals
        }
        for hypothesis in self.hypotheses:
            referenced_evidence_ids.update(hypothesis.supporting_evidence_ids)
            referenced_evidence_ids.update(hypothesis.contrary_evidence_ids)
        referenced_evidence_ids.update(self.diagnosis.evidence_ids)
        if not referenced_evidence_ids.issubset(returned_evidence_ids):
            raise ValueError("investigation output contains an unreturned evidence reference")

        hypothesis_ids = {hypothesis.hypothesis_id for hypothesis in self.hypotheses}
        if len(hypothesis_ids) != len(self.hypotheses):
            raise ValueError("hypothesis IDs must be unique")
        if not set(self.diagnosis.hypothesis_ids).issubset(hypothesis_ids):
            raise ValueError("diagnosis references an unknown hypothesis")
        return self
