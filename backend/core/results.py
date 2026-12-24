"""Validated Stage 5 report model with evidence and hypothesis traceability."""

from collections.abc import Mapping
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StrictStr, model_validator

from backend.models.investigation import (
    ClassificationResult,
    Diagnosis,
    Hypothesis,
)
from backend.models.causal import CausalAnalysis
from backend.models.detection import (
    ConfidenceAssessment,
    DetectionResult,
    EvidenceQualityResult,
    SeverityAssessment,
)
from backend.models.monitoring import DataMode, MonitoringSnapshot, monitoring_evidence_id
from backend.models.planning import InvestigationPlan
from backend.security.redaction import redact_text
from backend.tools.models import ToolResult

_PROMETHEUS_EVIDENCE_GROUPS = {
    "requests_5m": "requests_5m",
    "failures_5m": "failures-5m",
    "duration": "duration",
    "duration_baseline": "duration-baseline",
    "pipeline_success": "pipeline-status",
    "records_processed_5m": "records_processed_5m",
    "queue_depth": "queue_depth",
}


class InvestigationResult(BaseModel):
    """Complete, deterministic output from one bounded investigation run."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    incident_id: StrictStr
    classification: ClassificationResult
    hypotheses: Annotated[tuple[Hypothesis, ...], Field(max_length=11)]
    diagnosis: Diagnosis
    tool_results: Annotated[tuple[ToolResult, ...], Field(max_length=6)]
    investigation_plan: InvestigationPlan | None = None
    causal_analysis: CausalAnalysis | None = None
    detection: DetectionResult | None = None
    severity: SeverityAssessment | None = None
    detection_confidence: ConfidenceAssessment | None = None
    classification_confidence: ConfidenceAssessment | None = None
    root_cause_confidence: ConfidenceAssessment | None = None
    evidence_quality: EvidenceQualityResult | None = None
    monitoring_snapshot: MonitoringSnapshot | None = None
    data_mode: DataMode = "SYNTHETIC"
    source: StrictStr = "synthetic incident bundle"

    @model_validator(mode="before")
    @classmethod
    def derive_legacy_monitoring_provenance(cls, value: object) -> object:
        if not isinstance(value, Mapping):
            return value
        payload = dict(value)
        snapshot = payload.get("monitoring_snapshot")
        if isinstance(snapshot, Mapping):
            if "data_mode" not in payload and isinstance(snapshot.get("mode"), str):
                payload["data_mode"] = snapshot["mode"]
            if "source" not in payload and isinstance(snapshot.get("source"), str):
                payload["source"] = snapshot["source"]
        return payload

    @model_validator(mode="after")
    def all_output_references_must_be_traceable(self) -> "InvestigationResult":
        if self.classification.incident_id != self.incident_id:
            raise ValueError("classification must belong to this incident")
        if len({result.tool_name for result in self.tool_results}) != len(self.tool_results):
            raise ValueError("tool results must have unique tool names")
        allowed_incident_ids = {self.incident_id, redact_text(self.incident_id)}
        if any(
            result.incident_id not in allowed_incident_ids
            for result in self.tool_results
        ):
            raise ValueError("tool results must belong to this incident")

        returned_evidence_ids = {
            reference.evidence_id
            for result in self.tool_results
            for reference in result.evidence
        }
        if self.investigation_plan is not None:
            plan = self.investigation_plan
            successful_steps = tuple(
                step.tool_name for step in plan.steps if step.status == "succeeded"
            )
            result_tools = tuple(result.tool_name for result in self.tool_results)
            if successful_steps != result_tools:
                raise ValueError("successful plan steps must match returned tool results")
            if plan.evidence_record_count != len(returned_evidence_ids):
                raise ValueError("plan evidence count must match returned evidence")
            for step in plan.steps:
                if step.status == "succeeded" and not set(step.evidence_ids).issubset(
                    returned_evidence_ids
                ):
                    raise ValueError("successful steps must reference returned evidence")
                if not set(step.new_evidence_ids).issubset(returned_evidence_ids):
                    raise ValueError("plan updates must reference returned evidence")
        if self.causal_analysis is not None:
            causal_evidence_ids = set(
                self.causal_analysis.root_cause.supporting_evidence_ids
            ) | set(self.causal_analysis.root_cause.contradictory_evidence_ids)
            for factor in self.causal_analysis.contributing_factors:
                causal_evidence_ids.update(factor.supporting_evidence_ids)
                causal_evidence_ids.update(factor.contradictory_evidence_ids)
            for symptom in self.causal_analysis.symptoms:
                causal_evidence_ids.update(symptom.evidence_ids)
            for event in self.causal_analysis.timeline:
                causal_evidence_ids.update(event.evidence_ids)
            for relationship in self.causal_analysis.dependency_relationships:
                causal_evidence_ids.update(relationship.evidence_ids)
            for component in self.causal_analysis.affected_components:
                causal_evidence_ids.update(component.evidence_ids)
            for link in self.causal_analysis.causal_chain:
                causal_evidence_ids.update(link.evidence_ids)
            if not causal_evidence_ids.issubset(returned_evidence_ids):
                raise ValueError("causal analysis contains an unreturned evidence reference")
            dependency_edge_ids = {
                observation.evidence_id
                for result in self.tool_results
                if result.tool_name == "dependencies.inspect"
                for observation in result.observations
                if observation.kind == "dependency_edge"
            }
            if any(
                not set(relationship.evidence_ids).issubset(dependency_edge_ids)
                for relationship in self.causal_analysis.dependency_relationships
            ):
                raise ValueError("dependency relationships need explicit tool evidence")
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
        if self.investigation_plan is not None:
            initial_ids = set(self.investigation_plan.source_evidence_ids)
            if any(
                evidence_id not in initial_ids
                for hypothesis in self.investigation_plan.initial_hypotheses
                for evidence_id in (
                    *hypothesis.supporting_evidence_ids,
                    *hypothesis.contrary_evidence_ids,
                )
            ):
                raise ValueError("initial hypotheses must reference source evidence")
        if not set(self.diagnosis.hypothesis_ids).issubset(hypothesis_ids):
            raise ValueError("diagnosis references an unknown hypothesis")
        if self.detection is not None:
            if any(
                signal.evidence_id not in returned_evidence_ids
                for signal in self.detection.signals
            ):
                raise ValueError("detection signals must reference returned evidence")
        for confidence in (
            self.detection_confidence,
            self.classification_confidence,
            self.root_cause_confidence,
        ):
            if confidence is not None and not set(confidence.evidence_ids).issubset(
                returned_evidence_ids
            ):
                raise ValueError("confidence evidence IDs must be returned evidence")
        if self.severity is not None and not set(self.severity.evidence_ids).issubset(
            returned_evidence_ids
        ):
            raise ValueError("severity evidence IDs must be returned evidence")
        if self.evidence_quality is not None:
            quality_ids = {
                assessment.evidence_id
                for assessment in self.evidence_quality.assessments
            }
            if not quality_ids.issubset(returned_evidence_ids):
                raise ValueError("evidence quality IDs must be returned evidence")
        if self.monitoring_snapshot is not None:
            if self.data_mode != self.monitoring_snapshot.mode:
                raise ValueError("investigation data mode must match its monitoring snapshot")
            if self.source != self.monitoring_snapshot.source:
                raise ValueError("investigation source must match its monitoring snapshot")
            expected_evidence_ids = set()
            signals = self.monitoring_snapshot.signals
            for signal in signals:
                group = _PROMETHEUS_EVIDENCE_GROUPS.get(signal.metric_name)
                if group is None:
                    continue
                if signal.metric_name == "duration_baseline" and any(
                    duration.metric_name == "duration"
                    and duration.labels == signal.labels
                    for duration in signals
                ):
                    group = "duration"
                expected_evidence_ids.add(
                    monitoring_evidence_id(group, signal.labels)
                )
            if not expected_evidence_ids.issubset(returned_evidence_ids):
                raise ValueError("monitoring snapshot samples must map to returned evidence")
        return self
