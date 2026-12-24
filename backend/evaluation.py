"""Reproducible local evaluation against separate scenario and truth files."""

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from backend.core import InvestigationEngine, InvestigationError
from backend.models import Incident, MonitoringSnapshot
from backend.models.detection import SeverityLevel
from backend.models.investigation import IncidentCategory
from backend.models.planning import StopReason
from backend.security.permissions import READ_ONLY_TOOL_NAMES, ReadOnlyPermissionPolicy
from backend.sources import IncidentLoadError, load_incident
from backend.tools import EvidenceToolError, ReadOnlyToolRegistry


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATA_ROOT = PROJECT_ROOT / "data"
EVALUATION_ROOT = DATA_ROOT / "evaluation"
MAX_EVALUATION_FILE_BYTES = 1_048_576
MAX_EVALUATION_SCENARIOS = 500
_SCENARIO_TYPES = {
    "genuine_incident",
    "healthy",
    "false_positive",
    "ambiguous",
    "missing_evidence",
    "contradictory_evidence",
    "monitoring_source_failure",
    "tool_failure",
    "unseen",
}
_POSITIVE_DETECTION_STATES = {
    "anomaly",
    "potential_incident",
    "confirmed_incident",
}
_CATEGORIES = set(IncidentCategory.__args__)
_SEVERITY_LEVELS = set(SeverityLevel.__args__)
_STOP_REASONS = set(StopReason.__args__)


class EvaluationError(ValueError):
    """Raised when an evaluation dataset is invalid or cannot be evaluated."""


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("JSON object contains duplicate keys")
        result[key] = value
    return result


def _read_json(path: Path) -> object:
    try:
        raw_data = path.read_bytes()
    except OSError:
        raise EvaluationError("Evaluation data could not be read.") from None
    if len(raw_data) > MAX_EVALUATION_FILE_BYTES:
        raise EvaluationError("Evaluation data exceeds the 1 MiB size limit.")
    try:
        return json.loads(
            raw_data.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
        raise EvaluationError("Evaluation data is malformed.") from None


def _load_scenario_files(suite: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    if suite == "known":
        input_path = EVALUATION_ROOT / "known_inputs.json"
        truth_path = EVALUATION_ROOT / "known_truth.json"
    elif suite == "held-out":
        input_path = EVALUATION_ROOT / "held_out_inputs.json"
        truth_path = EVALUATION_ROOT / "held_out_truth.json"
    else:
        raise EvaluationError("Unknown evaluation suite.")
    inputs = _read_json(input_path)
    truth = _read_json(truth_path)
    if (
        not isinstance(inputs, list)
        or not isinstance(truth, dict)
        or len(inputs) > MAX_EVALUATION_SCENARIOS
    ):
        raise EvaluationError("Evaluation manifest has an invalid shape or size.")
    scenario_ids = []
    for item in inputs:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("scenario_id"), str)
            or not isinstance(item.get("scenario_type"), str)
            or item["scenario_type"] not in _SCENARIO_TYPES
            or not isinstance(item.get("incident_file"), str)
            or set(item) - {
                "scenario_id",
                "scenario_type",
                "incident_file",
                "allowed_tools",
                "monitoring_unavailable",
            }
        ):
            raise EvaluationError("Evaluation scenario manifest is invalid.")
        if "monitoring_unavailable" in item and (
            item["monitoring_unavailable"] is not True
            or item["scenario_type"] != "monitoring_source_failure"
        ):
            raise EvaluationError("Monitoring failure scenario metadata is invalid.")
        if "allowed_tools" in item and (
            not isinstance(item["allowed_tools"], list)
            or any(not isinstance(tool, str) for tool in item["allowed_tools"])
        ):
            raise EvaluationError("Read-only tool selection metadata is invalid.")
        scenario_ids.append(item["scenario_id"])
    if len(scenario_ids) != len(set(scenario_ids)) or set(scenario_ids) != set(truth):
        raise EvaluationError("Evaluation inputs and ground truth IDs do not match.")
    if any(not isinstance(truth[item], dict) for item in truth):
        raise EvaluationError("Evaluation ground truth is invalid.")
    allowed_truth_fields = {
        "incident",
        "expected_category",
        "expected_severity",
        "relevant_evidence_ids",
        "expected_stop_reasons",
    }
    for label in truth.values():
        if (
            set(label) - allowed_truth_fields
            or not (
                label.get("incident") is None
                or type(label.get("incident")) is bool
            )
            or label.get("expected_category") not in (_CATEGORIES | {None})
            or label.get("expected_severity") not in (_SEVERITY_LEVELS | {None})
            or (
                "relevant_evidence_ids" in label
                and (
                    not isinstance(label["relevant_evidence_ids"], list)
                    or any(not isinstance(item, str) for item in label["relevant_evidence_ids"])
                )
            )
            or (
                "expected_stop_reasons" in label
                and (
                    not isinstance(label["expected_stop_reasons"], list)
                    or any(item not in _STOP_REASONS for item in label["expected_stop_reasons"])
                )
            )
        ):
            raise EvaluationError("Evaluation ground truth labels are invalid.")
    return inputs, truth


def _load_incident(relative_path: str) -> Incident:
    try:
        candidate = (DATA_ROOT / relative_path).resolve(strict=True)
        candidate.relative_to(DATA_ROOT.resolve(strict=True))
    except (OSError, RuntimeError, ValueError):
        raise EvaluationError("Evaluation incident path is invalid or unavailable.") from None
    try:
        return load_incident(candidate, incidents_dir=DATA_ROOT)
    except IncidentLoadError:
        raise EvaluationError(
            "An evaluation incident did not pass the incident loader."
        ) from None


def _monitoring_outage(incident: Incident) -> MonitoringSnapshot:
    return MonitoringSnapshot(
        mode="SYNTHETIC",
        status="unavailable",
        source="synthetic-evaluation-unavailable-source",
        collected_at=incident.timestamp,
        signals=(),
        warnings=("Synthetic unavailable-source case; no live query was made.",),
        queries_attempted=0,
    )


def _referenced_evidence_ids(result) -> set[str]:
    references = {
        reference.evidence_id
        for tool_result in result.tool_results
        for reference in tool_result.evidence
    } | {
        signal.evidence_id for signal in result.classification.signals
    } | set(result.diagnosis.evidence_ids)
    for hypothesis in result.hypotheses:
        references.update(hypothesis.supporting_evidence_ids)
        references.update(hypothesis.contrary_evidence_ids)
    if result.detection is not None:
        references.update(signal.evidence_id for signal in result.detection.signals)
    if result.severity is not None:
        references.update(result.severity.evidence_ids)
    for confidence in (
        result.detection_confidence,
        result.classification_confidence,
        result.root_cause_confidence,
    ):
        if confidence is not None:
            references.update(confidence.evidence_ids)
    if result.evidence_quality is not None:
        references.update(
            item.evidence_id for item in result.evidence_quality.assessments
        )
    if result.investigation_plan is not None:
        plan = result.investigation_plan
        for hypothesis in plan.initial_hypotheses:
            references.update(hypothesis.supporting_evidence_ids)
            references.update(hypothesis.contrary_evidence_ids)
        for step in plan.steps:
            references.update(step.evidence_ids)
            references.update(step.new_evidence_ids)
            for update in step.hypothesis_updates:
                references.update(update.new_supporting_evidence_ids)
                references.update(update.new_contradictory_evidence_ids)
    if result.causal_analysis is not None:
        root_cause = result.causal_analysis.root_cause
        references.update(root_cause.supporting_evidence_ids)
        references.update(root_cause.contradictory_evidence_ids)
        for symptom in result.causal_analysis.symptoms:
            references.update(symptom.evidence_ids)
        for event in result.causal_analysis.timeline:
            references.update(event.evidence_ids)
        for factor in result.causal_analysis.contributing_factors:
            references.update(factor.supporting_evidence_ids)
            references.update(factor.contradictory_evidence_ids)
        for relationship in result.causal_analysis.dependency_relationships:
            references.update(relationship.evidence_ids)
        for component in result.causal_analysis.affected_components:
            references.update(component.evidence_ids)
        for link in result.causal_analysis.causal_chain:
            references.update(link.evidence_ids)
    return references


def _diagnosis_outcome(observed: dict[str, Any], expected: dict[str, Any]) -> str:
    expected_category = expected.get("expected_category")
    if (
        expected_category is None
        or expected_category == "unknown"
        or observed["classification_state"] in {"unknown", "ambiguous"}
    ):
        return "inconclusive"
    return (
        "correct"
        if observed["classification_category"] == expected_category
        else "incorrect"
    )


def _metric(
    name: str,
    value: float | None,
    *,
    numerator: int,
    denominator: int,
    formula: str,
    ground_truth: str,
    unavailable_reason: str | None = None,
) -> dict[str, object]:
    return {
        "name": name,
        "value": round(value, 4) if value is not None else None,
        "numerator": numerator,
        "denominator": denominator,
        "formula": formula,
        "ground_truth_required": ground_truth,
        "unavailable_reason": unavailable_reason,
    }


def _score_metrics(rows: list[dict[str, Any]]) -> list[dict[str, object]]:
    labeled_detection = [
        row for row in rows if isinstance(row["expected"].get("incident"), bool)
    ]
    confusion = Counter()
    for row in labeled_detection:
        actual = row["expected"]["incident"]
        predicted = row["observed"]["detection_status"] in _POSITIVE_DETECTION_STATES
        confusion[("tp" if actual else "fp") if predicted else ("fn" if actual else "tn")] += 1

    def ratio(numerator: int, denominator: int) -> float | None:
        return numerator / denominator if denominator else None

    tp, fp, tn, fn = (confusion[key] for key in ("tp", "fp", "tn", "fn"))
    detection_accuracy = ratio(tp + tn, tp + fp + tn + fn)
    precision = ratio(tp, tp + fp)
    recall = ratio(tp, tp + fn)
    false_positive_rate = ratio(fp, fp + tn)
    false_negative_rate = ratio(fn, fn + tp)

    severity_rows = [
        row
        for row in rows
        if row["expected"].get("expected_severity") is not None
    ]
    severity_correct = sum(
        row["observed"]["severity"] == row["expected"]["expected_severity"]
        for row in severity_rows
    )
    domain_rows = [
        row
        for row in rows
        if row["expected"].get("expected_category") not in (None, "unknown")
    ]
    domain_correct = sum(
        row["observed"]["classification_category"]
        == row["expected"]["expected_category"]
        for row in domain_rows
    )
    stop_rows = [
        row
        for row in rows
        if isinstance(row["expected"].get("expected_stop_reasons"), list)
    ]
    stop_correct = sum(
        row["observed"]["stop_reason"] in row["expected"]["expected_stop_reasons"]
        for row in stop_rows
    )
    relevance_rows = [
        row
        for row in rows
        if isinstance(row["expected"].get("relevant_evidence_ids"), list)
    ]
    relevance_tp = relevance_fp = relevance_fn = 0
    for row in relevance_rows:
        relevant = set(row["expected"]["relevant_evidence_ids"])
        retrieved = set(row["observed"]["retrieved_evidence_ids"])
        relevance_tp += len(relevant & retrieved)
        relevance_fp += len(retrieved - relevant)
        relevance_fn += len(relevant - retrieved)
    relevance_denominator = 2 * relevance_tp + relevance_fp + relevance_fn
    relevance_f1 = (
        2 * relevance_tp / relevance_denominator
        if relevance_denominator
        else None
    )

    referenced = sum(row["observed"]["referenced_evidence_count"] for row in rows)
    traceable = sum(row["observed"]["traceable_evidence_count"] for row in rows)
    provenance = ratio(traceable, referenced)

    return [
        _metric(
            "detection_accuracy",
            detection_accuracy,
            numerator=tp + tn,
            denominator=sum(confusion.values()),
            formula="(TP + TN) / (TP + FP + TN + FN); abstentions count as not detected",
            ground_truth="Boolean incident label per scenario",
            unavailable_reason="No scenarios have incident ground truth." if not labeled_detection else None,
        ),
        _metric(
            "precision",
            precision,
            numerator=tp,
            denominator=tp + fp,
            formula="TP / (TP + FP)",
            ground_truth="Boolean incident label per scenario",
            unavailable_reason="No positive detections." if not (tp + fp) else None,
        ),
        _metric(
            "recall",
            recall,
            numerator=tp,
            denominator=tp + fn,
            formula="TP / (TP + FN)",
            ground_truth="Boolean incident label per scenario",
            unavailable_reason="No ground-truth incident scenarios." if not (tp + fn) else None,
        ),
        _metric(
            "false_positive_rate",
            false_positive_rate,
            numerator=fp,
            denominator=fp + tn,
            formula="FP / (FP + TN)",
            ground_truth="Boolean incident label for genuine negative scenarios",
            unavailable_reason="No ground-truth negative scenarios." if not (fp + tn) else None,
        ),
        _metric(
            "false_negative_rate",
            false_negative_rate,
            numerator=fn,
            denominator=fn + tp,
            formula="FN / (FN + TP)",
            ground_truth="Boolean incident label for genuine incident scenarios",
            unavailable_reason="No ground-truth incident scenarios." if not (fn + tp) else None,
        ),
        _metric(
            "severity_classification_accuracy",
            ratio(severity_correct, len(severity_rows)),
            numerator=severity_correct,
            denominator=len(severity_rows),
            formula="Correct severity labels / scenarios with an independently assigned severity label",
            ground_truth="Separately authored expected severity per scenario",
            unavailable_reason="No severity labels are available." if not severity_rows else None,
        ),
        _metric(
            "failure_domain_classification_accuracy",
            ratio(domain_correct, len(domain_rows)),
            numerator=domain_correct,
            denominator=len(domain_rows),
            formula="Exact predicted category matches / scenarios with a known non-unknown category",
            ground_truth="Expected failure-domain category per scenario",
            unavailable_reason="No known failure-domain labels are available." if not domain_rows else None,
        ),
        _metric(
            "root_cause_accuracy",
            None,
            numerator=0,
            denominator=0,
            formula="Not computed",
            ground_truth="Independent root-cause adjudication and causal evidence",
            unavailable_reason="No independently adjudicated root-cause labels are present.",
        ),
        _metric(
            "evidence_relevance_f1",
            relevance_f1,
            numerator=2 * relevance_tp,
            denominator=relevance_denominator,
            formula="2TP / (2TP + FP + FN) over annotated relevant evidence IDs",
            ground_truth="Relevant evidence IDs annotated separately for each scenario",
            unavailable_reason="No evidence relevance annotations are available." if not relevance_rows else None,
        ),
        _metric(
            "evidence_provenance_completeness",
            provenance,
            numerator=traceable,
            denominator=referenced,
            formula="Returned-evidence citations / all evidence citations in result sections",
            ground_truth="Returned evidence ID set and result citations",
            unavailable_reason="No evidence citations were emitted." if not referenced else None,
        ),
        _metric(
            "investigation_stop_reason_quality",
            ratio(stop_correct, len(stop_rows)),
            numerator=stop_correct,
            denominator=len(stop_rows),
            formula="Stop reasons matching the separately specified acceptable set / labeled scenarios",
            ground_truth="Acceptable stop-reason set per scenario",
            unavailable_reason="No stop-reason labels are available." if not stop_rows else None,
        ),
        _metric(
            "confidence_calibration",
            None,
            numerator=0,
            denominator=0,
            formula="Not computed",
            ground_truth="A sufficiently large, independently labeled dataset and calibration protocol",
            unavailable_reason="The synthetic scenario set is too small for calibration claims.",
        ),
    ]


def evaluate(suite: str = "all") -> dict[str, object]:
    """Run the known fixture set, held-out set, or both through the engine."""
    suites = ("known", "held-out") if suite == "all" else (suite,)
    rows: list[dict[str, Any]] = []
    for suite_name in suites:
        scenarios, truth_by_id = _load_scenario_files(suite_name)
        for scenario in scenarios:
            incident = _load_incident(scenario["incident_file"])
            allowed = scenario.get("allowed_tools", sorted(READ_ONLY_TOOL_NAMES))
            try:
                permissions = ReadOnlyPermissionPolicy(allowed_tools=allowed)
            except ValueError:
                raise EvaluationError(
                    "Evaluation scenario requested a non-allowlisted tool."
                ) from None
            engine = InvestigationEngine(ReadOnlyToolRegistry(permissions=permissions))
            monitoring = (
                _monitoring_outage(incident)
                if scenario.get("monitoring_unavailable") is True
                else None
            )
            try:
                result = engine.investigate(
                    incident,
                    monitoring_snapshot=monitoring,
                )
            except (InvestigationError, EvidenceToolError):
                raise EvaluationError(
                    "An evaluation scenario could not complete safely."
                ) from None
            returned_ids = {
                reference.evidence_id
                for tool_result in result.tool_results
                for reference in tool_result.evidence
            }
            cited_ids = _referenced_evidence_ids(result)
            known_source_ids = (
                set(result.investigation_plan.source_evidence_ids)
                if result.investigation_plan is not None
                else set()
            )
            traceable_ids = cited_ids & (known_source_ids | returned_ids)
            observed = {
                "classification_state": result.classification.state,
                "classification_category": result.classification.category,
                "detection_status": result.detection.status if result.detection else None,
                "severity": result.severity.level if result.severity else None,
                "diagnosis_status": result.diagnosis.status,
                "root_cause_assessment": (
                    result.causal_analysis.root_cause.assessment
                    if result.causal_analysis is not None
                    else None
                ),
                "stop_reason": (
                    result.investigation_plan.stop_reason
                    if result.investigation_plan is not None
                    else None
                ),
                "tool_failures": sum(
                    step.status == "failed"
                    for step in (result.investigation_plan.steps if result.investigation_plan else ())
                ),
                "monitoring_status": monitoring.status if monitoring else None,
                "monitoring_mode": monitoring.mode if monitoring else None,
                "retrieved_evidence_ids": sorted(returned_ids),
                "referenced_evidence_count": len(cited_ids),
                "traceable_evidence_count": len(traceable_ids),
            }
            expected = truth_by_id[scenario["scenario_id"]]
            rows.append(
                {
                    "suite": suite_name,
                    "scenario_id": scenario["scenario_id"],
                    "scenario_type": scenario["scenario_type"],
                    "expected": expected,
                    "observed": observed,
                    "diagnosis_outcome": _diagnosis_outcome(observed, expected),
                }
            )

    heldout_rows = [row for row in rows if row["suite"] == "held-out"]
    diagnosis_counts = Counter(row["diagnosis_outcome"] for row in heldout_rows)
    scenario_types = Counter(row["scenario_type"] for row in rows)
    return {
        "evaluation_version": "1.0",
        "suite": suite,
        "scenario_count": len(rows),
        "scenario_type_counts": dict(sorted(scenario_types.items())),
        "metrics": _score_metrics(rows),
        "held_out_diagnosis_outcomes": {
            "scenario_count": len(heldout_rows),
            "correct": diagnosis_counts["correct"],
            "incorrect": diagnosis_counts["incorrect"],
            "inconclusive": diagnosis_counts["inconclusive"],
        },
        "scenarios": rows,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="trace-evaluate",
        description="Evaluate TRACE against separate synthetic scenario and truth files.",
    )
    parser.add_argument(
        "--suite",
        choices=("all", "known", "held-out"),
        default="all",
        help="select the known fixtures, held-out scenarios, or both",
    )
    arguments = parser.parse_args(argv)
    try:
        report = evaluate(arguments.suite)
        sys.stdout.write(json.dumps(report, indent=2, allow_nan=False) + "\n")
        return 0
    except (EvaluationError, ValidationError, OSError):
        sys.stderr.write(
            "TRACE evaluation error: inputs were invalid or evaluation could not complete.\n"
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
