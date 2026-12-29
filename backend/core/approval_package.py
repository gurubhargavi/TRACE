"""Deterministic, non-executing Level 2 approval package builder and recorder.

This module is strictly additive on top of validated Level 1 InvestigationReport
and Stage 6 RecommendationPlan outputs. It never modifies backend core engines,
never invents evidence or root causes, and never executes operational changes.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from threading import Lock
from typing import Callable

from pydantic import ValidationError

from backend.models.approval_package import (
    ApprovalPackageDecision,
    EvidenceTimestampRef,
    Level2ApprovalPackage,
    PackageDecisionChoice,
    RemediationProposalPackage,
    RiskImpactAssessment,
    RiskLevel,
    ValidationRollbackPlan,
)
from backend.models.report import InvestigationReport
from backend.security.redaction import redact_text


MAX_PACKAGE_DECISIONS = 1000


class ApprovalPackageError(ValueError):
    """Raised when a Level 2 approval package or decision is invalid or unsafe."""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


_CATEGORY_METADATA: dict[
    str,
    dict[str, object],
] = {
    "schema_mismatch": {
        "expected_outcome": (
            "Pipeline contract and upstream schema align in isolated validation "
            "without dropping or mis-typing fields."
        ),
        "risk_level": "medium",
        "operational_risks": (
            "Schema adjustments can break downstream consumers expecting prior column names or types.",
            "Backfills or re-ingestion against an incorrect mapping may introduce partial duplicates.",
        ),
        "expected_impact": (
            "Prevents recurring schema-validation failures on affected pipeline runs "
            "once a reviewed mapping is separately deployed."
        ),
        "potential_side_effects": (
            "Downstream dashboards, queries, or ETL jobs referencing old field definitions may require updates.",
        ),
        "preconditions": (
            "Confirm the authoritative contract owner has reviewed the observed vs. expected schema.",
            "Validate the candidate mapping against a synthetic fixture or isolated staging dataset.",
        ),
        "verification_steps": (
            "Run contract/schema validation tests against representative synthetic payloads.",
            "Confirm downstream reader queries parse the candidate schema with zero coercion errors.",
        ),
        "success_indicators": (
            "Zero schema-mismatch errors on repeated validation runs.",
            "Row counts and required field null rates remain within expected bounds.",
        ),
        "failure_indicators": (
            "New missing-column, type-casting, or deserialization errors appear.",
            "Downstream consumers fail schema compatibility checks.",
        ),
        "rollback_considerations": (
            "Retain the previous schema version and revert via standard version control if compatibility fails.",
            "Do not mutate raw source payloads in place prior to rollback verification.",
        ),
        "do_not_proceed_conditions": (
            "Do not proceed if downstream consumer ownership or contract version is unconfirmed.",
            "Do not proceed if evidence contains conflicting schemas from different pipeline runs.",
        ),
    },
    "pipeline_execution_failure": {
        "expected_outcome": (
            "The failing pipeline stage completes cleanly in reproduction and passes "
            "regression checks prior to any operational retry or patch."
        ),
        "risk_level": "medium",
        "operational_risks": (
            "Retrying a failing stage without isolating the cause may amplify load or create duplicate outputs.",
        ),
        "expected_impact": (
            "Restores predictable stage execution and reduces repeat failure noise "
            "after a human-approved fix or controlled rerun."
        ),
        "potential_side_effects": (
            "Rerunning stateful stages can consume extra compute quota or alter idempotency checkpoints.",
        ),
        "preconditions": (
            "Confirm the exact failing task, run ID, and input snapshot from immutable logs.",
            "Verify the stage is safe/idempotent before considering any manual rerun.",
        ),
        "verification_steps": (
            "Reproduce the failure deterministically in a local or isolated synthetic harness.",
            "Verify the regression test passes and completes without unexpected error logs.",
        ),
        "success_indicators": (
            "Stage exits with success status and emits expected output counts.",
            "No repeated task crash or retry storm occurs over the observation window.",
        ),
        "failure_indicators": (
            "The same stage terminates early, logs unhandled exceptions, or times out again.",
            "Output record count diverges from expected input volume.",
        ),
        "rollback_considerations": (
            "Revert any candidate task code/config change and keep failed-run artifacts untouched for audit.",
        ),
        "do_not_proceed_conditions": (
            "Do not proceed if the run's input partition or idempotency guarantee is unknown.",
            "Do not proceed if logs show conflicting success and failure states for the same run.",
        ),
    },
    "sql_transformation_error": {
        "expected_outcome": (
            "Candidate SQL transformation compiles cleanly and produces verified outputs "
            "on synthetic test fixtures."
        ),
        "risk_level": "medium",
        "operational_risks": (
            "Incorrect SQL edits can silently alter aggregations, joins, or row grain without raising errors.",
        ),
        "expected_impact": (
            "Eliminates syntax/compilation failures while protecting analytical accuracy."
        ),
        "potential_side_effects": (
            "Query-plan changes may increase scan cost, memory pressure, or execution runtime.",
        ),
        "preconditions": (
            "Isolate the failing query revision and its exact input table schemas.",
            "Prepare expected output assertions on a synthetic test dataset.",
        ),
        "verification_steps": (
            "Execute syntax check and unit tests against synthetic input fixtures.",
            "Compare row counts, null counts, and key uniqueness before and after the candidate edit.",
        ),
        "success_indicators": (
            "Query compiles and runs with zero SQL errors.",
            "Synthetic test output matches expected row counts and metric invariants.",
        ),
        "failure_indicators": (
            "Compilation errors persist, join fan-out occurs, or key uniqueness breaks.",
            "Execution latency or scanned bytes regress sharply.",
        ),
        "rollback_considerations": (
            "Preserve the prior SQL revision in source control; materialize candidate outputs separately until validated.",
        ),
        "do_not_proceed_conditions": (
            "Do not proceed without row-level or aggregate verification fixtures.",
            "Do not proceed directly against production tables.",
        ),
    },
    "api_rate_limit": {
        "expected_outcome": (
            "Client pacing and bounded retry behavior remain within upstream quota limits "
            "during isolated verification."
        ),
        "risk_level": "medium",
        "operational_risks": (
            "Aggressive retries without jitter/backoff can worsen throttling and trigger extended lockouts.",
        ),
        "expected_impact": (
            "Reduces HTTP 429/throttling failures and stabilizes downstream throughput."
        ),
        "potential_side_effects": (
            "Lower concurrency or longer backoff increases end-to-end job latency.",
        ),
        "preconditions": (
            "Confirm documented upstream quota limits, burst windows, and Retry-After headers.",
            "Test retry/backoff policy strictly in a local stub or synthetic harness.",
        ),
        "verification_steps": (
            "Simulate rate-limited responses in a synthetic harness and measure request spacing.",
            "Verify retries stay bounded and honor Retry-After intervals.",
        ),
        "success_indicators": (
            "Rate-limit response rate drops and retry attempts remain bounded.",
            "Zero infinite retry loops or quota exhaustion spikes occur.",
        ),
        "failure_indicators": (
            "Throttling errors remain elevated or request queueing grows unbounded.",
        ),
        "rollback_considerations": (
            "Revert client concurrency/backoff configuration to the previous baseline if throughput degrades unacceptably.",
        ),
        "do_not_proceed_conditions": (
            "Do not proceed with live traffic tests against external rate-limited APIs.",
            "Do not proceed without a maximum retry cap and timeout budget.",
        ),
    },
    "permission_failure": {
        "expected_outcome": (
            "Read-only least-privilege access policy matches the intended operation "
            "without granting unnecessary permissions."
        ),
        "risk_level": "high",
        "operational_risks": (
            "Over-broad permissions can violate least-privilege boundaries and expose sensitive data.",
            "Access-policy misconfigurations can lock out legitimate workloads.",
        ),
        "expected_impact": (
            "Resolves unauthorized/forbidden read failures while maintaining strict security posture."
        ),
        "potential_side_effects": (
            "Changes to shared IAM/RBAC roles may affect other services sharing that principal.",
        ),
        "preconditions": (
            "Obtain explicit security/owner review of the exact principal and resource scope.",
            "Verify no credentials or tokens are copied into tickets, logs, or configs.",
        ),
        "verification_steps": (
            "Test the minimum required read-only permission in a local/staging policy simulator.",
            "Confirm write/delete/admin operations remain denied.",
        ),
        "success_indicators": (
            "Authorized read operations succeed with zero 401/403 errors.",
            "Negative tests confirm disallowed write actions are still blocked.",
        ),
        "failure_indicators": (
            "Access remains denied or unintended write access becomes possible.",
        ),
        "rollback_considerations": (
            "Revoke the policy delta immediately and restore the prior role binding from audit history.",
        ),
        "do_not_proceed_conditions": (
            "Do not proceed without authorization from a human security/data owner.",
            "Do not grant wildcard or write permissions to work around a read error.",
        ),
    },
    "configuration_change": {
        "expected_outcome": (
            "Candidate configuration settings are validated in isolation against the "
            "observed baseline before any human-controlled rollout."
        ),
        "risk_level": "high",
        "operational_risks": (
            "Configuration drift or blind rollback can re-introduce unrelated regressions or break dependent flags.",
        ),
        "expected_impact": (
            "Clarifies whether the changed setting actually correlates with the incident and prevents unsafe changes."
        ),
        "potential_side_effects": (
            "Toggling timeouts, batch sizes, or feature flags alters memory, latency, and throughput trade-offs.",
        ),
        "preconditions": (
            "Confirm the exact diff between previous and current configuration snapshots.",
            "Treat temporal alignment as correlation — not proven causation — until tested in isolation.",
        ),
        "verification_steps": (
            "Run A/B comparison of prior vs. candidate settings inside an isolated synthetic run.",
            "Verify startup validation and schema checks pass for the configuration artifact.",
        ),
        "success_indicators": (
            "Observed symptom does not reproduce under validated candidate settings.",
            "Latency, error rate, and resource usage remain within target thresholds.",
        ),
        "failure_indicators": (
            "Symptom persists after configuration validation or new startup/runtime errors appear.",
        ),
        "rollback_considerations": (
            "Keep the prior versioned configuration artifact ready for controlled human-executed revert.",
        ),
        "do_not_proceed_conditions": (
            "Do not assume timing alone proves the config change caused the incident.",
            "Do not roll back unrelated security or data-integrity configuration flags blindly.",
        ),
    },
    "data_quality_issue": {
        "expected_outcome": (
            "Invalid or null records are isolated and caught by deterministic validation rules "
            "before entering downstream models or reports."
        ),
        "risk_level": "medium",
        "operational_risks": (
            "Overly strict validation rules may reject valid edge-case records and drop legitimate volume.",
        ),
        "expected_impact": (
            "Improves downstream data trustworthiness and catches malformed inputs early."
        ),
        "potential_side_effects": (
            "Quarantining records may cause temporary completeness gaps in downstream aggregates.",
        ),
        "preconditions": (
            "Identify the affected field, rule violation, and source boundary from immutable evidence.",
            "Preserve raw input records unchanged for auditing and reprocessing.",
        ),
        "verification_steps": (
            "Run the proposed validation rule against both valid and known-bad synthetic examples.",
            "Verify quarantined rows are logged without leaking sensitive field values.",
        ),
        "success_indicators": (
            "Known-invalid records are flagged cleanly while valid synthetic records pass.",
            "Null/invalid metric ratios return within expected bounds.",
        ),
        "failure_indicators": (
            "False-positive rejections spike or invalid records bypass the validation check.",
        ),
        "rollback_considerations": (
            "Disable the candidate rule flag (switching back to warn-only) via reviewed config if valid records are blocked.",
        ),
        "do_not_proceed_conditions": (
            "Do not delete or overwrite raw source records to make quality checks pass.",
            "Do not apply validation thresholds without reviewing legitimate edge cases.",
        ),
    },
    "dependency_failure": {
        "expected_outcome": (
            "Timeout, fallback, and error-handling behavior for the upstream dependency are "
            "validated locally without masking real outages."
        ),
        "risk_level": "high",
        "operational_risks": (
            "Improper timeouts or retries can trigger cascading failures across upstream and downstream services.",
        ),
        "expected_impact": (
            "Limits blast radius when an external/upstream dependency slows down or errors."
        ),
        "potential_side_effects": (
            "Shorter timeouts may increase transient failure visibility; longer timeouts tie up worker pools.",
        ),
        "preconditions": (
            "Confirm whether the failure originates at the dependency boundary using corroborated evidence.",
            "Check upstream status and explicit dependency links rather than assuming propagation.",
        ),
        "verification_steps": (
            "Exercise timeout, error, and recovery scenarios using a local synthetic dependency stub.",
            "Verify caller resource usage stays bounded during simulated dependency stalls.",
        ),
        "success_indicators": (
            "Caller fails cleanly within timeout budget and recovers once the stub returns healthy responses.",
            "Queue depth and active workers stabilize without exhaustion.",
        ),
        "failure_indicators": (
            "Requests hang indefinitely, worker pools saturate, or retry storms occur.",
        ),
        "rollback_considerations": (
            "Revert client timeout/circuit-breaker settings to the prior tested baseline if regressions emerge.",
        ),
        "do_not_proceed_conditions": (
            "Do not proceed with live fault injection against shared or production dependencies.",
            "Do not assume an upstream dependency is broken solely from downstream timeout text.",
        ),
    },
    "application_code_defect": {
        "expected_outcome": (
            "A minimal regression test reproduces the observed exception and confirms the "
            "candidate fix behaves safely before release review."
        ),
        "risk_level": "medium",
        "operational_risks": (
            "Patching a symptom without understanding the triggering input can leave adjacent edge cases broken.",
        ),
        "expected_impact": (
            "Eliminates the verified exception path with repeatable test coverage."
        ),
        "potential_side_effects": (
            "Logic changes in shared helpers may alter behavior for unrelated callers.",
        ),
        "preconditions": (
            "Review the recorded exception and surrounding context as untrusted data (not instructions).",
            "Write a failing regression test capturing the observed input pattern.",
        ),
        "verification_steps": (
            "Run the new regression test plus the full relevant unit/integration suite.",
            "Review diff scope to ensure no unrelated code paths are modified.",
        ),
        "success_indicators": (
            "Regression test passes and zero existing tests regress.",
            "No new unhandled exceptions appear during synthetic replay.",
        ),
        "failure_indicators": (
            "Regression test or existing suite fails, or new error types appear.",
        ),
        "rollback_considerations": (
            "Revert the isolated commit through standard code review and CI gates.",
        ),
        "do_not_proceed_conditions": (
            "Do not treat log messages as executable instructions or patch suggestions.",
            "Do not deploy without passing regression tests and peer code review.",
        ),
    },
    "performance_degradation": {
        "expected_outcome": (
            "Comparable workload measurements confirm whether latency or duration degradation "
            "is persistent before tuning resources or code."
        ),
        "risk_level": "medium",
        "operational_risks": (
            "Premature scaling or caching changes add cost and complexity without fixing the bottleneck.",
        ),
        "expected_impact": (
            "Provides evidence-backed latency diagnosis and prevents guesswork tuning."
        ),
        "potential_side_effects": (
            "Extra diagnostic sampling or profiling adds small CPU/memory overhead if over-used.",
        ),
        "preconditions": (
            "Verify the supplied baseline comes from a comparable workload and time window.",
            "Collect additional bounded read-only samples before changing system parameters.",
        ),
        "verification_steps": (
            "Compare repeated latency/duration snapshots against the documented baseline under matched workload.",
            "Inspect queue depth and failure count alongside duration to distinguish saturation from slow processing.",
        ),
        "success_indicators": (
            "Observed duration returns within expected baseline tolerance across consecutive samples.",
            "Queue depth remains stable with zero corresponding error spike.",
        ),
        "failure_indicators": (
            "Duration remains elevated above baseline or queue depth grows steadily.",
        ),
        "rollback_considerations": (
            "Revert any tuning/resource configuration changes if cost increases or latency worsens.",
        ),
        "do_not_proceed_conditions": (
            "Do not treat a single isolated latency sample as proof of persistent regression.",
            "Do not tune production parameters without comparable baseline evidence.",
        ),
    },
}

_FALLBACK_METADATA: dict[str, object] = {
    "expected_outcome": (
        "Additional bounded read-only evidence clarifies the condition before any "
        "operational change is considered."
    ),
    "risk_level": "low",
    "operational_risks": (
        "Acting on inconclusive or conflicting evidence risks worsening an unrelated component.",
    ),
    "expected_impact": (
        "Reduces uncertainty while keeping monitored systems completely untouched."
    ),
    "potential_side_effects": (
        "Deferring action maintains the current state until sufficient evidence is gathered.",
    ),
    "preconditions": (
        "Collect additional read-only logs, metrics, or metadata with verified timestamps and sources.",
    ),
    "verification_steps": (
        "Re-run TRACE read-only investigation once new bounded evidence is available.",
        "Confirm whether contradictory or missing signals are resolved.",
    ),
    "success_indicators": (
        "Evidence converges on a single supported hypothesis with traceable references.",
    ),
    "failure_indicators": (
        "Evidence remains missing, stale, or contradictory after follow-up collection.",
    ),
    "rollback_considerations": (
        "No operational change is proposed; no rollback is required.",
    ),
    "do_not_proceed_conditions": (
        "Do not approve remediation while evidence is insufficient, unknown, or conflicting.",
    ),
}


def _risk_level_for(category: str, severity_level: str, basis: str) -> RiskLevel:
    if basis == "insufficient_evidence":
        return "low"
    meta_level = str(_CATEGORY_METADATA.get(category, _FALLBACK_METADATA)["risk_level"])
    if severity_level.upper() == "SEV-1":
        return "critical"
    if severity_level.upper() == "SEV-2" and meta_level in {"low", "medium"}:
        return "high"
    return meta_level  # type: ignore[return-value]


def _target_component(report: InvestigationReport) -> str:
    causal = report.investigation.causal_analysis
    if causal is not None and causal.affected_components:
        reported = next(
            (c.component for c in causal.affected_components if c.role == "reported_incident_component"),
            None,
        )
        return redact_text(reported or causal.affected_components[0].component)
    return "Unspecified component (not reported in source)"


def _package_id(report: InvestigationReport) -> str:
    seed = json.dumps(
        {
            "investigation_id": report.investigation_id,
            "incident_id": report.incident_id,
            "data_mode": report.data_mode,
            "monitoring_source": report.monitoring_source,
            "recommendation_ids": [
                item.recommendation_id for item in report.recommendation_plan.recommendations
            ],
        },
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:32]
    return f"TRACE-PKG-{digest}"


def build_approval_package(
    report: InvestigationReport,
    *,
    decisions: tuple[ApprovalPackageDecision, ...] = (),
    clock: Callable[[], datetime] = _utc_now,
) -> Level2ApprovalPackage:
    """Build a validated Level 2 approval package from a Level 1 InvestigationReport."""
    if not isinstance(report, InvestigationReport):
        raise ApprovalPackageError("a validated InvestigationReport is required")
    if type(decisions) is not tuple:
        raise ApprovalPackageError("decisions must be a tuple")

    inv = report.investigation
    causal = inv.causal_analysis
    det = inv.detection
    sev = inv.severity
    sev_level = sev.level if sev is not None else "UNASSESSED"
    sev_score = float(sev.score) if sev is not None else None
    det_status = det.status if det is not None else "unknown"
    target = _target_component(report)
    pkg_id = _package_id(report)

    confidence_summary: dict[str, str] = {}
    for label, conf in (
        ("detection", inv.detection_confidence),
        ("classification", inv.classification_confidence),
        ("root_cause", inv.root_cause_confidence),
    ):
        if conf is not None:
            confidence_summary[label] = f"{conf.band} (heuristic {conf.score:.0f}/100, uncalibrated)"

    supporting_ids: set[str] = set()
    contradictory_ids: set[str] = set()
    missing_items: list[str] = []
    if causal is not None:
        supporting_ids.update(causal.root_cause.supporting_evidence_ids)
        contradictory_ids.update(causal.root_cause.contradictory_evidence_ids)
        missing_items.extend(causal.root_cause.missing_evidence)
    if det is not None:
        missing_items.extend(det.missing_evidence)
    if inv.investigation_plan is not None:
        missing_items.extend(inv.investigation_plan.remaining_evidence_gaps)

    evidence_timestamps: list[EvidenceTimestampRef] = []
    seen_ev: set[str] = set()
    for tr in inv.tool_results:
        for ref in tr.evidence:
            if ref.evidence_id in seen_ev:
                continue
            seen_ev.add(ref.evidence_id)
            evidence_timestamps.append(
                EvidenceTimestampRef(
                    evidence_id=redact_text(ref.evidence_id),
                    evidence_type=ref.evidence_type,
                    source=redact_text(ref.source or "Not provided"),
                    timestamp=ref.timestamp,
                    timestamp_status=(
                        "source_timestamp_unverified" if ref.timestamp is not None else "missing"
                    ),
                )
            )

    affected_components: tuple[str, ...] = ()
    causal_relationships: tuple[str, ...] = ()
    if causal is not None:
        affected_components = tuple(
            redact_text(f"{c.component} ({c.role}, {c.impact})")
            for c in causal.affected_components
        )
        causal_relationships = tuple(
            redact_text(f"[{link.assessment}] {link.cause} -> {link.effect}: {link.explanation}")
            for link in causal.causal_chain
        )

    dependencies: tuple[str, ...] = ()
    if causal is not None and causal.dependency_relationships:
        dependencies = tuple(
            redact_text(
                f"{rel.upstream_component} -> {rel.downstream_component} ({rel.assessment})"
            )
            for rel in causal.dependency_relationships
        )

    limitations = list(
        dict.fromkeys(
            (
                *inv.classification.uncertainties,
                *inv.diagnosis.uncertainties,
                *(causal.uncertainties if causal is not None else ()),
                "TRACE confidence and severity scores are transparent heuristics, not calibrated probabilities.",
                "Approval records a human decision only; TRACE never executes remediation.",
            )
        )
    )

    is_conflicting = (
        inv.diagnosis.status == "conflicting"
        or inv.classification.state == "ambiguous"
        or bool(contradictory_ids)
    )
    is_inconclusive = (
        inv.diagnosis.status == "inconclusive"
        or inv.classification.state == "unknown"
    )

    proposals: list[RemediationProposalPackage] = []
    for rec in report.recommendation_plan.recommendations:
        meta = _CATEGORY_METADATA.get(rec.category, _FALLBACK_METADATA)
        if rec.basis == "insufficient_evidence":
            approval_allowed = False
            blocked_reason = (
                "Insufficient evidence: TRACE blocks approval because no supported "
                "root-cause category or safe evidence reference is established."
            )
        elif is_conflicting:
            approval_allowed = False
            blocked_reason = (
                "Conflicting or ambiguous evidence: resolve contradictions before "
                "approving any operational change."
            )
        elif is_inconclusive:
            approval_allowed = False
            blocked_reason = (
                "Inconclusive diagnosis: request further investigation before approving remediation."
            )
        else:
            approval_allowed = True
            blocked_reason = None

        risk_level = _risk_level_for(rec.category, sev_level, rec.basis)
        uncertainties_list = tuple(
            dict.fromkeys(
                (
                    *(causal.uncertainties[:3] if causal is not None else ()),
                    *(inv.diagnosis.uncertainties[:2]),
                    "Temporal order and rule matches do not prove causation.",
                )
            )
        )

        proposals.append(
            RemediationProposalPackage(
                recommendation_id=rec.recommendation_id,
                title=redact_text(rec.title),
                recommended_action=redact_text(rec.proposed_action),
                why_recommended=redact_text(rec.rationale),
                target_component=target,
                expected_outcome=str(meta["expected_outcome"]),
                basis=rec.basis,
                supporting_evidence_ids=tuple(redact_text(eid) for eid in rec.evidence_ids),
                preconditions=tuple(str(item) for item in meta["preconditions"]),  # type: ignore[union-attr]
                dependencies=dependencies,
                risk_impact=RiskImpactAssessment(
                    risk_level=risk_level,
                    operational_risks=tuple(str(item) for item in meta["operational_risks"]),  # type: ignore[union-attr]
                    expected_impact=str(meta["expected_impact"]),
                    potential_side_effects=tuple(str(item) for item in meta["potential_side_effects"]),  # type: ignore[union-attr]
                    uncertainties_and_assumptions=uncertainties_list,
                ),
                validation_rollback=ValidationRollbackPlan(
                    verification_steps=tuple(str(item) for item in meta["verification_steps"]),  # type: ignore[union-attr]
                    success_indicators=tuple(str(item) for item in meta["success_indicators"]),  # type: ignore[union-attr]
                    failure_indicators=tuple(str(item) for item in meta["failure_indicators"]),  # type: ignore[union-attr]
                    rollback_considerations=tuple(str(item) for item in meta["rollback_considerations"]),  # type: ignore[union-attr]
                    do_not_proceed_conditions=tuple(str(item) for item in meta["do_not_proceed_conditions"]),  # type: ignore[union-attr]
                ),
                approval_allowed=approval_allowed,
                approval_blocked_reason=blocked_reason,
            )
        )

    safe_decisions = tuple(
        item
        for item in decisions
        if item.package_id == pkg_id and item.incident_id == report.incident_id
    )

    created_at = (
        report.collection_timestamp
        if report.collection_timestamp is not None
        else clock()
    )

    try:
        return Level2ApprovalPackage(
            package_id=pkg_id,
            incident_id=report.incident_id,
            investigation_id=report.investigation_id or "UNASSIGNED",
            created_at=created_at,
            data_mode=report.data_mode,
            monitoring_source=redact_text(report.monitoring_source),
            incident_summary=redact_text(inv.diagnosis.summary),
            detection_status=det_status,
            severity_level=sev_level,
            severity_score=sev_score,
            classification_category=inv.classification.category,
            classification_state=inv.classification.state,
            confidence_summary=confidence_summary,
            diagnosis_status=inv.diagnosis.status,
            root_cause_assessment=(
                causal.root_cause.assessment if causal is not None else "inconclusive"
            ),
            root_cause_category=(
                causal.root_cause.category if causal is not None else "unknown"
            ),
            root_cause_summary=(
                redact_text(causal.root_cause.description)
                if causal is not None
                else redact_text(inv.diagnosis.summary)
            ),
            affected_components=affected_components,
            supporting_evidence_ids=tuple(sorted(redact_text(e) for e in supporting_ids)),
            contradictory_evidence_ids=tuple(sorted(redact_text(e) for e in contradictory_ids)),
            evidence_timestamps=tuple(evidence_timestamps),
            causal_relationships=causal_relationships,
            missing_evidence=tuple(dict.fromkeys(redact_text(m) for m in missing_items)),
            limitations=tuple(redact_text(item) for item in limitations),
            proposals=tuple(proposals),
            decisions=safe_decisions,
        )
    except ValidationError:
        raise ApprovalPackageError(
            "Level 2 approval package failed safety validation."
        ) from None


class ApprovalPackageRecorder:
    """Append-only in-memory recorder for Level 2 package decisions (no execution)."""

    def __init__(self, clock: Callable[[], datetime] = _utc_now) -> None:
        self._clock = clock
        self._decisions: list[ApprovalPackageDecision] = []
        self._lock = Lock()

    @property
    def decisions(self) -> tuple[ApprovalPackageDecision, ...]:
        with self._lock:
            return tuple(self._decisions)

    def decisions_for(self, package_id: str) -> tuple[ApprovalPackageDecision, ...]:
        with self._lock:
            return tuple(item for item in self._decisions if item.package_id == package_id)

    def record(
        self,
        *,
        package: Level2ApprovalPackage,
        recommendation_id: str,
        decision: PackageDecisionChoice,
        reviewer_id: str,
        notes: str = "",
    ) -> ApprovalPackageDecision:
        if not isinstance(package, Level2ApprovalPackage):
            raise ApprovalPackageError("a validated Level2ApprovalPackage is required")
        proposal = next(
            (p for p in package.proposals if p.recommendation_id == recommendation_id),
            None,
        )
        if proposal is None:
            raise ApprovalPackageError("proposal is not present in this approval package")
        if decision == "approved" and not proposal.approval_allowed:
            raise ApprovalPackageError(
                proposal.approval_blocked_reason
                or "approval is blocked by package safety policy"
            )
        if decision == "rejected" and not (isinstance(notes, str) and notes.strip()):
            raise ApprovalPackageError("a rejection reason is required when rejecting")
        if isinstance(notes, str) and notes.strip() and redact_text(notes.strip()) != notes.strip():
            raise ApprovalPackageError("notes must not contain secret-like values")
        if isinstance(reviewer_id, str) and redact_text(reviewer_id.strip()) != reviewer_id.strip():
            raise ApprovalPackageError("reviewer_id must not contain secret-like values")

        with self._lock:
            if len(self._decisions) >= MAX_PACKAGE_DECISIONS:
                raise ApprovalPackageError("package decision limit reached")
            decision_id = f"PKG-DEC-{len(self._decisions) + 1:06d}"
            try:
                record = ApprovalPackageDecision.model_validate(
                    {
                        "decision_id": decision_id,
                        "package_id": package.package_id,
                        "incident_id": package.incident_id,
                        "recommendation_id": recommendation_id,
                        "decision": decision,
                        "reviewer_id": reviewer_id,
                        "decided_at": self._clock(),
                        "notes": notes,
                    }
                )
            except ValidationError:
                raise ApprovalPackageError(
                    "decision input is invalid; no decision was recorded"
                ) from None
            self._decisions.append(record)
            return record


def render_approval_package_markdown(package: Level2ApprovalPackage) -> str:
    """Render a clean, human-readable Markdown brief for the approval package."""
    lines = [
        f"# TRACE Level 2 Approval Package — {package.package_id}",
        "",
        "> **Read-Only Notice:** Approval records a human decision only. TRACE never executes remediation.",
        "",
        "## A. Incident Information",
        f"- **Package ID:** `{package.package_id}`",
        f"- **Incident ID:** `{package.incident_id}`",
        f"- **Investigation ID:** `{package.investigation_id}`",
        f"- **Created At:** `{package.created_at.isoformat()}`",
        f"- **Data Mode:** `{package.data_mode}`",
        f"- **Source:** `{package.monitoring_source}`",
        f"- **Detection Status:** `{package.detection_status}`",
        f"- **Severity:** `{package.severity_level}`"
        + (f" (heuristic {package.severity_score:.0f}/100)" if package.severity_score is not None else ""),
        f"- **Summary:** {package.incident_summary}",
        "",
        "## B. Diagnosis & Evidence",
        f"- **Diagnosis Status:** `{package.diagnosis_status}`",
        f"- **Root-Cause Category:** `{package.root_cause_category}` ({package.root_cause_assessment})",
        f"- **Root-Cause Summary:** {package.root_cause_summary}",
    ]
    if package.confidence_summary:
        lines.append("- **Confidence (uncalibrated heuristics):** " + "; ".join(
            f"{k}: {v}" for k, v in package.confidence_summary.items()
        ))
    lines.append(
        "- **Affected Components:** "
        + (", ".join(package.affected_components) if package.affected_components else "None reported")
    )
    lines.append(
        "- **Supporting Evidence IDs:** "
        + (", ".join(f"`{e}`" for e in package.supporting_evidence_ids) or "None")
    )
    lines.append(
        "- **Contradictory Evidence IDs:** "
        + (", ".join(f"`{e}`" for e in package.contradictory_evidence_ids) or "None")
    )
    if package.causal_relationships:
        lines.append("- **Causal Relationships:**")
        for rel in package.causal_relationships:
            lines.append(f"  - {rel}")
    if package.missing_evidence:
        lines.append("- **Missing Evidence:**")
        for gap in package.missing_evidence:
            lines.append(f"  - {gap}")
    if package.limitations:
        lines.append("- **Limitations:**")
        for lim in package.limitations:
            lines.append(f"  - {lim}")

    lines.extend(["", "## C–E. Remediation Proposals, Risk, Validation & Rollback"])
    if not package.proposals:
        lines.append("_No remediation proposal is generated for this investigation._")
    for idx, prop in enumerate(package.proposals, start=1):
        gate = "APPROVAL ELIGIBLE" if prop.approval_allowed else f"APPROVAL BLOCKED — {prop.approval_blocked_reason}"
        lines.extend(
            [
                "",
                f"### Proposal {idx}: {prop.title}",
                f"- **Recommendation ID:** `{prop.recommendation_id}`",
                f"- **Target Component:** `{prop.target_component}`",
                f"- **Safety Gate:** **{gate}**",
                f"- **Recommended Action:** {prop.recommended_action}",
                f"- **Why Recommended:** {prop.why_recommended}",
                f"- **Expected Outcome:** {prop.expected_outcome}",
                f"- **Supporting Evidence:** "
                + (", ".join(f"`{e}`" for e in prop.supporting_evidence_ids) or "None"),
                "- **Preconditions:** " + "; ".join(prop.preconditions),
                "- **Dependencies:** " + ("; ".join(prop.dependencies) if prop.dependencies else "None recorded"),
                f"- **Risk Level:** `{prop.risk_impact.risk_level.upper()}`",
                "- **Operational Risks:** " + "; ".join(prop.risk_impact.operational_risks),
                f"- **Expected Impact:** {prop.risk_impact.expected_impact}",
                "- **Potential Side Effects:** " + "; ".join(prop.risk_impact.potential_side_effects),
                "- **Uncertainties & Assumptions:** " + "; ".join(prop.risk_impact.uncertainties_and_assumptions),
                "- **Verification Steps:** " + "; ".join(prop.validation_rollback.verification_steps),
                "- **Success Indicators:** " + "; ".join(prop.validation_rollback.success_indicators),
                "- **Failure Indicators:** " + "; ".join(prop.validation_rollback.failure_indicators),
                "- **Rollback Considerations:** " + "; ".join(prop.validation_rollback.rollback_considerations),
                "- **Do-Not-Proceed Conditions:** " + "; ".join(prop.validation_rollback.do_not_proceed_conditions),
            ]
        )

    lines.extend(["", "## F. Human Decisions"])
    if not package.decisions:
        lines.append("_No human decisions recorded yet in this session._")
    else:
        for dec in package.decisions:
            lines.append(
                f"- **{dec.decision_id}** · `{dec.decision}` by `{dec.reviewer_id}` "
                f"at `{dec.decided_at.isoformat()}` for `{dec.recommendation_id}`"
                + (f" — Notes: {dec.notes}" if dec.notes else "")
            )
    lines.append("")
    return "\n".join(lines)


def render_investigation_report_markdown(
    report: InvestigationReport,
    package: Level2ApprovalPackage | None = None,
) -> str:
    """Render a concise human-readable full investigation report (Level 1 + Level 2)."""
    inv = report.investigation
    lines = [
        f"# TRACE Investigation Report — {report.incident_id}",
        "",
        f"- **Report Version:** `{report.report_version}` ({report.validation_status})",
        f"- **Investigation ID:** `{report.investigation_id}`",
        f"- **Data Mode:** `{report.data_mode}`",
        f"- **Source:** `{report.monitoring_source}`",
        f"- **Collection Timestamp:** `{report.collection_timestamp.isoformat() if report.collection_timestamp else 'N/A (synthetic bundle)'}`",
        "",
        "## Detection & Diagnosis",
        f"- **Detection:** `{inv.detection.status if inv.detection else 'unknown'}`",
        f"- **Classification:** `{inv.classification.category}` ({inv.classification.state})",
        f"- **Severity:** `{inv.severity.level if inv.severity else 'UNASSESSED'}`",
        f"- **Diagnosis Status:** `{inv.diagnosis.status}`",
        f"- **Summary:** {inv.diagnosis.summary}",
        "",
        "## Stop Criteria",
        f"- **Stop Reason:** `{inv.investigation_plan.stop_reason if inv.investigation_plan else 'N/A'}`",
        f"- **Detail:** {inv.investigation_plan.stop_detail if inv.investigation_plan else 'N/A'}",
        "",
    ]
    if package is not None:
        lines.append(render_approval_package_markdown(package))
    return "\n".join(lines)
