"""Quality-aware triage and deterministic analyst guidance."""
from __future__ import annotations

from dataclasses import dataclass

from nexusai.intelligence.correlation import RiskAssessment, RiskInput, assess_risk
from nexusai.intelligence.evidence_quality import (
    EvidenceQualityAssessment, EvidenceQualityInput, assess_evidence_quality,
)


@dataclass(frozen=True, slots=True)
class TriageAssessment:
    risk: RiskAssessment
    evidence_quality: EvidenceQualityAssessment
    queue: str
    rationale: tuple[str, ...]
    analyst_summary: str
    recommended_actions: tuple[str, ...]
    methodology: str = "nexusai-quality-aware-triage-v2"


def assess_quality_aware_triage(
    risk: RiskInput, evidence: EvidenceQualityInput
) -> TriageAssessment:
    """Prioritize and explain observations without automating security actions."""
    risk_result = assess_risk(risk)
    evidence_result = assess_evidence_quality(evidence)
    reasons = (
        f"risk_score:{risk_result.score}",
        f"risk_band:{risk_result.band}",
        f"evidence_quality_score:{evidence_result.score}",
        f"evidence_quality_band:{evidence_result.band}",
    )

    if risk_result.score >= 60 and evidence_result.score < 60:
        queue = "urgent_validation"
        summary = (
            "Potentially high-impact issue with incomplete supporting evidence; "
            "validate the affected asset and observation before making remediation decisions."
        )
        actions = (
            "Confirm the affected asset and reproduce or independently validate the observation.",
            "Preserve source output, timestamps, integrity digests and collection context.",
            "Review exposure and business impact with the asset owner; do not treat this score as proof of exploitability.",
        )
        rationale = reasons + (
            "High priority with incomplete evidence: validate urgently before remediation decisions.",
        )
    elif risk_result.score >= 60:
        queue = "remediation_review"
        summary = (
            "High-priority observation with comparatively strong evidence; "
            "route to an authorized human for remediation review."
        )
        actions = (
            "Confirm scope and operational impact with the asset owner.",
            "Prepare a least-disruptive remediation plan and obtain required approval.",
            "Validate the fix with a controlled retest and retain before/after evidence.",
        )
        rationale = reasons + (
            "High priority and good evidence: eligible for human remediation review.",
        )
    elif evidence_result.score < 35:
        queue = "evidence_enrichment"
        summary = (
            "Evidence is currently too weak for a confident conclusion; "
            "enrich provenance before escalating or closing the observation."
        )
        actions = (
            "Collect source identity, collection time and the original artifact reference.",
            "Verify asset identity and preserve an integrity digest.",
            "Seek independent corroboration where practical.",
        )
        rationale = reasons + (
            "Evidence is weak; enrich provenance before drawing strong conclusions.",
        )
    else:
        queue = "standard_review"
        summary = (
            "Continue normal analyst review; risk and evidence quality are separate "
            "dimensions and this result is not an exploitability determination."
        )
        actions = (
            "Review the observation against asset context and existing controls.",
            "Confirm whether the issue is reproducible and in scope.",
            "Record the review outcome and supporting evidence.",
        )
        rationale = reasons + (
            "Continue normal analyst review; risk and evidence remain separate dimensions.",
        )

    return TriageAssessment(
        risk_result, evidence_result, queue, rationale, summary, actions
    )
