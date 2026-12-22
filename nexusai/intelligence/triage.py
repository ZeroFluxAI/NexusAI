"""Quality-aware triage that keeps risk and evidence strength separate."""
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
    methodology: str = "nexusai-quality-aware-triage-v1"


def assess_quality_aware_triage(
    risk: RiskInput, evidence: EvidenceQualityInput
) -> TriageAssessment:
    """Route findings by risk and evidence quality without blending the scores."""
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
        rationale = reasons + ("High priority with incomplete evidence: validate urgently before remediation decisions.",)
    elif risk_result.score >= 60:
        queue = "remediation_review"
        rationale = reasons + ("High priority and good evidence: eligible for human remediation review.",)
    elif evidence_result.score < 35:
        queue = "evidence_enrichment"
        rationale = reasons + ("Evidence is weak; enrich provenance before drawing strong conclusions.",)
    else:
        queue = "standard_review"
        rationale = reasons + ("Continue normal analyst review; risk and evidence remain separate dimensions.",)
    return TriageAssessment(risk_result, evidence_result, queue, rationale)
