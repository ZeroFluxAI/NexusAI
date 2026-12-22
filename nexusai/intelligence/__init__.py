"""Advanced security intelligence primitives."""

from nexusai.intelligence.approvals import ApprovalEvent, ApprovalRecord, ApprovalStatus
from nexusai.intelligence.api_clients import DefectDojoReadOnlyClient, FaradayReadOnlyClient
from nexusai.intelligence.attack_paths import AttackPathCandidate, analyze_evidence_backed_attack_paths
from nexusai.intelligence.bloodhound import parse_bloodhound_opengraph_json
from nexusai.intelligence.correlation import (
    CorrelationGroup,
    RiskAssessment,
    RiskInput,
    SecurityObservation,
    SignalConfidence,
    SignalSeverity,
    assess_risk,
    correlate_observations,
)
from nexusai.intelligence.evidence_quality import (
    EvidenceQualityAssessment,
    EvidenceQualityInput,
    assess_evidence_quality,
)
from nexusai.intelligence.defectdojo import parse_defectdojo_findings_json
from nexusai.intelligence.faraday import parse_faraday_vulnerabilities_json
from nexusai.intelligence.domain_signals import (
    DomainSignal,
    SecurityDomain,
    SignalKind,
    correlate_domain_signals,
    observation_from_signal,
    relationship_from_signal,
    validate_domain_signal_batch,
)
from nexusai.intelligence.falco import parse_falco_json_record, parse_falco_jsonl
from nexusai.intelligence.identity_providers import (
    parse_aws_cloudtrail_json, parse_entra_directory_audit_json, parse_entra_signin_csv, parse_okta_system_log_jsonl,
    parse_windows_security_event_xml,
)
from nexusai.intelligence.identity import (
    AssetIdentityClaim,
    AssetIdentityResolution,
    resolve_asset_identities,
)
from nexusai.intelligence.kube_bench import parse_kube_bench_json
from nexusai.intelligence.kubescape import parse_kubescape_json
from nexusai.intelligence.lifecycle import (
    FindingLifecycleEvent,
    FindingLifecycleSnapshot,
    FindingStatus,
    finding_fingerprint,
    replay_finding_lifecycle,
)
from nexusai.intelligence.network_telemetry import (
    iter_jsonl_records,
    parse_suricata_eve_jsonl,
    parse_suricata_eve_record,
    parse_zeek_conn_jsonl,
    parse_zeek_conn_record,
)
from nexusai.intelligence.prowler import parse_prowler_ocsf_json
from nexusai.intelligence.risk_calibration import (
    RiskBenchmarkCase,
    RiskCalibrationReport,
    RiskThresholdCalibration,
    calibrate_risk_thresholds,
    evaluate_risk_calibration,
    evaluate_risk_calibration_json,
    parse_risk_benchmark_json,
    score_to_band_index,
)
from nexusai.intelligence.triage import TriageAssessment, assess_quality_aware_triage
from nexusai.intelligence.relationships import (
    AssetRelationship,
    RelationshipPath,
    enumerate_explicit_paths,
)
from nexusai.intelligence.sharphound import parse_sharphound_json, parse_sharphound_zip
from nexusai.intelligence.scoutsuite import parse_scoutsuite_report
from nexusai.intelligence.store import FindingRecord, SQLiteFindingStore
from nexusai.intelligence.tetragon import parse_tetragon_event, parse_tetragon_jsonl
from nexusai.intelligence.threat_dragon import ThreatDragonThreat, parse_threat_dragon_json
from nexusai.intelligence.tshark import parse_tshark_fields_tsv

__all__ = [
    "ApprovalEvent",
    "ApprovalRecord",
    "ApprovalStatus",
    "AssetIdentityClaim",
    "AttackPathCandidate",
    "AssetIdentityResolution",
    "AssetRelationship",
    "CorrelationGroup",
    "DefectDojoReadOnlyClient",
    "DomainSignal",
    "FaradayReadOnlyClient",
    "EvidenceQualityAssessment",
    "EvidenceQualityInput",
    "FindingLifecycleEvent",
    "FindingLifecycleSnapshot",
    "FindingRecord",
    "FindingStatus",
    "RelationshipPath",
    "RiskAssessment",
    "RiskBenchmarkCase",
    "RiskCalibrationReport",
    "RiskThresholdCalibration",
    "RiskInput",
    "SecurityDomain",
    "SecurityObservation",
    "SignalConfidence",
    "SignalKind",
    "SignalSeverity",
    "SQLiteFindingStore",
    "ThreatDragonThreat",
    "TriageAssessment",
    "assess_evidence_quality",
    "assess_quality_aware_triage",
    "calibrate_risk_thresholds",
    "analyze_evidence_backed_attack_paths",
    "parse_bloodhound_opengraph_json",
    "parse_aws_cloudtrail_json",
    "parse_entra_directory_audit_json",
    "parse_entra_signin_csv",
    "parse_okta_system_log_jsonl",
    "parse_windows_security_event_xml",
    "parse_defectdojo_findings_json",
    "parse_faraday_vulnerabilities_json",
    "assess_risk",
    "correlate_domain_signals",
    "correlate_observations",
    "enumerate_explicit_paths",
    "evaluate_risk_calibration",
    "evaluate_risk_calibration_json",
    "parse_risk_benchmark_json",
    "finding_fingerprint",
    "parse_falco_json_record",
    "parse_falco_jsonl",
    "iter_jsonl_records",
    "parse_kube_bench_json",
    "parse_kubescape_json",
    "parse_prowler_ocsf_json",
    "parse_scoutsuite_report",
    "parse_sharphound_json",
    "parse_sharphound_zip",
    "parse_threat_dragon_json",
    "parse_tetragon_event",
    "parse_tetragon_jsonl",
    "parse_tshark_fields_tsv",
    "parse_suricata_eve_jsonl",
    "parse_suricata_eve_record",
    "parse_zeek_conn_jsonl",
    "parse_zeek_conn_record",
    "observation_from_signal",
    "relationship_from_signal",
    "replay_finding_lifecycle",
    "resolve_asset_identities",
    "score_to_band_index",
    "validate_domain_signal_batch",
]
