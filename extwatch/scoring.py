"""Deterministic risk scoring engine for extension versions and updates.

Computes a transparent, reproducible risk score from 0 to 100 built entirely
from evidence items, diffs, and compound threat signals.

Compound Threat Weighting:
An extension transfer / publisher change followed by new permissions or new
network destinations is weighted significantly higher (+45 points) than either
event in isolation, reflecting real-world extension hijacking scenarios.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional, TYPE_CHECKING

from .diff import ManifestDiff, PackageDiff
from .static_analysis import CodeAnalysisDiff, CodeAnalysisResult, Evidence

if TYPE_CHECKING:
    from .advanced_analysis import AdvancedAnalysisResult


@dataclass(frozen=True)
class ScoreContribution:
    """An individual contributor to the final risk score."""

    rule_name: str
    category: str
    points: int
    description: str
    evidence_ids: list[str] = field(default_factory=list)


@dataclass
class RiskScore:
    """The complete, explainable risk score calculation."""

    score: int  # 0 to 100
    risk_level: str  # "LOW", "MEDIUM", "HIGH", "CRITICAL"
    breakdown: list[ScoreContribution] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)
    is_alert: bool = False
    summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "risk_level": self.risk_level,
            "is_alert": self.is_alert,
            "summary": self.summary,
            "breakdown": [
                {
                    "rule_name": c.rule_name,
                    "category": c.category,
                    "points": c.points,
                    "description": c.description,
                    "evidence_ids": c.evidence_ids,
                }
                for c in self.breakdown
            ],
            "evidence": [e.to_dict() for e in self.evidence],
        }


# --------------------------------------------------------------------------- #
# Scoring Engine
# --------------------------------------------------------------------------- #


def calculate_risk_score(
    manifest_diff: Optional[ManifestDiff] = None,
    code_diff: Optional[CodeAnalysisDiff] = None,
    current_code_analysis: Optional[CodeAnalysisResult] = None,
    package_diff: Optional[PackageDiff] = None,
    advanced_analysis: Optional["AdvancedAnalysisResult"] = None,
) -> RiskScore:
    """Compute deterministic risk score (0-100) from diffs and code evidence."""
    breakdown: list[ScoreContribution] = []
    collected_evidence: list[Evidence] = []

    m_diff = manifest_diff or (package_diff.manifest_diff if package_diff else None)

    # 1. Compound Signal: Ownership Change + (Permissions Creep OR New Hosts)
    # This receives the highest single weight
    has_owner_change = m_diff.has_owner_change if m_diff else False
    has_perm_creep = m_diff.has_permission_creep if m_diff else False
    new_hosts = code_diff.new_hosts if code_diff else set()

    if has_owner_change and (has_perm_creep or len(new_hosts) > 0):
        reasons = []
        if has_perm_creep:
            reasons.append("new/escalated permissions")
        if new_hosts:
            reasons.append(f"{len(new_hosts)} new network host(s)")
        desc = (
            f"CRITICAL COMPOUND SIGNAL: Publisher/ownership change combined with {' and '.join(reasons)}. "
            "High indicator of account transfer or extension supply-chain monetization."
        )
        breakdown.append(
            ScoreContribution(
                rule_name="ownership_change_with_expansion",
                category="ownership_transfer",
                points=45,
                description=desc,
                evidence_ids=[m.field_name for m in m_diff.metadata_changes if m.field_name in ("publisher", "author")],
            )
        )
    elif has_owner_change:
        # Ownership change alone (no new permissions, no new hosts)
        breakdown.append(
            ScoreContribution(
                rule_name="ownership_change_isolated",
                category="ownership_transfer",
                points=10,
                description="Publisher or maintainer changed with no immediate permission increase.",
                evidence_ids=[m.field_name for m in m_diff.metadata_changes if m.field_name in ("publisher", "author")],
            )
        )

    # 2. Permission Additions and Escalations
    if m_diff and m_diff.permission_changes:
        high_risk_perms = [
            c for c in m_diff.permission_changes
            if c.change_type in ("added", "escalated") and c.risk == "high"
        ]
        med_risk_perms = [
            c for c in m_diff.permission_changes
            if c.change_type in ("added", "escalated") and c.risk == "medium"
        ]
        low_risk_perms = [
            c for c in m_diff.permission_changes
            if c.change_type in ("added", "escalated") and c.risk == "low"
        ]

        if high_risk_perms:
            points = min(40, len(high_risk_perms) * 20)
            items = ", ".join(c.subject for c in high_risk_perms)
            breakdown.append(
                ScoreContribution(
                    rule_name="high_risk_permissions_added",
                    category="permission_creep",
                    points=points,
                    description=f"{len(high_risk_perms)} high-risk permission(s) added/escalated: {items}",
                    evidence_ids=[c.subject for c in high_risk_perms],
                )
            )

        # High-impact escalation: host scope broadened to all websites
        all_sites_esc = [
            c for c in m_diff.permission_changes
            if c.change_type == "escalated" and c.new_status == "all-sites"
        ]
        if all_sites_esc:
            breakdown.append(
                ScoreContribution(
                    rule_name="host_scope_broadened_to_all_urls",
                    category="permission_creep",
                    points=35,
                    description="Host permissions escalated to access all websites (<all_urls> / wildcard).",
                    evidence_ids=[c.subject for c in all_sites_esc],
                )
            )

        if med_risk_perms:
            points = min(24, len(med_risk_perms) * 8)
            items = ", ".join(c.subject for c in med_risk_perms)
            breakdown.append(
                ScoreContribution(
                    rule_name="medium_risk_permissions_added",
                    category="permission_creep",
                    points=points,
                    description=f"{len(med_risk_perms)} medium-risk permission(s) added: {items}",
                    evidence_ids=[c.subject for c in med_risk_perms],
                )
            )

        if low_risk_perms:
            points = min(10, len(low_risk_perms) * 2)
            breakdown.append(
                ScoreContribution(
                    rule_name="low_risk_permissions_added",
                    category="permission_creep",
                    points=points,
                    description=f"{len(low_risk_perms)} low-risk permission(s) added.",
                    evidence_ids=[c.subject for c in low_risk_perms],
                )
            )

    # 3. Network Destinations Delta
    if new_hosts:
        host_points = min(24, len(new_hosts) * 8)
        breakdown.append(
            ScoreContribution(
                rule_name="new_network_hosts_referenced",
                category="network_delta",
                points=host_points,
                description=f"{len(new_hosts)} new network destination(s) introduced in code: {', '.join(sorted(new_hosts)[:4])}",
                evidence_ids=sorted(new_hosts),
            )
        )

    # 4. Static Code Findings
    findings_to_score = []
    if code_diff and code_diff.new_findings:
        findings_to_score = code_diff.new_findings
    elif current_code_analysis and current_code_analysis.findings:
        findings_to_score = current_code_analysis.findings

    collected_evidence.extend(findings_to_score)

    high_sev_code = [f for f in findings_to_score if f.severity == "high"]
    med_sev_code = [f for f in findings_to_score if f.severity == "medium"]

    if high_sev_code:
        points = min(40, len(high_sev_code) * 15)
        rules_seen = sorted({f.rule_name for f in high_sev_code})
        breakdown.append(
            ScoreContribution(
                rule_name="high_severity_code_findings",
                category="code_anomalies",
                points=points,
                description=f"{len(high_sev_code)} high-severity code finding(s) detected: {', '.join(rules_seen)}",
                evidence_ids=[f.id for f in high_sev_code],
            )
        )

    if med_sev_code:
        points = min(20, len(med_sev_code) * 6)
        rules_seen = sorted({f.rule_name for f in med_sev_code})
        breakdown.append(
            ScoreContribution(
                rule_name="medium_severity_code_findings",
                category="code_anomalies",
                points=points,
                description=f"{len(med_sev_code)} medium-severity code finding(s) detected: {', '.join(rules_seen)}",
                evidence_ids=[f.id for f in med_sev_code],
            )
        )

    # Compound Code Signal: Remote script loading AND dynamic code execution
    has_remote_code = any(f.category == "remote_code" for f in findings_to_score)
    has_dynamic_exec = any(f.category == "dynamic_execution" for f in findings_to_score)
    if has_remote_code and has_dynamic_exec:
        rce_ids = [f.id for f in findings_to_score if f.category in ("remote_code", "dynamic_execution")]
        breakdown.append(
            ScoreContribution(
                rule_name="remote_code_execution_pattern",
                category="code_anomalies",
                points=25,
                description="CRITICAL CODE PATTERN: Loading remote scripts combined with dynamic execution (eval/Function).",
                evidence_ids=rce_ids,
            )
        )

    # 5. File & Package Size Anomalies
    if package_diff:
        if package_diff.size_diff and package_diff.size_diff.is_large_change:
            breakdown.append(
                ScoreContribution(
                    rule_name="large_package_size_increase",
                    category="package_integrity",
                    points=8,
                    description=f"Significant package size shift: {package_diff.size_diff.summary}",
                    evidence_ids=["package_size"],
                )
            )

        if package_diff.file_diff and package_diff.file_diff.suspicious_added_files:
            sus_files = package_diff.file_diff.suspicious_added_files
            breakdown.append(
                ScoreContribution(
                    rule_name="suspicious_files_added",
                    category="package_integrity",
                    points=min(30, len(sus_files) * 15),
                    description=f"Suspicious executable/script file(s) added: {', '.join(sus_files)}",
                    evidence_ids=sus_files,
                )
            )

    # 6. Advanced Intelligence Signals (Dataflow Chains, Sleeper/Evasion, Least-Privilege)
    if advanced_analysis:
        if advanced_analysis.dataflow_chains:
            has_cross_or_high = any(
                c.chain_type == "cross_context" or c.confidence == "high"
                for c in advanced_analysis.dataflow_chains
            )
            pts = 25 if has_cross_or_high else 15
            breakdown.append(
                ScoreContribution(
                    rule_name="taint_exfiltration_chain",
                    category="dataflow_taint",
                    points=pts,
                    description=(
                        f"{len(advanced_analysis.dataflow_chains)} Source->Sink dataflow chain(s) detected "
                        f"(including cross-context messaging bridges)."
                        if has_cross_or_high
                        else f"{len(advanced_analysis.dataflow_chains)} intra-file Source->Sink dataflow chain(s) detected."
                    ),
                    evidence_ids=[c.chain_id for c in advanced_analysis.dataflow_chains],
                )
            )

        if advanced_analysis.sleeper_signals:
            high_sleeper = [s for s in advanced_analysis.sleeper_signals if s.severity == "high"]
            pts = 20 if high_sleeper else 12
            cats = sorted({s.category for s in advanced_analysis.sleeper_signals})
            breakdown.append(
                ScoreContribution(
                    rule_name="sleeper_evasion_logic",
                    category="sleeper_evasion",
                    points=pts,
                    description=(
                        f"{len(advanced_analysis.sleeper_signals)} sleeper/anti-analysis signal(s) "
                        f"({', '.join(cats)})."
                    ),
                    evidence_ids=[s.id for s in advanced_analysis.sleeper_signals],
                )
            )

        audit = advanced_analysis.privilege_audit
        if audit and len(audit.unused_declared_permissions) >= 2:
            breakdown.append(
                ScoreContribution(
                    rule_name="over_privileged_staged_permissions",
                    category="least_privilege",
                    points=10,
                    description=(
                        f"{len(audit.unused_declared_permissions)} declared permission(s) unused in code "
                        f"(hygiene {audit.hygiene_score}/100): {', '.join(audit.unused_declared_permissions)}"
                    ),
                    evidence_ids=audit.unused_declared_permissions,
                )
            )

    # Compute total, clamped strictly between 0 and 100
    raw_total = sum(c.points for c in breakdown)
    final_score = min(100, max(0, raw_total))

    # Determine risk level
    if final_score >= 80:
        level = "CRITICAL"
        is_alert = True
    elif final_score >= 55:
        level = "HIGH"
        is_alert = True
    elif final_score >= 25:
        level = "MEDIUM"
        is_alert = False
    else:
        level = "LOW"
        is_alert = False

    summary = _format_score_summary(final_score, level, breakdown)

    return RiskScore(
        score=final_score,
        risk_level=level,
        breakdown=breakdown,
        evidence=collected_evidence,
        is_alert=is_alert,
        summary=summary,
    )


def _format_score_summary(score: int, level: str, breakdown: list[ScoreContribution]) -> str:
    if not breakdown:
        return "Risk Score: 0/100 (LOW) - Clean version, no risk indicators detected."

    top_reasons = [c.rule_name for c in sorted(breakdown, key=lambda x: x.points, reverse=True)[:3]]
    return f"Risk Score: {score}/100 ({level}) - Primary triggers: {', '.join(top_reasons)}."
