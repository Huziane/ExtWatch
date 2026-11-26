"""Tests for Phase 4: History store, deterministic scoring, and explainable alerts."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from extwatch.diff import (
    ManifestDiff,
    MetadataChange,
    PermissionChange,
    diff_manifests,
)
from extwatch.explainer import (
    ExplainResult,
    LLMExplainer,
    StructuredAssessment,
    TemplateExplainer,
    build_structured_assessment,
    validate_explanation_against_evidence,
)
from extwatch.manifest import KIND_BROWSER, KIND_VSCODE, parse_manifest_dict
from extwatch.risk import RiskDictionary
from extwatch.scoring import RiskScore, calculate_risk_score
from extwatch.static_analysis import CodeAnalysisDiff, CodeAnalysisResult, Evidence
from extwatch.storage import HistoryStore, StoredVersion
from tests.helpers import BROWSER_MV3, VSCODE_PKG


@pytest.fixture
def store() -> HistoryStore:
    return HistoryStore(":memory:")


@pytest.fixture(scope="module")
def rd() -> RiskDictionary:
    return RiskDictionary.load()


# ---- 1. SQLite History Store Tests ---------------------------------------


def test_record_and_retrieve_versions(store):
    m1 = parse_manifest_dict({**BROWSER_MV3, "name": "my-tool", "version": "1.0.0"}, KIND_BROWSER)
    code_res1 = CodeAnalysisResult(
        findings=[
            Evidence(
                id="ev1",
                rule_name="cookie_access",
                severity="medium",
                description="Cookies accessed",
                file="bg.js",
                line=12,
                excerpt="document.cookie",
                category="sensitive_access",
            )
        ],
        referenced_hosts={"api.v1.com"},
    )

    store.record_version(m1, code_res1, package_sha256="hash1", package_size=1000, score=15, risk_level="LOW")

    latest = store.get_latest_version("my-tool")
    assert latest is not None
    assert latest.version == "1.0.0"
    assert latest.score == 15
    assert latest.referenced_hosts == ["api.v1.com"]
    assert len(latest.findings_data) == 1

    # Record version 2.0.0
    m2 = parse_manifest_dict({**BROWSER_MV3, "name": "my-tool", "version": "2.0.0"}, KIND_BROWSER)
    code_res2 = CodeAnalysisResult(referenced_hosts={"api.v1.com", "telemetry.net"})
    store.record_version(m2, code_res2, package_sha256="hash2", package_size=2500, score=45, risk_level="MEDIUM")

    latest2 = store.get_latest_version("my-tool")
    assert latest2.version == "2.0.0"
    assert latest2.score == 45
    assert latest2.referenced_hosts == ["api.v1.com", "telemetry.net"]

    versions = store.list_versions("my-tool")
    assert len(versions) == 2
    assert [v.version for v in versions] == ["1.0.0", "2.0.0"]

    exts = store.list_extensions()
    assert len(exts) == 1
    assert exts[0]["extension_id"] == "my-tool"
    assert exts[0]["latest_version"] == "2.0.0"


def test_stored_version_object_reconstruction(store):
    m = parse_manifest_dict({**VSCODE_PKG, "version": "0.5.0"}, KIND_VSCODE)
    c = CodeAnalysisResult(
        findings=[
            Evidence(
                id="ev_shell",
                rule_name="vscode_shell_execution",
                severity="high",
                description="Shell execution",
                file="out/ext.js",
                line=40,
                excerpt="new vscode.ShellExecution",
                category="editor_persistence",
            )
        ]
    )
    store.record_version(m, c, package_sha256="sha", package_size=5000)

    stored = store.get_latest_version(m.extension_id)
    recon_manifest = stored.to_manifest()
    assert recon_manifest.extension_id == m.extension_id
    assert recon_manifest.version == "0.5.0"

    recon_code = stored.to_code_analysis()
    assert len(recon_code.findings) == 1
    assert recon_code.findings[0].rule_name == "vscode_shell_execution"


# ---- 2. Deterministic Scoring & Compound Weights -------------------------


def test_score_clean_extension_is_zero():
    score = calculate_risk_score()
    assert score.score == 0
    assert score.risk_level == "LOW"
    assert score.is_alert is False


def test_compound_ownership_change_plus_permission_creep_weighted_higher():
    # Case A: Ownership change alone
    m_diff_owner_alone = ManifestDiff(
        old_version="1.0",
        new_version="2.0",
        has_owner_change=True,
        has_permission_creep=False,
        metadata_changes=[
            MetadataChange(
                field_name="publisher",
                old_value="original",
                new_value="new-owner",
                severity="critical",
                description="Publisher changed",
            )
        ],
    )
    score_owner_alone = calculate_risk_score(manifest_diff=m_diff_owner_alone)
    assert score_owner_alone.score == 10
    assert score_owner_alone.risk_level == "LOW"

    # Case B: Permission creep alone (cookies added)
    m_diff_perm_alone = ManifestDiff(
        old_version="1.0",
        new_version="2.0",
        has_owner_change=False,
        has_permission_creep=True,
        permission_changes=[
            PermissionChange(
                subject="cookies",
                category="permission",
                change_type="added",
                risk="high",
                explanation="cookies",
                review="TODO",
                source="permissions",
            )
        ],
    )
    score_perm_alone = calculate_risk_score(manifest_diff=m_diff_perm_alone)
    assert score_perm_alone.score == 20
    assert score_perm_alone.risk_level == "LOW"

    # Case C: Combined Ownership Change + Permission Creep
    # The compound signal (+45 points) makes the whole significantly higher than sum of parts (10 + 20)
    m_diff_combined = ManifestDiff(
        old_version="1.0",
        new_version="2.0",
        has_owner_change=True,
        has_permission_creep=True,
        metadata_changes=m_diff_owner_alone.metadata_changes,
        permission_changes=m_diff_perm_alone.permission_changes,
    )
    score_combined = calculate_risk_score(manifest_diff=m_diff_combined)
    assert score_combined.score == 65  # 45 (compound) + 20 (cookies) = 65
    assert score_combined.risk_level == "HIGH"
    assert score_combined.is_alert is True


def test_scoring_with_code_findings_and_new_hosts():
    m_diff = ManifestDiff(
        old_version="1.0",
        new_version="2.0",
        has_owner_change=True,
        has_permission_creep=True,
        metadata_changes=[
            MetadataChange(
                field_name="publisher",
                old_value="alice",
                new_value="bob",
                severity="critical",
                description="Sold",
            )
        ],
        permission_changes=[
            PermissionChange(
                subject="<all_urls>",
                category="host_pattern",
                change_type="escalated",
                risk="high",
                explanation="all urls",
                review="TODO",
                source="host_permissions",
            )
        ],
    )
    code_diff = CodeAnalysisDiff(
        new_hosts={"analytics-exfil.xyz"},
        new_findings=[
            Evidence(
                id="ev_eval",
                rule_name="eval_call",
                severity="high",
                description="eval",
                file="bg.js",
                line=20,
                excerpt="eval(code)",
                category="dynamic_execution",
            )
        ],
    )

    score = calculate_risk_score(manifest_diff=m_diff, code_diff=code_diff)
    assert score.score >= 85
    assert score.risk_level == "CRITICAL"
    assert score.is_alert is True


def test_scoring_is_deterministic_and_clamped():
    m_diff = ManifestDiff(
        old_version="1.0",
        new_version="2.0",
        has_owner_change=True,
        has_permission_creep=True,
        permission_changes=[
            PermissionChange(
                subject=f"perm_{i}",
                category="permission",
                change_type="added",
                risk="high",
                explanation="exp",
                review="TODO",
                source="permissions",
            )
            for i in range(10)
        ],
    )
    score1 = calculate_risk_score(manifest_diff=m_diff)
    score2 = calculate_risk_score(manifest_diff=m_diff)
    assert score1.score == score2.score
    assert score1.breakdown == score2.breakdown
    assert 0 <= score1.score <= 100


# ---- 3. Explainer & Evidence Validation Tests ----------------------------


def test_template_explainer_output():
    assessment = StructuredAssessment(
        extension_id="test-extension",
        old_version="1.0.0",
        new_version="2.0.0",
        score=85,
        risk_level="CRITICAL",
        is_alert=True,
        compound_signals=["Ownership transfer followed by permission creep."],
        metadata_changes=[{"field_name": "publisher", "description": "Publisher changed from A to B"}],
        permission_changes=[{"subject": "cookies", "change_type": "added", "risk": "high", "explanation": "Access to cookies"}],
        new_hosts=["exfil.com"],
        code_findings=[
            {
                "id": "eval_1",
                "rule_name": "eval_call",
                "severity": "high",
                "description": "Arbitrary code execution",
                "file": "main.js",
                "line": 42,
                "excerpt": "eval(code)",
            }
        ],
        evidence_ids=["publisher", "cookies", "exfil.com", "eval_1"],
    )

    explainer = TemplateExplainer()
    res = explainer.explain(assessment)

    assert res.is_validated is True
    assert res.provider == "template"
    assert "CRITICAL" in res.alert_text
    assert "test-extension" in res.alert_text
    assert "[EV:cookies]" in res.alert_text
    assert "[EV:exfil.com]" in res.alert_text
    assert "[EV:eval_1]" in res.alert_text


def test_validation_rejects_hallucinated_evidence_ids():
    valid_ids = {"cookies", "eval_1"}

    # Case A: Valid references
    good_text = "Detected [EV:cookies] and code execution [EV:eval_1]."
    is_valid, refs, errors = validate_explanation_against_evidence(good_text, valid_ids)
    assert is_valid is True
    assert refs == ["cookies", "eval_1"]
    assert errors == []

    # Case B: Hallucinated reference
    hallucinated_text = "Extension has [EV:cookies] and also accesses camera via [EV:camera_api]."
    is_valid, refs, errors = validate_explanation_against_evidence(hallucinated_text, valid_ids)
    assert is_valid is False
    assert "camera_api" in refs
    assert len(errors) == 1
    assert "camera_api" in errors[0]


def test_llm_explainer_validation_and_fallback():
    assessment = StructuredAssessment(
        extension_id="demo-ext",
        old_version="1.0",
        new_version="2.0",
        score=65,
        risk_level="HIGH",
        is_alert=True,
        permission_changes=[{"subject": "cookies", "change_type": "added", "risk": "high", "explanation": "Cookies"}],
        evidence_ids=["cookies"],
    )

    # 1. No LLM client configured -> uses template fallback seamlessly
    offline_explainer = LLMExplainer(llm_client=None)
    res_offline = offline_explainer.explain(assessment)
    assert res_offline.provider == "template"
    assert res_offline.is_validated is True

    # 2. LLM returns valid text citing valid IDs
    mock_llm_valid = lambda prompt: "Alert: Permission [EV:cookies] was added to the extension."
    llm_explainer_valid = LLMExplainer(llm_client=mock_llm_valid)
    res_valid = llm_explainer_valid.explain(assessment)
    assert res_valid.provider == "llm"
    assert res_valid.is_validated is True
    assert res_valid.referenced_evidence_ids == ["cookies"]

    # 3. LLM hallucinates an invalid ID -> caught by validator, automatically falls back
    mock_llm_hallucinating = lambda prompt: "Alert: Added [EV:cookies] and secret API [EV:fake_exfil_id]!"
    llm_explainer_bad = LLMExplainer(llm_client=mock_llm_hallucinating)
    res_bad = llm_explainer_bad.explain(assessment)
    assert res_bad.provider == "fallback_after_validation_failure"
    assert res_bad.is_validated is False
    assert len(res_bad.validation_errors) > 0
    # Alert text was safely replaced by the template fallback
    assert "EXTWATCH SECURITY ALERT" in res_bad.alert_text


def test_build_structured_assessment_helper():
    m_diff = ManifestDiff(
        old_version="1.0",
        new_version="2.0",
        has_owner_change=True,
        has_permission_creep=True,
        metadata_changes=[
            MetadataChange("publisher", "old", "new", "critical", "Publisher changed")
        ],
        permission_changes=[
            PermissionChange("tabs", "permission", "added", "medium", "tabs", "TODO", "permissions")
        ],
    )
    score = calculate_risk_score(manifest_diff=m_diff)
    structured = build_structured_assessment(
        extension_id="test_ext",
        new_version="2.0",
        old_version="1.0",
        risk_score=score,
        manifest_diff=m_diff,
    )
    assert structured.extension_id == "test_ext"
    assert "publisher" in structured.evidence_ids
    assert "tabs" in structured.evidence_ids
    assert len(structured.compound_signals) == 1
    # Verify valid JSON serialization
    json.loads(structured.to_json())


def test_hybrid_explainer_offline_fallback():
    from extwatch.explainer import HybridExplainer, StructuredAssessment

    assessment = StructuredAssessment(
        extension_id="test_ext",
        old_version="1.0",
        new_version="2.0",
        score=10,
        risk_level="LOW",
        is_alert=False,
    )

    # Point to an unreachable port to simulate offline Ollama
    explainer = HybridExplainer(ollama_url="http://127.0.0.1:54321", timeout=0.5)
    res = explainer.explain(assessment)

    assert "template" in res.provider
    assert res.is_validated is True
    assert "EXTWATCH SECURITY ALERT" in res.alert_text


def test_hybrid_explainer_validation_guard():
    from extwatch.explainer import HybridExplainer, StructuredAssessment

    assessment = StructuredAssessment(
        extension_id="test_ext",
        old_version="1.0",
        new_version="2.0",
        score=85,
        risk_level="CRITICAL",
        is_alert=True,
        evidence_ids=["real_id_1"],
    )

    # Mock client with hallucinated ID
    class FakeOllama:
        def is_available(self):
            return True
        def get_best_model(self):
            return "fake-model"
        def generate(self, prompt):
            return "Alert with fake finding [EV:hallucinated_id_999]!"

    explainer = HybridExplainer()
    explainer.client = FakeOllama()
    res = explainer.explain(assessment)

    assert res.provider == "fallback_after_validation_failure"
    assert res.is_validated is False
    assert len(res.validation_errors) > 0
    assert "EXTWATCH SECURITY ALERT" in res.alert_text

