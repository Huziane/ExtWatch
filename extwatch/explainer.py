"""Explainable alert generator with strict evidence validation.

Translates structured evidence and risk scores into clear, plain-language
security alerts for small engineering teams.

Features:
1. ExplainerInterface: standard interface for all explanation providers.
2. TemplateExplainer (Default): offline, deterministic, zero-dependency fallback
   requiring no LLM and no API key.
3. LLMExplainer: optional adapter that provides ONLY structured JSON to an LLM,
   validates the response strictly against known evidence IDs, and automatically
   falls back to the template if validation fails or no API is configured.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Optional, Protocol

from .diff import ManifestDiff, PackageDiff
from .scoring import RiskScore
from .static_analysis import CodeAnalysisDiff


@dataclass(frozen=True)
class StructuredAssessment:
    """The complete, sanitized evidence payload supplied to an explainer."""

    extension_id: str
    old_version: Optional[str]
    new_version: str
    score: int
    risk_level: str
    is_alert: bool
    compound_signals: list[str] = field(default_factory=list)
    metadata_changes: list[dict[str, Any]] = field(default_factory=list)
    permission_changes: list[dict[str, Any]] = field(default_factory=list)
    new_hosts: list[str] = field(default_factory=list)
    code_findings: list[dict[str, Any]] = field(default_factory=list)
    evidence_ids: list[str] = field(default_factory=list)

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2)


@dataclass(frozen=True)
class ExplainResult:
    """The generated explanation and its validation status."""

    alert_text: str
    referenced_evidence_ids: list[str]
    is_validated: bool
    provider: str
    validation_errors: list[str] = field(default_factory=list)


class ExplainerInterface(Protocol):
    """Protocol for alert explanation generators."""

    def explain(self, assessment: StructuredAssessment) -> ExplainResult:
        """Generate plain-language alert from structured assessment."""
        ...


# --------------------------------------------------------------------------- #
# Evidence Validation Engine
# --------------------------------------------------------------------------- #

_EVIDENCE_ID_PATTERN = re.compile(r"\[EV:([a-zA-Z0-9_\-\.]+)\]")


def validate_explanation_against_evidence(
    text: str,
    valid_ids: set[str],
) -> tuple[bool, list[str], list[str]]:
    """Verify that any evidence IDs referenced in text actually exist in input.

    Returns (is_valid, referenced_ids, errors).
    """
    found_refs = _EVIDENCE_ID_PATTERN.findall(text)
    errors: list[str] = []
    referenced_ids: list[str] = []

    for ref in found_refs:
        referenced_ids.append(ref)
        if ref not in valid_ids:
            errors.append(
                f"Referenced evidence ID {ref!r} was NOT present in the assessment evidence (hallucination)."
            )

    is_valid = len(errors) == 0
    return is_valid, referenced_ids, errors


# --------------------------------------------------------------------------- #
# Template-Based Explainer (Offline Fallback)
# --------------------------------------------------------------------------- #


class TemplateExplainer:
    """Deterministic, template-driven explainer that requires no external service."""

    def explain(self, assessment: StructuredAssessment) -> ExplainResult:
        lines: list[str] = []
        referenced_ids: list[str] = []

        ver_str = f"v{assessment.new_version}"
        if assessment.old_version:
            ver_str = f"v{assessment.old_version} -> v{assessment.new_version}"

        # Header
        lines.append(f"EXTWATCH SECURITY ALERT: {assessment.extension_id} ({ver_str})")
        lines.append(f"Risk Rating: {assessment.risk_level} (Score: {assessment.score}/100)")
        lines.append("-" * 65)

        # Compound Threat Callouts
        if assessment.compound_signals:
            lines.append("CRITICAL COMBINED THREAT SIGNAL:")
            for signal in assessment.compound_signals:
                lines.append(f"  * {signal}")
            lines.append("")

        # Identity & Ownership Changes
        if assessment.metadata_changes:
            lines.append("Ownership & Metadata Changes:")
            for m in assessment.metadata_changes:
                lines.append(f"  * [{m['field_name']}] {m['description']}")
            lines.append("")

        # Permission Creep
        if assessment.permission_changes:
            lines.append("Permission & Scope Changes:")
            for p in assessment.permission_changes:
                eid = f"EV:{p['subject']}"
                referenced_ids.append(p['subject'])
                change_type = p.get('change_type', 'added').upper()
                risk_tag = f"[{p.get('risk', 'unknown').upper()}]"
                lines.append(f"  * [{eid}] {risk_tag} {change_type}: {p['subject']} - {p['explanation']}")
            lines.append("")

        # New Network Destinations
        if assessment.new_hosts:
            lines.append("New Network Destinations Introduced in Code:")
            for host in sorted(assessment.new_hosts):
                eid = f"EV:{host}"
                referenced_ids.append(host)
                lines.append(f"  * [{eid}] {host}")
            lines.append("")

        # Code Findings
        if assessment.code_findings:
            lines.append("Static Code Findings:")
            for c in assessment.code_findings:
                eid = f"EV:{c['id']}"
                referenced_ids.append(c['id'])
                loc = f"{c['file']}:{c['line']}"
                lines.append(f"  * [{eid}] [{c['severity'].upper()}] {c['rule_name']} at {loc}")
                lines.append(f"      Description: {c['description']}")
                lines.append(f"      Excerpt: {c['excerpt']}")
            lines.append("")

        if assessment.score == 0:
            lines.append("No security anomalies, permission creep, or suspicious code patterns detected.")

        alert_text = "\n".join(lines).strip()
        return ExplainResult(
            alert_text=alert_text,
            referenced_evidence_ids=referenced_ids,
            is_validated=True,
            provider="template",
        )


# --------------------------------------------------------------------------- #
# LLM-Based Explainer Adapter
# --------------------------------------------------------------------------- #


class LLMExplainer:
    """Adapter for LLM-generated alerts with strict evidence verification."""

    def __init__(
        self,
        llm_client: Optional[Callable[[str], str]] = None,
        fallback_explainer: Optional[ExplainerInterface] = None,
    ):
        self.llm_client = llm_client
        self.fallback = fallback_explainer or TemplateExplainer()

    def explain(self, assessment: StructuredAssessment) -> ExplainResult:
        if not self.llm_client:
            # No LLM configured; seamlessly use template fallback
            return self.fallback.explain(assessment)

        # Build prompt containing ONLY structured JSON
        prompt = (
            "You are a defensive security explainer. Analyze this extension update assessment "
            "and produce a concise, plain-language security alert for a technical team.\n"
            "CRITICAL RULES:\n"
            "1. ONLY state facts present in the provided JSON.\n"
            "2. Whenever mentioning a specific permission, host, or finding, include its evidence ID in the format [EV:<id>].\n"
            "3. Do NOT invent, assume, or hallucinate any behaviors not listed.\n\n"
            f"ASSESSMENT JSON:\n{assessment.to_json()}\n"
        )

        try:
            raw_response = self.llm_client(prompt)
        except Exception as exc:
            # Model call failed; use fallback
            res = self.fallback.explain(assessment)
            return ExplainResult(
                alert_text=res.alert_text,
                referenced_evidence_ids=res.referenced_evidence_ids,
                is_validated=False,
                provider="fallback_after_llm_error",
                validation_errors=[f"LLM call failed: {exc}"],
            )

        # Validate LLM output against authorized evidence IDs
        valid_ids = set(assessment.evidence_ids)
        is_valid, referenced_ids, errors = validate_explanation_against_evidence(raw_response, valid_ids)

        if not is_valid:
            # LLM hallucinated evidence IDs; reject and use fallback
            fallback_res = self.fallback.explain(assessment)
            return ExplainResult(
                alert_text=fallback_res.alert_text,
                referenced_evidence_ids=fallback_res.referenced_evidence_ids,
                is_validated=False,
                provider="fallback_after_validation_failure",
                validation_errors=errors,
            )

        return ExplainResult(
            alert_text=raw_response.strip(),
            referenced_evidence_ids=referenced_ids,
            is_validated=True,
            provider="llm",
        )


# --------------------------------------------------------------------------- #
# Local Ollama & Hybrid Explainer
# --------------------------------------------------------------------------- #


class LocalOllamaClient:
    """Lightweight client for a local Ollama server."""

    PREFERRED_MODELS = (
        "qwen2.5-coder:1.5b",
        "qwen2.5-coder",
        "qwen2.5:3b",
        "qwen2.5",
        "llama3.2",
        "llama3.1",
        "granite3.1-moe",
        "codellama",
        "mistral",
    )

    def __init__(
        self,
        base_url: str = "http://localhost:11434",
        model: Optional[str] = None,
        timeout: float = 90.0,
    ):
        self.base_url = os.environ.get("EXTWATCH_OLLAMA_URL", base_url).rstrip("/")
        self.model = os.environ.get("EXTWATCH_OLLAMA_MODEL", model)
        self.timeout = timeout
        self._discovered_model: Optional[str] = None

    def is_available(self) -> bool:
        """Check if local Ollama server is running and accessible."""
        try:
            req = urllib.request.Request(f"{self.base_url}/api/tags", headers={"User-Agent": "ExtWatch/0.1.0"})
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                return resp.status == 200
        except Exception:
            return False

    def get_best_model(self) -> Optional[str]:
        """Resolve model name, choosing user-specified or best installed local model."""
        if self.model:
            return self.model
        if self._discovered_model:
            return self._discovered_model

        try:
            req = urllib.request.Request(f"{self.base_url}/api/tags", headers={"User-Agent": "ExtWatch/0.1.0"})
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                models = [m.get("name", "") for m in data.get("models", [])]

                for pref in self.PREFERRED_MODELS:
                    for m in models:
                        if m == pref or m.startswith(f"{pref}:") or pref in m:
                            self._discovered_model = m
                            return m

                for m in models:
                    if "embed" not in m:
                        self._discovered_model = m
                        return m
                return models[0] if models else None
        except Exception:
            return None

    def generate(self, prompt: str) -> str:
        """Generate response from local Ollama model."""
        target_model = self.get_best_model() or "qwen2.5-coder:1.5b"
        payload = {
            "model": target_model,
            "prompt": prompt,
            "stream": False,
            "options": {
                "temperature": 0.1,
            },
        }
        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/api/generate",
            data=body,
            headers={"Content-Type": "application/json", "User-Agent": "ExtWatch/0.1.0"},
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return data.get("response", "")


class HybridExplainer:
    """Hybrid explainer: uses local Ollama if available, with instant fallback to TemplateExplainer.

    Guarantees:
    - Zero crash if Ollama is absent or fails.
    - Zero hallucination: strictly validates [EV:<id>] tags against actual findings.
    - Deterministic fallback if validation fails.
    """

    def __init__(
        self,
        ollama_url: str = "http://localhost:11434",
        model: Optional[str] = None,
        timeout: float = 90.0,
        use_ai: bool = True,
        fallback_explainer: Optional[ExplainerInterface] = None,
    ):
        self.fallback = fallback_explainer or TemplateExplainer()
        self.use_ai = use_ai
        self.client = LocalOllamaClient(base_url=ollama_url, model=model, timeout=timeout)

    def explain(self, assessment: StructuredAssessment) -> ExplainResult:
        if not self.use_ai:
            return self.fallback.explain(assessment)

        # Quick check if Ollama is available
        if not self.client.is_available():
            res = self.fallback.explain(assessment)
            return ExplainResult(
                alert_text=res.alert_text,
                referenced_evidence_ids=res.referenced_evidence_ids,
                is_validated=True,
                provider="template (ollama offline)",
            )

        model_name = self.client.get_best_model()
        if not model_name:
            res = self.fallback.explain(assessment)
            return ExplainResult(
                alert_text=res.alert_text,
                referenced_evidence_ids=res.referenced_evidence_ids,
                is_validated=True,
                provider="template (no models in ollama)",
            )

        prompt = (
            "You are a cybersecurity expert explaining an extension risk assessment for software engineers.\n"
            "Produce a clear, concise alert summarizing the risks, changes, and recommended actions.\n\n"
            "STRICT GROUNDING RULES:\n"
            "1. ONLY state facts from the provided JSON assessment.\n"
            "2. For EVERY cited permission, host pattern, or static finding, you MUST attach its exact evidence tag like [EV:<id>].\n"
            "3. Do NOT invent new URLs, permissions, or malicious behaviors not present in the evidence.\n"
            "4. Structure your response with: Summary, Key Findings, and Actionable Recommendation.\n\n"
            f"ASSESSMENT JSON:\n{assessment.to_json()}\n"
        )

        try:
            raw_response = self.client.generate(prompt)
        except Exception as exc:
            res = self.fallback.explain(assessment)
            return ExplainResult(
                alert_text=res.alert_text,
                referenced_evidence_ids=res.referenced_evidence_ids,
                is_validated=False,
                provider="fallback_after_ollama_error",
                validation_errors=[str(exc)],
            )

        valid_ids = set(assessment.evidence_ids)
        is_valid, referenced_ids, errors = validate_explanation_against_evidence(raw_response, valid_ids)

        if not is_valid:
            fallback_res = self.fallback.explain(assessment)
            return ExplainResult(
                alert_text=fallback_res.alert_text,
                referenced_evidence_ids=fallback_res.referenced_evidence_ids,
                is_validated=False,
                provider="fallback_after_validation_failure",
                validation_errors=errors,
            )

        return ExplainResult(
            alert_text=raw_response.strip(),
            referenced_evidence_ids=referenced_ids,
            is_validated=True,
            provider=f"ollama:{model_name}",
        )


# --------------------------------------------------------------------------- #
# Helper to build StructuredAssessment from assessment components
# --------------------------------------------------------------------------- #


def build_structured_assessment(
    extension_id: str,
    new_version: str,
    old_version: Optional[str] = None,
    risk_score: Optional[RiskScore] = None,
    manifest_diff: Optional[ManifestDiff] = None,
    code_diff: Optional[CodeAnalysisDiff] = None,
    package_diff: Optional[PackageDiff] = None,
) -> StructuredAssessment:
    """Assemble structured assessment container from pipeline results."""
    m_diff = manifest_diff or (package_diff.manifest_diff if package_diff else None)

    compound_signals = []
    meta_changes = []
    perm_changes = []
    evidence_ids: set[str] = set()

    if m_diff:
        if m_diff.has_owner_change and m_diff.has_permission_creep:
            compound_signals.append(
                "Ownership transfer (publisher/author changed) followed by permission creep."
            )
        for m in m_diff.metadata_changes:
            meta_changes.append(asdict(m))
            evidence_ids.add(m.field_name)

        for p in m_diff.permission_changes:
            perm_changes.append(asdict(p))
            evidence_ids.add(p.subject)

    new_hosts = []
    new_findings = []
    if code_diff:
        new_hosts = sorted(code_diff.new_hosts)
        for h in new_hosts:
            evidence_ids.add(h)
        for f in code_diff.new_findings:
            new_findings.append(f.to_dict())
            evidence_ids.add(f.id)
    elif risk_score and risk_score.evidence:
        for f in risk_score.evidence:
            new_findings.append(f.to_dict())
            evidence_ids.add(f.id)

    score_val = risk_score.score if risk_score else 0
    risk_lvl = risk_score.risk_level if risk_score else "LOW"
    is_alert = risk_score.is_alert if risk_score else False

    return StructuredAssessment(
        extension_id=extension_id,
        old_version=old_version,
        new_version=new_version,
        score=score_val,
        risk_level=risk_lvl,
        is_alert=is_alert,
        compound_signals=compound_signals,
        metadata_changes=meta_changes,
        permission_changes=perm_changes,
        new_hosts=new_hosts,
        code_findings=new_findings,
        evidence_ids=sorted(evidence_ids),
    )
