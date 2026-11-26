"""Tests for the risk dictionary and manifest assessment."""

from __future__ import annotations

import pytest

from extwatch.errors import RiskDictionaryError
from extwatch.manifest import KIND_BROWSER, KIND_VSCODE, parse_manifest_dict
from extwatch.risk import (
    RISK_LEVELS,
    RiskDictionary,
    assess_manifest,
    classify_host_pattern,
    csp_features,
)
from tests.helpers import BROWSER_MV3, VSCODE_PKG


@pytest.fixture(scope="module")
def rd() -> RiskDictionary:
    return RiskDictionary.load()


def test_bundled_dictionary_is_valid_and_reviewable(rd):
    entries = rd.entries()
    assert len(entries) > 50
    assert all(e.risk in RISK_LEVELS for e in entries)
    # Nothing has been validated by the team yet: every entry must be TODO.
    assert rd.todo_entries() == entries


@pytest.mark.parametrize("perm,risk", [
    ("cookies", "high"), ("debugger", "high"), ("nativeMessaging", "high"), ("history", "high"),
    ("management", "high"), ("clipboardRead", "high"), ("webRequest", "high"),
    ("storage", "low"), ("system.cpu", "low"), ("offscreen", "unknown"),
])
def test_permission_lookup(rd, perm, risk):
    assert rd.permission(perm).risk == risk


def test_unknown_permission_falls_back(rd):
    entry = rd.permission("totallyNewPermission")
    assert entry.risk == "unknown" and entry.key == "unknown_permission"


@pytest.mark.parametrize("pattern,category", [
    ("<all_urls>", "all_urls"),
    ("*://*/*", "all_hosts"),
    ("https://*/*", "all_hosts"),
    ("file:///*", "file_scheme"),
    ("http://localhost:3000/*", "localhost"),
    ("http://127.0.0.1/*", "localhost"),
    ("http://[::1]:8080/*", "localhost"),
    ("*://*.example.com/*", "wildcard_subdomain"),
    ("https://api.example.com/v1/*", "single_host"),
    ("https://api.example.com:8443/*", "single_host"),
    ("https://ex*ample.com/*", "invalid"),
    ("not a pattern", "invalid"),
    ("https:///*", "invalid"),
])
def test_classify_host_pattern(pattern, category):
    assert classify_host_pattern(pattern) == category


def test_activation_event_prefix_match(rd):
    assert rd.activation_event("onLanguage:python").key == "onLanguage"
    assert rd.activation_event("*").risk == "medium"
    assert rd.activation_event("onSomethingNew").key == "unknown_activation_event"


@pytest.mark.parametrize("policy,expected", [
    ("script-src 'self'; object-src 'self'", []),
    ("script-src 'self' 'unsafe-eval'", ["csp_unsafe_eval"]),
    ("script-src 'self' 'wasm-unsafe-eval'", ["csp_wasm_unsafe_eval"]),
    ("script-src 'self' https://cdn.example.com", ["csp_remote_script_source"]),
    ("default-src 'self' https:", ["csp_remote_script_source"]),
    ("default-src 'self'; script-src 'self' 'unsafe-inline'", ["csp_unsafe_inline"]),
    ("script-src 'self' blob:", []),
])
def test_csp_features(policy, expected):
    assert csp_features(policy) == expected


def test_assess_browser_manifest(rd):
    m = parse_manifest_dict({
        **BROWSER_MV3,
        "permissions": ["cookies", "storage", "brandNewApi"],
        "optional_permissions": ["history"],
        "host_permissions": ["<all_urls>"],
        "content_scripts": [{"matches": ["https://*.example.com/*"], "js": ["c.js"]}],
        "externally_connectable": {"matches": ["*://*/*"]},
        "content_security_policy": {"extension_pages": "script-src 'self' https://cdn.example.com"},
        "update_url": "https://updates.example.invalid/x.xml",
    }, KIND_BROWSER)
    found = {(a.source, a.subject): a for a in assess_manifest(m, rd)}
    assert found[("permissions", "cookies")].risk == "high"
    assert found[("permissions", "brandNewApi")].risk == "unknown"
    assert found[("optional_permissions", "history")].optional is True
    assert found[("host_permissions", "<all_urls>")].rule == "host_patterns:all_urls"
    assert found[("content_scripts[0].matches", "https://*.example.com/*")].risk == "medium"
    assert found[("externally_connectable.matches", "*://*/*")].rule == "manifest_features:externally_connectable_broad"
    assert ("content_security_policy.extension_pages", "csp_remote_script_source") in found
    assert found[("update_url", "https://updates.example.invalid/x.xml")].risk == "unknown"
    # every assessment carries its explanation (no label without context)
    assert all(a.explanation for a in found.values())


def test_assess_vscode_manifest(rd):
    m = parse_manifest_dict({**VSCODE_PKG, "activationEvents": ["*", "onLanguage:python"]}, KIND_VSCODE)
    risks = {a.subject: a.risk for a in assess_manifest(m, rd)}
    assert risks == {"*": "medium", "onLanguage:python": "low"}


def test_assessment_is_deterministic(rd):
    m = parse_manifest_dict({**BROWSER_MV3, "permissions": ["tabs", "cookies", "debugger"]}, KIND_BROWSER)
    assert assess_manifest(m, rd) == assess_manifest(m, rd)


# ---- editability and validation -----------------------------------------

_MINIMAL = """
schema_version: 1
defaults:
  unknown_permission: {risk: unknown, explanation: "u", review: TODO}
  unknown_activation_event: {risk: unknown, explanation: "u", review: TODO}
permissions:
  cookies: {risk: low, explanation: "Team decided cookies are fine here.", review: reviewed}
host_patterns:
  all_urls: {risk: high, explanation: "x", review: TODO}
  all_hosts: {risk: high, explanation: "x", review: TODO}
  file_scheme: {risk: high, explanation: "x", review: TODO}
  localhost: {risk: medium, explanation: "x", review: TODO}
  wildcard_subdomain: {risk: medium, explanation: "x", review: TODO}
  single_host: {risk: low, explanation: "x", review: TODO}
  invalid: {risk: unknown, explanation: "x", review: TODO}
host_pattern_overrides:
  "*://*.intranet.example/*": {risk: low, explanation: "Our intranet.", review: reviewed}
"""


def test_custom_dictionary_file_changes_policy(tmp_path):
    p = tmp_path / "custom.yaml"
    p.write_text(_MINIMAL)
    rd = RiskDictionary.load(p)
    assert rd.permission("cookies").risk == "low"
    assert rd.permission("cookies").review == "reviewed"
    assert rd.host_pattern("*://*.intranet.example/*").risk == "low"
    assert rd.host_pattern("*://*.other.example/*").risk == "medium"


def test_env_var_override(tmp_path, monkeypatch):
    p = tmp_path / "env.yaml"
    p.write_text(_MINIMAL)
    monkeypatch.setenv("EXTWATCH_RISK_DICTIONARY", str(p))
    assert RiskDictionary.load().origin == str(p)


@pytest.mark.parametrize("mutation,message", [
    (("cookies: {risk: low,", "cookies: {risk: severe,"), "risk must be one of"),
    (("review: reviewed}\nhost_patterns", "review: maybe}\nhost_patterns"), "review must be one of"),
    (('explanation: "Team decided cookies are fine here."', 'explanation: ""'), "explanation is required"),
    (("  invalid: {risk: unknown, explanation: \"x\", review: TODO}\n", ""), "missing categories"),
    (("schema_version: 1", "schema_version: 2"), "schema_version"),
    (("permissions:", "permisions:"), "unknown top-level keys"),
])
def test_invalid_dictionary_rejected(mutation, message):
    old, new = mutation
    assert old in _MINIMAL
    with pytest.raises(RiskDictionaryError, match=message):
        RiskDictionary.from_text(_MINIMAL.replace(old, new, 1))


def test_yaml_is_loaded_safely():
    with pytest.raises(RiskDictionaryError):
        RiskDictionary.from_text("!!python/object/apply:os.system ['true']")
