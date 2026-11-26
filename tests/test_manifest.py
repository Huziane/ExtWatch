"""Tests for manifest normalization (synthetic manifests only)."""

from __future__ import annotations

import json

import pytest

from extwatch.errors import ManifestError
from extwatch.manifest import (
    KIND_BROWSER,
    KIND_VSCODE,
    load_manifest,
    locate_manifest,
    parse_json_document,
    parse_manifest_dict,
    strip_json_comments,
)
from extwatch.unpack import unpack
from tests.helpers import BROWSER_MV3, VSCODE_PKG, build_zip, crx3, js


def _browser(data):
    return parse_manifest_dict(data, KIND_BROWSER)


# ---- browser -------------------------------------------------------------


def test_mv3_basic_fields():
    m = _browser({
        **BROWSER_MV3,
        "author": {"email": "dev@example.invalid"},
        "homepage_url": "https://example.invalid",
        "content_scripts": [{"matches": ["<all_urls>"], "js": ["cs.js"], "run_at": "document_start",
                             "all_frames": True, "world": "MAIN"}],
        "externally_connectable": {"matches": ["https://*.example.com/*"], "ids": ["*"]},
        "content_security_policy": {"extension_pages": "script-src 'self'; object-src 'self'"},
        "web_accessible_resources": [{"resources": ["img/*"], "matches": ["<all_urls>"]}],
        "optional_host_permissions": ["https://*/*"],
    })
    assert (m.name, m.version, m.manifest_version) == ("Synthetic Test Extension", "1.0.0", 3)
    assert m.permissions == ["storage", "tabs"]
    assert m.host_permissions == ["https://api.example.com/*"]
    assert m.optional_host_permissions == ["https://*/*"]
    assert m.background.service_worker == "sw.js"
    assert m.author_email == "dev@example.invalid"
    cs = m.content_scripts[0]
    assert cs.matches == ["<all_urls>"] and cs.all_frames and cs.world == "MAIN"
    assert m.externally_connectable.ids == ["*"]
    assert m.content_security_policy["extension_pages"].startswith("script-src")
    assert m.web_accessible_resources[0].resources == ["img/*"]
    assert m.warnings == []


def test_mv2_host_patterns_split_from_permissions():
    m = _browser({
        "manifest_version": 2, "name": "x", "version": "1",
        "permissions": ["cookies", "<all_urls>", "*://*.example.com/*", "webRequest"],
        "background": {"scripts": ["bg.js"], "persistent": True},
        "content_security_policy": "script-src 'self' 'unsafe-eval'; object-src 'self'",
        "web_accessible_resources": ["a.png"],
    })
    assert m.permissions == ["cookies", "webRequest"]
    assert m.host_permissions == ["<all_urls>", "*://*.example.com/*"]
    assert m.background.scripts == ["bg.js"] and m.background.persistent is True
    assert m.content_security_policy == {"extension_pages": "script-src 'self' 'unsafe-eval'; object-src 'self'"}
    assert m.web_accessible_resources[0].resources == ["a.png"]


def test_mv3_host_in_permissions_is_kept_and_warned():
    m = _browser({**BROWSER_MV3, "permissions": ["storage", "https://*/*"]})
    assert "https://*/*" in m.host_permissions
    assert any("MV3" in w for w in m.warnings)


def test_firefox_identity_fields():
    m = _browser({
        "manifest_version": 2, "name": "x", "version": "1",
        "developer": {"name": "Synthetic Dev", "url": "https://example.invalid"},
        "browser_specific_settings": {"gecko": {"id": "synthetic@example.invalid"}},
    })
    assert m.extension_id == "synthetic@example.invalid"
    assert m.author == "Synthetic Dev"


def test_hostile_types_are_ignored_with_warnings():
    m = _browser({
        "manifest_version": "3", "name": ["not", "a", "string"], "version": 1.5,
        "permissions": ["storage", 42, {"x": 1}], "content_scripts": "nope",
        "background": [], "host_permissions": "https://a.example/*",
    })
    assert m.name is None and m.version == "1.5"
    assert m.permissions == ["storage"]
    assert m.host_permissions == ["https://a.example/*"]
    assert m.content_scripts == [] and m.background is None
    assert len(m.warnings) >= 6


def test_duplicate_permissions_deduped():
    m = _browser({**BROWSER_MV3, "permissions": ["tabs", "tabs"]})
    assert m.permissions == ["tabs"]
    assert any("duplicate" in w for w in m.warnings)


def test_localized_name_resolution():
    files = {"_locales/en/messages.json": js({"AppName": {"message": "Resolved Name"}})}
    m = parse_manifest_dict(
        {**BROWSER_MV3, "name": "__MSG_appName__", "default_locale": "en"},
        KIND_BROWSER, read_file=files.get,
    )
    assert m.name == "Resolved Name"


def test_localized_name_unsafe_locale_not_read():
    calls = []
    m = parse_manifest_dict(
        {**BROWSER_MV3, "name": "__MSG_appName__", "default_locale": "../../etc"},
        KIND_BROWSER, read_file=lambda rel: calls.append(rel),
    )
    assert calls == [] and m.name == "__MSG_appName__"
    assert any("default_locale" in w for w in m.warnings)


# ---- VS Code -------------------------------------------------------------


def test_vscode_package():
    m = parse_manifest_dict({
        **VSCODE_PKG,
        "author": "Synthetic Dev <dev@example.invalid> (https://example.invalid)",
        "repository": {"type": "git", "url": "https://example.invalid/repo.git"},
        "activationEvents": ["onStartupFinished", "workspaceContains:**/.synthetic"],
        "contributes": {"commands": [{"command": "synthetic.hello", "title": "%cmd.title%"}],
                        "taskDefinitions": []},
        "capabilities": {"untrustedWorkspaces": {"supported": "limited"}},
    }, KIND_VSCODE, read_file={"package.nls.json": js({"cmd.title": "Say hello"})}.get)
    assert m.extension_id == "synthetic-publisher.synthetic-ext"
    assert (m.author, m.author_email, m.author_url) == ("Synthetic Dev", "dev@example.invalid", "https://example.invalid")
    assert m.repository == "https://example.invalid/repo.git"
    assert m.activation_events == ["onStartupFinished", "workspaceContains:**/.synthetic"]
    assert m.contributed_commands[0].title == "Say hello"
    assert m.contribution_points == ["commands", "taskDefinitions"]
    assert m.untrusted_workspaces == "limited"
    assert m.main == "./out/extension.js"


def test_vscode_missing_publisher_warns():
    m = parse_manifest_dict({"name": "x", "version": "1"}, KIND_VSCODE)
    assert m.extension_id is None
    assert any("publisher" in w for w in m.warnings)


# ---- JSON handling -------------------------------------------------------


def test_json_comments_accepted_with_warning():
    raw = b'{\n // comment\n "name": "a // not a comment", /* block */ "version": "1"\n}'
    data, warnings = parse_json_document(raw, "manifest.json")
    assert data == {"name": "a // not a comment", "version": "1"}
    assert any("comments" in w for w in warnings)


def test_strip_comments_keeps_escaped_quotes():
    text = '{"a": "x\\" // y"}'
    assert strip_json_comments(text) == text


def test_duplicate_json_keys_warned():
    _, warnings = parse_json_document(b'{"name": "a", "name": "b"}', "manifest.json")
    assert any("duplicate key 'name'" in w for w in warnings)


@pytest.mark.parametrize("raw", [b"[1,2]", b"{bad", b"\xff\xfe\x00", b"[" * 100_000])
def test_invalid_json_raises(raw):
    with pytest.raises(ManifestError):
        parse_json_document(raw, "manifest.json")


def test_bom_accepted():
    data, _ = parse_json_document("\ufeff{}".encode("utf-8"), "m")
    assert data == {}


# ---- locate + end to end -------------------------------------------------


def test_locate_manifest_variants():
    assert locate_manifest({"manifest.json"})[:2] == (KIND_BROWSER, "manifest.json")
    assert locate_manifest({"extension/package.json", "extension.vsixmanifest"})[0] == KIND_VSCODE
    kind, path, warnings = locate_manifest({"top/manifest.json", "top/a.js"})
    assert path == "top/manifest.json" and warnings
    with pytest.raises(ManifestError):
        locate_manifest({"readme.txt"})


def test_end_to_end_crx(tmp_path):
    p = tmp_path / "ext.crx"
    p.write_bytes(crx3(build_zip([
        ("manifest.json", js({**BROWSER_MV3, "name": "__MSG_n__", "default_locale": "fr"})),
        ("_locales/fr/messages.json", js({"n": {"message": "Nom"}})),
    ])))
    with unpack(p, dest_parent=tmp_path) as pkg:
        m = load_manifest(pkg)
    assert m.name == "Nom" and m.kind == KIND_BROWSER
    json.dumps(m.to_dict())  # must be JSON-serializable


def test_end_to_end_vsix(tmp_path):
    p = tmp_path / "ext.vsix"
    p.write_bytes(build_zip([("extension/package.json", js(VSCODE_PKG))]))
    with unpack(p, dest_parent=tmp_path) as pkg:
        m = load_manifest(pkg)
    assert m.kind == KIND_VSCODE and m.version == "0.0.1"
