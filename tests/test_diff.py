"""Tests for version diffing: permissions, metadata, and files."""

from __future__ import annotations

import zipfile
import pytest

from extwatch.diff import (
    SEV_CRITICAL,
    SEV_HIGH,
    SEV_MEDIUM,
    diff_files,
    diff_manifests,
    diff_packages,
)
from extwatch.manifest import KIND_BROWSER, KIND_VSCODE, parse_manifest_dict
from extwatch.risk import RiskDictionary
from extwatch.unpack import unpack
from tests.helpers import BROWSER_MV3, VSCODE_PKG, build_zip, crx3, js


@pytest.fixture(scope="module")
def rd() -> RiskDictionary:
    return RiskDictionary.load()


# ---- Permission Diff Tests -----------------------------------------------


def test_permission_additions_with_summary(rd):
    # Old has "storage"
    # New adds "cookies" (high risk), "alarms" (low risk), "declarativeNetRequest" (medium risk)
    old = parse_manifest_dict({**BROWSER_MV3, "permissions": ["storage"], "version": "1.0.0"}, KIND_BROWSER)
    new = parse_manifest_dict(
        {**BROWSER_MV3, "permissions": ["storage", "cookies", "alarms", "declarativeNetRequest"], "version": "1.1.0"},
        KIND_BROWSER,
    )
    diff = diff_manifests(old, new, dictionary=rd)

    assert diff.has_permission_creep is True
    assert diff.permission_summary == "Permission creep: 3 additions, 1 high risk"

    added_names = {c.subject: c for c in diff.added_permissions}
    assert "cookies" in added_names
    assert added_names["cookies"].risk == "high"
    assert added_names["cookies"].change_type == "added"
    assert "cookies" in added_names["cookies"].explanation.lower()

    assert "alarms" in added_names
    assert added_names["alarms"].risk == "low"

    assert "declarativeNetRequest" in added_names
    assert added_names["declarativeNetRequest"].risk == "medium"


def test_permission_removals(rd):
    old = parse_manifest_dict({**BROWSER_MV3, "permissions": ["storage", "cookies"], "version": "1.0.0"}, KIND_BROWSER)
    new = parse_manifest_dict({**BROWSER_MV3, "permissions": ["storage"], "version": "1.1.0"}, KIND_BROWSER)
    diff = diff_manifests(old, new, dictionary=rd)

    assert diff.has_permission_creep is False
    assert diff.permission_summary == "No permission creep detected"
    assert len(diff.removed_permissions) == 1
    assert diff.removed_permissions[0].subject == "cookies"
    assert diff.removed_permissions[0].change_type == "removed"


def test_permission_escalation_optional_to_required(rd):
    # Old version: "cookies" is optional (user must grant at runtime)
    # New version: "cookies" is now required (granted automatically on install)
    old = parse_manifest_dict(
        {**BROWSER_MV3, "permissions": ["storage"], "optional_permissions": ["cookies"], "version": "1.0.0"},
        KIND_BROWSER,
    )
    new = parse_manifest_dict(
        {**BROWSER_MV3, "permissions": ["storage", "cookies"], "optional_permissions": [], "version": "1.1.0"},
        KIND_BROWSER,
    )
    diff = diff_manifests(old, new, dictionary=rd)

    assert diff.has_permission_creep is True
    assert len(diff.escalated_permissions) == 1
    esc = diff.escalated_permissions[0]
    assert esc.subject == "cookies"
    assert esc.change_type == "escalated"
    assert esc.old_status == "optional"
    assert esc.new_status == "required"
    assert esc.risk == "high"
    assert "escalated" in esc.explanation.lower()
    assert diff.permission_summary == "Permission creep: 1 escalation, 1 high risk"


def test_host_permission_broadening_escalation(rd):
    # Old version: restricted to https://api.example.com/*
    # New version: adds <all_urls>
    old = parse_manifest_dict(
        {**BROWSER_MV3, "host_permissions": ["https://api.example.com/*"], "version": "1.0.0"},
        KIND_BROWSER,
    )
    new = parse_manifest_dict(
        {**BROWSER_MV3, "host_permissions": ["https://api.example.com/*", "<all_urls>"], "version": "1.1.0"},
        KIND_BROWSER,
    )
    diff = diff_manifests(old, new, dictionary=rd)

    assert diff.has_permission_creep is True
    esc = [c for c in diff.permission_changes if c.subject == "<all_urls>"][0]
    assert esc.change_type == "escalated"
    assert esc.risk == "high"
    assert "all sites" in esc.explanation.lower()


def test_vscode_activation_event_escalation(rd):
    # Old: onLanguage:python (runs on demand)
    # New: onStartupFinished (unconditional startup execution)
    old = parse_manifest_dict({**VSCODE_PKG, "activationEvents": ["onLanguage:python"], "version": "1.0.0"}, KIND_VSCODE)
    new = parse_manifest_dict(
        {**VSCODE_PKG, "activationEvents": ["onLanguage:python", "onStartupFinished"], "version": "1.1.0"},
        KIND_VSCODE,
    )
    diff = diff_manifests(old, new, dictionary=rd)

    assert diff.has_permission_creep is True
    esc = [c for c in diff.permission_changes if c.subject == "onStartupFinished"][0]
    assert esc.change_type == "escalated"
    assert esc.risk == "high"
    assert "startup" in esc.explanation.lower()


def test_no_changes_detected(rd):
    old = parse_manifest_dict({**BROWSER_MV3, "version": "1.0.0"}, KIND_BROWSER)
    new = parse_manifest_dict({**BROWSER_MV3, "version": "1.0.1"}, KIND_BROWSER)
    diff = diff_manifests(old, new, dictionary=rd)

    assert diff.has_permission_creep is False
    assert diff.permission_summary == "No permission creep detected"
    assert diff.permission_changes == []
    assert diff.metadata_changes == []


# ---- Metadata Diff Tests -------------------------------------------------


def test_publisher_change_flags_critical_owner_signal(rd):
    old = parse_manifest_dict({**VSCODE_PKG, "publisher": "trusted-corp", "version": "1.0.0"}, KIND_VSCODE)
    new = parse_manifest_dict({**VSCODE_PKG, "publisher": "unknown-buyer", "version": "1.1.0"}, KIND_VSCODE)
    diff = diff_manifests(old, new, dictionary=rd)

    assert diff.has_owner_change is True
    pub_change = [m for m in diff.metadata_changes if m.field_name == "publisher"][0]
    assert pub_change.severity == SEV_CRITICAL
    assert pub_change.old_value == "trusted-corp"
    assert pub_change.new_value == "unknown-buyer"


def test_author_email_repo_homepage_changes(rd):
    old = parse_manifest_dict({
        **VSCODE_PKG,
        "author": "Alice",
        "homepage": "https://alice.org",
        "repository": {"type": "git", "url": "https://github.com/alice/ext"},
        "bugs": {"url": "https://github.com/alice/ext/issues"},
    }, KIND_VSCODE)
    new = parse_manifest_dict({
        **VSCODE_PKG,
        "author": "Bob",
        "homepage": "https://bob.net",
        "repository": {"type": "git", "url": "https://github.com/bob/ext"},
        "bugs": {"url": "https://github.com/bob/ext/issues"},
    }, KIND_VSCODE)
    diff = diff_manifests(old, new, dictionary=rd)

    meta_by_field = {m.field_name: m for m in diff.metadata_changes}
    assert meta_by_field["author"].old_value == "Alice"
    assert meta_by_field["author"].new_value == "Bob"
    assert meta_by_field["homepage"].new_value == "https://bob.net"
    assert meta_by_field["repository"].new_value == "https://github.com/bob/ext"
    assert meta_by_field["bugs_url"].new_value == "https://github.com/bob/ext/issues"


# ---- Combined Threat Signal ----------------------------------------------


def test_suspicious_combined_owner_change_plus_permission_creep(tmp_path, rd):
    # Real-world threat scenario:
    # Extension publisher changes AND new version adds broad/high-risk permissions
    v1_pkg = tmp_path / "v1.vsix"
    v1_pkg.write_bytes(build_zip([
        ("extension/package.json", js({**VSCODE_PKG, "publisher": "original-author", "activationEvents": ["onLanguage:json"]})),
        ("extension/out/main.js", b"console.log('v1');"),
    ]))

    v2_pkg = tmp_path / "v2.vsix"
    v2_pkg.write_bytes(build_zip([
        ("extension/package.json", js({**VSCODE_PKG, "publisher": "new-acquirer", "activationEvents": ["*", "onStartupFinished"]})),
        ("extension/out/main.js", b"console.log('v2');"),
        ("extension/bin/helper.sh", b"#!/bin/sh\n# inert script"),
    ]))

    with unpack(v1_pkg) as p1, unpack(v2_pkg) as p2:
        pdiff = diff_packages(p1, p2, dictionary=rd)

    assert pdiff.manifest_diff.has_owner_change is True
    assert pdiff.manifest_diff.has_permission_creep is True
    assert pdiff.is_suspicious_update is True
    assert "extension/bin/helper.sh" in pdiff.file_diff.suspicious_added_files


# ---- Package Size and File Diff Tests ------------------------------------


def test_file_diff_add_remove_modify(tmp_path):
    v1_path = tmp_path / "v1.zip"
    v1_path.write_bytes(build_zip([
        ("manifest.json", js(BROWSER_MV3)),
        ("keep_unmodified.js", b"unchanged"),
        ("modify_me.js", b"version 1 content"),
        ("remove_me.js", b"goodbye"),
    ]))

    v2_path = tmp_path / "v2.zip"
    v2_path.write_bytes(build_zip([
        ("manifest.json", js(BROWSER_MV3)),
        ("keep_unmodified.js", b"unchanged"),
        ("modify_me.js", b"version 2 updated content!"),
        ("added_normal.js", b"hello"),
        ("added_binary.exe", b"fake binary header"),
    ]))

    pdiff = diff_files(v1_path, v2_path)
    fd = pdiff.file_diff
    assert fd.added_files == ["added_binary.exe", "added_normal.js"]
    assert fd.removed_files == ["remove_me.js"]
    assert fd.modified_files == ["modify_me.js"]
    assert fd.suspicious_added_files == ["added_binary.exe"]


def test_package_size_diff_thresholds(tmp_path):
    v1_path = tmp_path / "v1.zip"
    v1_path.write_bytes(build_zip([("file.txt", b"x" * 1000)], compression=zipfile.ZIP_STORED))

    # Small change (< threshold bytes)
    v2_path = tmp_path / "v2.zip"
    v2_path.write_bytes(build_zip([("file.txt", b"x" * 1200)], compression=zipfile.ZIP_STORED))

    pdiff_small = diff_files(v1_path, v2_path, size_threshold_bytes=10_000)
    assert pdiff_small.size_diff.is_large_change is False

    # Large change (> 50% and > threshold bytes)
    v3_path = tmp_path / "v3.zip"
    v3_path.write_bytes(build_zip([("file.txt", b"x" * 200_000)], compression=zipfile.ZIP_STORED))

    pdiff_large = diff_files(v1_path, v3_path, size_threshold_bytes=50_000, size_threshold_percent=50.0)
    assert pdiff_large.size_diff.is_large_change is True
    assert "LARGE CHANGE" in pdiff_large.size_diff.summary


def test_end_to_end_crx_diff(tmp_path, rd):
    v1 = tmp_path / "ext_1.0.crx"
    v1.write_bytes(crx3(build_zip([
        ("manifest.json", js({**BROWSER_MV3, "version": "1.0", "permissions": ["storage"]})),
    ])))

    v2 = tmp_path / "ext_2.0.crx"
    v2.write_bytes(crx3(build_zip([
        ("manifest.json", js({**BROWSER_MV3, "version": "2.0", "permissions": ["storage", "clipboardRead"]})),
        ("extra.js", b"// inert"),
    ])))

    pdiff = diff_files(v1, v2, dictionary=rd)
    assert pdiff.permission_summary == "Permission creep: 1 addition, 1 high risk"
    assert pdiff.file_diff.added_files == ["extra.js"]
    assert pdiff.manifest_diff.old_version == "1.0"
    assert pdiff.manifest_diff.new_version == "2.0"
