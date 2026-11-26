"""Version diffing for extension updates: permissions, metadata, and files.

Identifies risk profile shifts between two versions:
1. Permission diff: additions, removals, and escalations (e.g. optional -> required,
   host scope expansion, activation event broadening) with risk ratings and
   a summary line (e.g. "Permission creep: 3 additions, 1 high risk").
2. Metadata diff: publisher / author changes (ownership transfer signal),
   homepage/contact changes, repository link changes, package size shifts.
3. File diff: new files added, removed files, modified files.

This module performs purely deterministic comparisons and never executes code.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from .manifest import ExtensionManifest, load_manifest
from .risk import RiskAssessment, RiskDictionary, classify_host_pattern
from .unpack import ExtractedPackage, unpack

# Severity levels for metadata / identity changes
SEV_CRITICAL = "critical"  # e.g. publisher change (potential ownership transfer)
SEV_HIGH = "high"          # e.g. author / repo changed to completely different domain
SEV_MEDIUM = "medium"      # e.g. homepage changed
SEV_LOW = "low"            # e.g. minor contact update
SEV_INFO = "info"


@dataclass(frozen=True)
class PermissionChange:
    """A change in granted permissions or host access between versions."""

    subject: str  # e.g. "cookies", "<all_urls>", "onStartupFinished"
    category: str  # "permission", "host_pattern", "activation_event"
    change_type: str  # "added", "removed", "escalated"
    risk: str  # "low", "medium", "high", "unknown"
    explanation: str
    review: str  # "TODO", "reviewed"
    source: str  # manifest field where it was observed (e.g. "permissions", "host_permissions")
    old_status: Optional[str] = None  # e.g. "optional"
    new_status: Optional[str] = None  # e.g. "required"
    details: Optional[str] = None


@dataclass(frozen=True)
class MetadataChange:
    """A change in identity, contact or repository metadata."""

    field_name: str  # e.g. "publisher", "author", "repository", "homepage"
    old_value: Optional[str]
    new_value: Optional[str]
    severity: str  # "critical", "high", "medium", "low", "info"
    description: str


@dataclass(frozen=True)
class SizeDiff:
    """Comparison of archive package size."""

    old_bytes: int
    new_bytes: int
    diff_bytes: int
    percent_change: float
    is_large_change: bool
    summary: str


@dataclass(frozen=True)
class FileDiff:
    """Changes in extracted archive contents."""

    added_files: list[str] = field(default_factory=list)
    removed_files: list[str] = field(default_factory=list)
    modified_files: list[str] = field(default_factory=list)
    suspicious_added_files: list[str] = field(default_factory=list)


@dataclass
class ManifestDiff:
    """Diff between two ExtensionManifest instances."""

    old_version: Optional[str]
    new_version: Optional[str]
    permission_changes: list[PermissionChange] = field(default_factory=list)
    metadata_changes: list[MetadataChange] = field(default_factory=list)
    permission_summary: str = ""
    has_owner_change: bool = False
    has_permission_creep: bool = False

    @property
    def added_permissions(self) -> list[PermissionChange]:
        return [c for c in self.permission_changes if c.change_type == "added"]

    @property
    def escalated_permissions(self) -> list[PermissionChange]:
        return [c for c in self.permission_changes if c.change_type == "escalated"]

    @property
    def removed_permissions(self) -> list[PermissionChange]:
        return [c for c in self.permission_changes if c.change_type == "removed"]

    @property
    def high_risk_additions_count(self) -> int:
        return sum(
            1 for c in self.permission_changes
            if c.change_type in ("added", "escalated") and c.risk == "high"
        )


@dataclass
class PackageDiff:
    """Full diff between two versions of an extension package."""

    manifest_diff: ManifestDiff
    size_diff: Optional[SizeDiff] = None
    file_diff: Optional[FileDiff] = None
    warnings: list[str] = field(default_factory=list)

    @property
    def permission_summary(self) -> str:
        return self.manifest_diff.permission_summary

    @property
    def is_suspicious_update(self) -> bool:
        """True if high-risk combined signals occur (e.g. ownership change + new permissions)."""
        return (
            (self.manifest_diff.has_owner_change and self.manifest_diff.has_permission_creep)
            or self.manifest_diff.high_risk_additions_count > 0
            or (self.file_diff is not None and len(self.file_diff.suspicious_added_files) > 0)
        )


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #


def diff_manifests(
    old: ExtensionManifest,
    new: ExtensionManifest,
    dictionary: RiskDictionary | None = None,
) -> ManifestDiff:
    """Compare two extension manifests for permission and metadata changes."""
    rd = dictionary or RiskDictionary.load()
    perm_changes = _compute_permission_changes(old, new, rd)
    meta_changes = _compute_metadata_changes(old, new)

    additions = [c for c in perm_changes if c.change_type == "added"]
    escalations = [c for c in perm_changes if c.change_type == "escalated"]
    high_risks = [c for c in (additions + escalations) if c.risk == "high"]

    has_creep = bool(additions or escalations)
    summary = _format_permission_summary(len(additions), len(escalations), len(high_risks))

    has_owner = any(
        m.field_name in ("publisher", "author") and m.severity in (SEV_CRITICAL, SEV_HIGH)
        for m in meta_changes
    )

    return ManifestDiff(
        old_version=old.version,
        new_version=new.version,
        permission_changes=perm_changes,
        metadata_changes=meta_changes,
        permission_summary=summary,
        has_owner_change=has_owner,
        has_permission_creep=has_creep,
    )


def diff_packages(
    old_pkg: ExtractedPackage,
    new_pkg: ExtractedPackage,
    old_manifest: ExtensionManifest | None = None,
    new_manifest: ExtensionManifest | None = None,
    dictionary: RiskDictionary | None = None,
    *,
    size_threshold_percent: float = 50.0,
    size_threshold_bytes: int = 50 * 1024,
) -> PackageDiff:
    warnings: list[str] = []
    if old_manifest is not None:
        m_old = old_manifest
    else:
        try:
            m_old = load_manifest(old_pkg)
        except Exception as exc:
            warnings.append(f"old package manifest error: {exc}")
            m_old = ExtensionManifest(kind="unknown", manifest_path="", warnings=[str(exc)])

    if new_manifest is not None:
        m_new = new_manifest
    else:
        try:
            m_new = load_manifest(new_pkg)
        except Exception as exc:
            warnings.append(f"new package manifest error: {exc}")
            m_new = ExtensionManifest(kind="unknown", manifest_path="", warnings=[str(exc)])

    m_diff = diff_manifests(m_old, m_new, dictionary=dictionary)

    size_d = _compute_size_diff(
        old_pkg.package_size,
        new_pkg.package_size,
        threshold_percent=size_threshold_percent,
        threshold_bytes=size_threshold_bytes,
    )
    file_d = _compute_file_diff(old_pkg, new_pkg)

    warnings.extend(m_old.warnings)
    warnings.extend(m_new.warnings)
    return PackageDiff(
        manifest_diff=m_diff,
        size_diff=size_d,
        file_diff=file_d,
        warnings=warnings,
    )


def diff_files(
    old_path: str | os.PathLike[str],
    new_path: str | os.PathLike[str],
    dictionary: RiskDictionary | None = None,
    *,
    size_threshold_percent: float = 50.0,
    size_threshold_bytes: int = 50 * 1024,
) -> PackageDiff:
    """Unpack two package archives and compute full version diff."""
    with unpack(old_path) as old_pkg, unpack(new_path) as new_pkg:
        return diff_packages(
            old_pkg,
            new_pkg,
            dictionary=dictionary,
            size_threshold_percent=size_threshold_percent,
            size_threshold_bytes=size_threshold_bytes,
        )


# --------------------------------------------------------------------------- #
# Permission Diff Computation
# --------------------------------------------------------------------------- #


def _compute_permission_changes(
    old: ExtensionManifest,
    new: ExtensionManifest,
    rd: RiskDictionary,
) -> list[PermissionChange]:
    changes: list[PermissionChange] = []

    # 1. API permissions (required and optional)
    old_req_perms = set(old.permissions)
    new_req_perms = set(new.permissions)
    old_opt_perms = set(old.optional_permissions)
    new_opt_perms = set(new.optional_permissions)

    # Escalated: was optional in old, now required in new
    escalated_perms = new_req_perms & old_opt_perms
    for perm in sorted(escalated_perms):
        entry = rd.permission(perm)
        changes.append(
            PermissionChange(
                subject=perm,
                category="permission",
                change_type="escalated",
                risk=entry.risk,
                explanation=f"Escalated from optional to required: {entry.explanation}",
                review=entry.review,
                source="permissions",
                old_status="optional",
                new_status="required",
                details="Previously requested at runtime with user prompt; now required on installation.",
            )
        )

    # Added required permissions (not in old required, and not an escalation from optional)
    added_req_perms = new_req_perms - old_req_perms - old_opt_perms
    for perm in sorted(added_req_perms):
        entry = rd.permission(perm)
        changes.append(
            PermissionChange(
                subject=perm,
                category="permission",
                change_type="added",
                risk=entry.risk,
                explanation=entry.explanation,
                review=entry.review,
                source="permissions",
                old_status=None,
                new_status="required",
            )
        )

    # Added optional permissions (brand new)
    added_opt_perms = new_opt_perms - old_opt_perms - old_req_perms
    for perm in sorted(added_opt_perms):
        entry = rd.permission(perm)
        changes.append(
            PermissionChange(
                subject=perm,
                category="permission",
                change_type="added",
                risk=entry.risk,
                explanation=f"[Optional] {entry.explanation}",
                review=entry.review,
                source="optional_permissions",
                old_status=None,
                new_status="optional",
            )
        )

    # Removed permissions
    removed_perms = (old_req_perms | old_opt_perms) - (new_req_perms | new_opt_perms)
    for perm in sorted(removed_perms):
        entry = rd.permission(perm)
        old_status = "required" if perm in old_req_perms else "optional"
        changes.append(
            PermissionChange(
                subject=perm,
                category="permission",
                change_type="removed",
                risk=entry.risk,
                explanation=f"Removed permission ({entry.explanation})",
                review=entry.review,
                source="permissions" if old_status == "required" else "optional_permissions",
                old_status=old_status,
                new_status=None,
            )
        )

    # 2. Host permissions (host_permissions, optional_host_permissions, content_scripts)
    old_req_hosts = set(old.host_permissions)
    new_req_hosts = set(new.host_permissions)
    old_opt_hosts = set(old.optional_host_permissions)
    new_opt_hosts = set(new.optional_host_permissions)

    old_cs_hosts = {m for cs in old.content_scripts for m in cs.matches}
    new_cs_hosts = {m for cs in new.content_scripts for m in cs.matches}

    # Content script matches also give host access to inject code
    all_old_active_hosts = old_req_hosts | old_cs_hosts
    all_new_active_hosts = new_req_hosts | new_cs_hosts

    # Escalated host: was optional, now required
    escalated_hosts = new_req_hosts & old_opt_hosts
    for host in sorted(escalated_hosts):
        entry = rd.host_pattern(host)
        changes.append(
            PermissionChange(
                subject=host,
                category="host_pattern",
                change_type="escalated",
                risk=entry.risk,
                explanation=f"Host access escalated from optional to required: {entry.explanation}",
                review=entry.review,
                source="host_permissions",
                old_status="optional",
                new_status="required",
                details="Previously optional host; now required without runtime grant.",
            )
        )

    # Added active host patterns
    added_hosts = all_new_active_hosts - all_old_active_hosts - old_opt_hosts
    for host in sorted(added_hosts):
        entry = rd.host_pattern(host)
        source = "host_permissions" if host in new_req_hosts else "content_scripts.matches"
        changes.append(
            PermissionChange(
                subject=host,
                category="host_pattern",
                change_type="added",
                risk=entry.risk,
                explanation=entry.explanation,
                review=entry.review,
                source=source,
                old_status=None,
                new_status="required",
            )
        )

    # Host pattern scope expansion (e.g. from specific domain to <all_urls> or *://*/*)
    old_broad = any(classify_host_pattern(h) in ("all_urls", "all_hosts") for h in all_old_active_hosts)
    new_broad_hosts = [h for h in added_hosts if classify_host_pattern(h) in ("all_urls", "all_hosts")]
    if not old_broad and new_broad_hosts:
        # Note: new_broad_hosts are already added to changes; mark them with escalation detail
        for i, change in enumerate(changes):
            if change.subject in new_broad_hosts and change.change_type == "added":
                changes[i] = PermissionChange(
                    subject=change.subject,
                    category=change.category,
                    change_type="escalated",
                    risk="high",
                    explanation=f"Host access broadened to all sites: {change.explanation}",
                    review=change.review,
                    source=change.source,
                    old_status="domain-restricted",
                    new_status="all-sites",
                    details="Previous version had restricted host access; new version accesses all websites.",
                )

    # Added optional hosts
    added_opt_hosts = new_opt_hosts - old_opt_hosts - all_old_active_hosts
    for host in sorted(added_opt_hosts):
        entry = rd.host_pattern(host)
        changes.append(
            PermissionChange(
                subject=host,
                category="host_pattern",
                change_type="added",
                risk=entry.risk,
                explanation=f"[Optional] {entry.explanation}",
                review=entry.review,
                source="optional_host_permissions",
                old_status=None,
                new_status="optional",
            )
        )

    # Removed hosts
    removed_hosts = (all_old_active_hosts | old_opt_hosts) - (all_new_active_hosts | new_opt_hosts)
    for host in sorted(removed_hosts):
        entry = rd.host_pattern(host)
        changes.append(
            PermissionChange(
                subject=host,
                category="host_pattern",
                change_type="removed",
                risk=entry.risk,
                explanation=f"Removed host access ({entry.explanation})",
                review=entry.review,
                source="host_permissions",
                old_status="active",
                new_status=None,
            )
        )

    # 3. Editor (VS Code) activation events
    old_events = set(old.activation_events)
    new_events = set(new.activation_events)

    # Escalated: added "*" or "onStartupFinished" when previous version only had specific triggers
    old_has_startup = bool(old_events & {"*", "onStartupFinished"})
    new_added_events = new_events - old_events

    for event in sorted(new_added_events):
        entry = rd.activation_event(event)
        if not old_has_startup and event in ("*", "onStartupFinished"):
            changes.append(
                PermissionChange(
                    subject=event,
                    category="activation_event",
                    change_type="escalated",
                    risk="high",
                    explanation=f"Activation escalated to unconditional startup execution: {entry.explanation}",
                    review=entry.review,
                    source="activation_events",
                    old_status="demand-activated",
                    new_status="startup-activated",
                    details="Extension now runs automatically on editor launch instead of on-demand.",
                )
            )
        else:
            changes.append(
                PermissionChange(
                    subject=event,
                    category="activation_event",
                    change_type="added",
                    risk=entry.risk,
                    explanation=entry.explanation,
                    review=entry.review,
                    source="activation_events",
                    old_status=None,
                    new_status="active",
                )
            )

    for event in sorted(old_events - new_events):
        entry = rd.activation_event(event)
        changes.append(
            PermissionChange(
                subject=event,
                category="activation_event",
                change_type="removed",
                risk=entry.risk,
                explanation=f"Removed activation event ({entry.explanation})",
                review=entry.review,
                source="activation_events",
                old_status="active",
                new_status=None,
            )
        )

    return changes


def _format_permission_summary(additions_count: int, escalations_count: int, high_risk_count: int) -> str:
    """Format single-line summary e.g. 'Permission creep: 3 additions, 1 high risk'."""
    total_increases = additions_count + escalations_count
    if total_increases == 0:
        return "No permission creep detected"

    parts = []
    if additions_count > 0:
        parts.append(f"{additions_count} addition{'s' if additions_count != 1 else ''}")
    if escalations_count > 0:
        parts.append(f"{escalations_count} escalation{'s' if escalations_count != 1 else ''}")

    joined = ", ".join(parts)
    hr_part = f"{high_risk_count} high risk" if high_risk_count > 0 else "0 high risk"
    return f"Permission creep: {joined}, {hr_part}"


# --------------------------------------------------------------------------- #
# Metadata Diff Computation
# --------------------------------------------------------------------------- #


def _compute_metadata_changes(
    old: ExtensionManifest,
    new: ExtensionManifest,
) -> list[MetadataChange]:
    changes: list[MetadataChange] = []

    # 1. Publisher (crucial signal for ownership change / extension sale)
    if old.publisher != new.publisher:
        changes.append(
            MetadataChange(
                field_name="publisher",
                old_value=old.publisher,
                new_value=new.publisher,
                severity=SEV_CRITICAL,
                description=(
                    f"Publisher identity changed from {old.publisher!r} to {new.publisher!r}. "
                    "Possible ownership transfer, account takeover, or maintainer handover."
                ),
            )
        )

    # 2. Author / Author email / Author URL
    if old.author != new.author:
        changes.append(
            MetadataChange(
                field_name="author",
                old_value=old.author,
                new_value=new.author,
                severity=SEV_HIGH if old.author is not None else SEV_MEDIUM,
                description=f"Author changed from {old.author!r} to {new.author!r}.",
            )
        )

    if old.author_email != new.author_email:
        changes.append(
            MetadataChange(
                field_name="author_email",
                old_value=old.author_email,
                new_value=new.author_email,
                severity=SEV_HIGH if old.author_email is not None else SEV_LOW,
                description=f"Author contact email changed from {old.author_email!r} to {new.author_email!r}.",
            )
        )

    if old.author_url != new.author_url:
        changes.append(
            MetadataChange(
                field_name="author_url",
                old_value=old.author_url,
                new_value=new.author_url,
                severity=SEV_MEDIUM,
                description=f"Author web URL changed from {old.author_url!r} to {new.author_url!r}.",
            )
        )

    # 3. Homepage & Bugs URL
    if old.homepage != new.homepage:
        changes.append(
            MetadataChange(
                field_name="homepage",
                old_value=old.homepage,
                new_value=new.homepage,
                severity=SEV_MEDIUM,
                description=f"Homepage URL changed from {old.homepage!r} to {new.homepage!r}.",
            )
        )

    if old.bugs_url != new.bugs_url:
        changes.append(
            MetadataChange(
                field_name="bugs_url",
                old_value=old.bugs_url,
                new_value=new.bugs_url,
                severity=SEV_LOW,
                description=f"Bugs tracker URL changed from {old.bugs_url!r} to {new.bugs_url!r}.",
            )
        )

    # 4. Repository URL
    if old.repository != new.repository:
        changes.append(
            MetadataChange(
                field_name="repository",
                old_value=old.repository,
                new_value=new.repository,
                severity=SEV_HIGH if old.repository is not None else SEV_MEDIUM,
                description=f"Source repository changed from {old.repository!r} to {new.repository!r}.",
            )
        )

    # 5. Extension ID (if changed unexpectedly)
    if old.extension_id and new.extension_id and old.extension_id != new.extension_id:
        changes.append(
            MetadataChange(
                field_name="extension_id",
                old_value=old.extension_id,
                new_value=new.extension_id,
                severity=SEV_CRITICAL,
                description=f"Extension ID changed from {old.extension_id!r} to {new.extension_id!r}.",
            )
        )

    # 6. Update URL
    if old.update_url != new.update_url:
        changes.append(
            MetadataChange(
                field_name="update_url",
                old_value=old.update_url,
                new_value=new.update_url,
                severity=SEV_HIGH,
                description=f"Auto-update URL changed from {old.update_url!r} to {new.update_url!r}.",
            )
        )

    return changes


# --------------------------------------------------------------------------- #
# Size and File Diff Computation
# --------------------------------------------------------------------------- #

_SUSPICIOUS_EXTENSIONS = (
    ".exe", ".dll", ".so", ".dylib", ".bin", ".bat", ".cmd", ".ps1", ".vbs", ".sh"
)


def _compute_size_diff(
    old_bytes: int,
    new_bytes: int,
    *,
    threshold_percent: float,
    threshold_bytes: int,
) -> SizeDiff:
    diff_bytes = new_bytes - old_bytes
    if old_bytes > 0:
        percent = (diff_bytes / old_bytes) * 100.0
    else:
        percent = 100.0 if new_bytes > 0 else 0.0

    is_large = (
        abs(percent) >= threshold_percent
        and abs(diff_bytes) >= threshold_bytes
    )

    sign = "+" if diff_bytes > 0 else ""
    summary = (
        f"Package size: {old_bytes:,} -> {new_bytes:,} bytes "
        f"({sign}{diff_bytes:,} bytes, {sign}{percent:.1f}%)"
    )
    if is_large:
        summary += " [LARGE CHANGE]"

    return SizeDiff(
        old_bytes=old_bytes,
        new_bytes=new_bytes,
        diff_bytes=diff_bytes,
        percent_change=percent,
        is_large_change=is_large,
        summary=summary,
    )


def _compute_file_diff(
    old_pkg: ExtractedPackage,
    new_pkg: ExtractedPackage,
) -> FileDiff:
    old_hashes = {f.path: f.sha256 for f in old_pkg.files}
    new_hashes = {f.path: f.sha256 for f in new_pkg.files}

    old_paths = set(old_hashes)
    new_paths = set(new_hashes)

    added = sorted(new_paths - old_paths)
    removed = sorted(old_paths - new_paths)
    common = old_paths & new_paths
    modified = sorted(p for p in common if old_hashes[p] != new_hashes[p])

    suspicious_added = [
        p for p in added
        if p.lower().endswith(_SUSPICIOUS_EXTENSIONS)
        or Path(p).name.startswith(".")
    ]

    return FileDiff(
        added_files=added,
        removed_files=removed,
        modified_files=modified,
        suspicious_added_files=suspicious_added,
    )
