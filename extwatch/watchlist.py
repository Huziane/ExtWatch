"""Watchlist definition and update checker.

Monitors a curated list of extensions for version updates, compares each
new release against historical SQLite records, computes risk scores, and
delivers explainable alerts.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import yaml

from .collector import CollectorInterface, LocalCollector, OpenVSXCollector
from .diff import diff_manifests
from .errors import ExtWatchError
from .explainer import ExplainerInterface, TemplateExplainer, build_structured_assessment
from .manifest import load_manifest
from .risk import RiskDictionary
from .scoring import RiskScore, calculate_risk_score
from .static_analysis import analyze_package, diff_code_analysis
from .storage import HistoryStore
from .unpack import unpack

DEFAULT_ALERT_THRESHOLD = 55  # Score >= 55 triggers an alert (HIGH / CRITICAL)


@dataclass(frozen=True)
class WatchedExtension:
    """One extension entry in the watchlist."""

    extension_id: str
    kind: str  # "browser" | "vscode"
    collector_type: str  # "local" | "open-vsx"
    local_dir: Optional[str] = None
    alert_threshold: int = DEFAULT_ALERT_THRESHOLD


@dataclass
class Watchlist:
    """Loaded watchlist configuration."""

    extensions: list[WatchedExtension] = field(default_factory=list)
    origin: str = "<memory>"

    @classmethod
    def load(cls, path: str | os.PathLike[str]) -> "Watchlist":
        p = Path(path)
        if not p.is_file():
            raise ExtWatchError(f"Watchlist file not found: {p}")
        text = p.read_text(encoding="utf-8")
        return cls.from_yaml(text, origin=str(p))

    @classmethod
    def from_yaml(cls, text: str, origin: str = "<string>") -> "Watchlist":
        try:
            doc = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise ExtWatchError(f"Invalid YAML in watchlist {origin}: {exc}") from exc

        if not isinstance(doc, dict):
            raise ExtWatchError(f"Watchlist {origin} must be a YAML mapping")

        ext_list = doc.get("extensions", [])
        if not isinstance(ext_list, list):
            raise ExtWatchError(f"Watchlist {origin} 'extensions' must be a list")

        watched: list[WatchedExtension] = []
        for item in ext_list:
            if not isinstance(item, dict) or "id" not in item:
                continue
            ext_id = str(item["id"])
            kind = str(item.get("kind", "vscode"))
            collector_type = str(item.get("collector", "local"))
            local_dir = item.get("local_dir")
            threshold = int(item.get("alert_threshold", DEFAULT_ALERT_THRESHOLD))
            watched.append(
                WatchedExtension(
                    extension_id=ext_id,
                    kind=kind,
                    collector_type=collector_type,
                    local_dir=local_dir,
                    alert_threshold=threshold,
                )
            )

        return cls(extensions=watched, origin=origin)


@dataclass
class WatchlistCheckResult:
    """Result of checking a watched extension for updates."""

    extension_id: str
    status: str  # "up_to_date" | "new_version_clean" | "new_version_alert" | "error"
    old_version: Optional[str] = None
    new_version: Optional[str] = None
    score: Optional[int] = None
    risk_level: Optional[str] = None
    alert_text: Optional[str] = None
    error_message: Optional[str] = None


def check_watchlist(
    watchlist: Watchlist,
    store: HistoryStore,
    collectors: Optional[dict[str, CollectorInterface]] = None,
    risk_dictionary: Optional[RiskDictionary] = None,
    explainer: Optional[ExplainerInterface] = None,
) -> list[WatchlistCheckResult]:
    """Check each extension on the watchlist, diff new versions, and alert."""
    rd = risk_dictionary or RiskDictionary.load()
    exp = explainer or TemplateExplainer()
    results: list[WatchlistCheckResult] = []

    # Default collectors if not provided
    active_collectors = dict(collectors or {})
    if "open-vsx" not in active_collectors:
        active_collectors["open-vsx"] = OpenVSXCollector()

    for item in watchlist.extensions:
        res = _check_one_extension(item, store, active_collectors, rd, exp)
        results.append(res)

    return results


def _check_one_extension(
    item: WatchedExtension,
    store: HistoryStore,
    collectors: dict[str, CollectorInterface],
    rd: RiskDictionary,
    exp: ExplainerInterface,
) -> WatchlistCheckResult:
    collector = collectors.get(item.collector_type)
    if not collector and item.collector_type == "local" and item.local_dir:
        collector = LocalCollector(item.local_dir)

    if not collector:
        return WatchlistCheckResult(
            extension_id=item.extension_id,
            status="error",
            error_message=f"No collector configured for type {item.collector_type!r}",
        )

    try:
        col_res = collector.fetch_latest(item.extension_id)
    except Exception as exc:
        return WatchlistCheckResult(
            extension_id=item.extension_id,
            status="error",
            error_message=f"Collector failed to fetch latest version: {exc}",
        )

    if not col_res:
        return WatchlistCheckResult(
            extension_id=item.extension_id,
            status="error",
            error_message="Extension not found by collector",
        )

    # Check previous version in SQLite store
    prev_stored = store.get_latest_version(item.extension_id)
    if prev_stored and prev_stored.version == col_res.version:
        # Same version already analyzed
        return WatchlistCheckResult(
            extension_id=item.extension_id,
            status="up_to_date",
            old_version=prev_stored.version,
            new_version=col_res.version,
            score=prev_stored.score,
            risk_level=prev_stored.risk_level,
        )

    # New version detected! Unpack and analyze
    try:
        with unpack(col_res.package_path) as pkg:
            manifest = load_manifest(pkg)
            code_res = analyze_package(pkg)

            # Compare with previous version if available
            m_diff = None
            code_diff = None
            if prev_stored:
                old_manifest = prev_stored.to_manifest()
                old_code = prev_stored.to_code_analysis()
                m_diff = diff_manifests(old_manifest, manifest, dictionary=rd)
                code_diff = diff_code_analysis(old_code, code_res)

            # Calculate deterministic risk score
            risk_score = calculate_risk_score(
                manifest_diff=m_diff,
                code_diff=code_diff,
                current_code_analysis=code_res,
            )

            # Generate structured explanation
            assessment = build_structured_assessment(
                extension_id=item.extension_id,
                new_version=col_res.version,
                old_version=prev_stored.version if prev_stored else None,
                risk_score=risk_score,
                manifest_diff=m_diff,
                code_diff=code_diff,
            )
            explain_res = exp.explain(assessment)

            # Save to SQLite history
            store.record_version(
                manifest=manifest,
                code_result=code_res,
                package_sha256=col_res.package_sha256,
                package_size=col_res.package_size,
                score=risk_score.score,
                risk_level=risk_score.risk_level,
                extension_id=item.extension_id,
            )

            status = "new_version_alert" if risk_score.score >= item.alert_threshold else "new_version_clean"
            return WatchlistCheckResult(
                extension_id=item.extension_id,
                status=status,
                old_version=prev_stored.version if prev_stored else None,
                new_version=col_res.version,
                score=risk_score.score,
                risk_level=risk_score.risk_level,
                alert_text=explain_res.alert_text,
            )

    except Exception as exc:
        return WatchlistCheckResult(
            extension_id=item.extension_id,
            status="error",
            error_message=f"Analysis failed: {exc}",
        )
