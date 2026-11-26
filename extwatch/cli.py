"""Command-line interface for ExtWatch.

Commands:
- extwatch analyze <file> [--json] [--db <path>]
- extwatch diff <old> <new> [--json]
- extwatch watch <watchlist.yaml> [--json] [--db <path>]
- extwatch backtest [--dir <path>] [--json]
- extwatch dashboard [--host 127.0.0.1] [--port 8000] [--db <path>]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Optional

from .advanced_analysis import AdvancedAnalysisResult, analyze_advanced
from .backtest import run_backtest_suite
from .backtest_cases import generate_synthetic_test_cases
from .diff import diff_files, diff_manifests
from .explainer import HybridExplainer, TemplateExplainer, build_structured_assessment
from .manifest import load_manifest
from .risk import RiskDictionary
from .scoring import calculate_risk_score
from .static_analysis import analyze_package, diff_code_analysis
from .storage import HistoryStore
from .unpack import unpack
from .watchlist import Watchlist, check_watchlist

DEFAULT_DB_PATH = Path.home() / ".extwatch" / "history.db"


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="extwatch",
        description="ExtWatch: Defensive risk monitoring for browser and editor extensions.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # 1. analyze <file>
    p_analyze = subparsers.add_parser("analyze", help="Analyze an extension package file.")
    p_analyze.add_argument("file", help="Path to extension package (.crx, .zip, .xpi, .vsix).")
    p_analyze.add_argument("--json", action="store_true", help="Output results in JSON format.")
    p_analyze.add_argument("--db", default=str(DEFAULT_DB_PATH), help="Path to SQLite history database.")
    p_analyze.add_argument("--ai", action="store_true", help="Enable local AI explanation (auto-detects Ollama with fallback).")
    p_analyze.add_argument("--model", default=None, help="Specific local Ollama model to use.")

    # 2. diff <old> <new>
    p_diff = subparsers.add_parser("diff", help="Diff two extension versions.")
    p_diff.add_argument("old", help="Path to previous version package.")
    p_diff.add_argument("new", help="Path to new version package.")
    p_diff.add_argument("--json", action="store_true", help="Output results in JSON format.")
    p_diff.add_argument("--ai", action="store_true", help="Enable local AI explanation (auto-detects Ollama with fallback).")
    p_diff.add_argument("--model", default=None, help="Specific local Ollama model to use.")

    # 3. watch <watchlist>
    p_watch = subparsers.add_parser("watch", help="Check extensions on a watchlist for updates.")
    p_watch.add_argument("watchlist", help="Path to watchlist YAML file.")
    p_watch.add_argument("--json", action="store_true", help="Output results in JSON format.")
    p_watch.add_argument("--db", default=str(DEFAULT_DB_PATH), help="Path to SQLite history database.")
    p_watch.add_argument("--ai", action="store_true", help="Enable local AI explanation (auto-detects Ollama with fallback).")
    p_watch.add_argument("--model", default=None, help="Specific local Ollama model to use.")

    # 4. backtest
    p_backtest = subparsers.add_parser("backtest", help="Run the synthetic back-test harness.")
    p_backtest.add_argument("--dir", default=None, help="Directory to store synthetic test archives.")
    p_backtest.add_argument("--json", action="store_true", help="Output report in JSON format.")

    # 5. dashboard
    p_dash = subparsers.add_parser("dashboard", help="Start the minimal local web dashboard.")
    p_dash.add_argument("--host", default="127.0.0.1", help="Host address to bind.")
    p_dash.add_argument("--port", type=int, default=8000, help="Port to bind.")
    p_dash.add_argument("--db", default=str(DEFAULT_DB_PATH), help="Path to SQLite history database.")

    args = parser.parse_args(argv)

    if args.command == "analyze":
        return cmd_analyze(args.file, is_json=args.json, db_path=args.db, use_ai=args.ai, model=args.model)
    elif args.command == "diff":
        return cmd_diff(args.old, args.new, is_json=args.json, use_ai=args.ai, model=args.model)
    elif args.command == "watch":
        return cmd_watch(args.watchlist, is_json=args.json, db_path=args.db, use_ai=args.ai, model=args.model)
    elif args.command == "backtest":
        return cmd_backtest(target_dir=args.dir, is_json=args.json)
    elif args.command == "dashboard":
        return cmd_dashboard(host=args.host, port=args.port, db_path=args.db)

    return 0


# --------------------------------------------------------------------------- #
# Command Handlers
# --------------------------------------------------------------------------- #


def cmd_analyze(
    file_path: str,
    is_json: bool = False,
    db_path: Optional[str] = None,
    use_ai: bool = False,
    model: Optional[str] = None,
) -> int:
    path = Path(file_path)
    if not path.is_file():
        print(f"Error: file not found: {path}", file=sys.stderr)
        return 1

    rd = RiskDictionary.load()
    ai_active = use_ai or bool(os.environ.get("EXTWATCH_AI"))
    exp = HybridExplainer(use_ai=ai_active, model=model)

    with unpack(path) as pkg:
        manifest = load_manifest(pkg)
        code_res = analyze_package(pkg)
        adv_res = analyze_advanced(pkg, manifest, code_res)

        # Check DB for previous version if db_path provided
        prev_stored = None
        m_diff = None
        code_diff = None
        store = None
        if db_path:
            p = Path(db_path)
            p.parent.mkdir(parents=True, exist_ok=True)
            store = HistoryStore(p)
            ext_id = manifest.extension_id or manifest.name or "unknown"
            prev_stored = store.get_latest_version(ext_id)
            if prev_stored and prev_stored.version != manifest.version:
                old_m = prev_stored.to_manifest()
                old_c = prev_stored.to_code_analysis()
                m_diff = diff_manifests(old_m, manifest, dictionary=rd)
                code_diff = diff_code_analysis(old_c, code_res)

        risk_score = calculate_risk_score(
            manifest_diff=m_diff,
            code_diff=code_diff,
            current_code_analysis=code_res,
            advanced_analysis=adv_res,
        )

        assessment = build_structured_assessment(
            extension_id=manifest.extension_id or manifest.name or "unknown",
            new_version=manifest.version or "0.0",
            old_version=prev_stored.version if prev_stored else None,
            risk_score=risk_score,
            manifest_diff=m_diff,
            code_diff=code_diff,
        )
        alert_res = exp.explain(assessment)

        if store:
            store.record_version(
                manifest=manifest,
                code_result=code_res,
                package_sha256=pkg.package_sha256,
                package_size=pkg.package_size,
                score=risk_score.score,
                risk_level=risk_score.risk_level,
            )

    if is_json:
        data = {
            "extension_id": assessment.extension_id,
            "version": assessment.new_version,
            "score": risk_score.score,
            "risk_level": risk_score.risk_level,
            "is_alert": risk_score.is_alert,
            "summary": risk_score.summary,
            "referenced_hosts": sorted(code_res.referenced_hosts),
            "findings_count": len(code_res.findings),
            "findings": [f.to_dict() for f in code_res.findings],
            "advanced_analysis": adv_res.to_dict(),
            "alert_text": alert_res.alert_text,
            "explainer_provider": alert_res.provider,
            "is_validated": alert_res.is_validated,
        }
        print(json.dumps(data, indent=2))
    else:
        if alert_res.provider.startswith("ollama:"):
            print(f"[{alert_res.provider.upper()} - VALIDATED EVIDENCE]")
        print(alert_res.alert_text)
        _print_advanced_summary(adv_res)

    return 0


def cmd_diff(
    old_path: str,
    new_path: str,
    is_json: bool = False,
    use_ai: bool = False,
    model: Optional[str] = None,
) -> int:
    p_old = Path(old_path)
    p_new = Path(new_path)
    if not p_old.is_file() or not p_new.is_file():
        print(f"Error: package files must exist: {p_old}, {p_new}", file=sys.stderr)
        return 1

    rd = RiskDictionary.load()
    ai_active = use_ai or bool(os.environ.get("EXTWATCH_AI"))
    exp = HybridExplainer(use_ai=ai_active, model=model)

    pdiff = diff_files(p_old, p_new, dictionary=rd)

    with unpack(p_old) as pkg_old, unpack(p_new) as pkg_new:
        code_old = analyze_package(pkg_old)
        code_new = analyze_package(pkg_new)
        code_diff = diff_code_analysis(code_old, code_new)
        new_manifest = load_manifest(pkg_new)
        adv_new = analyze_advanced(pkg_new, new_manifest, code_new)

    risk_score = calculate_risk_score(
        package_diff=pdiff,
        code_diff=code_diff,
        current_code_analysis=code_new,
        advanced_analysis=adv_new,
    )

    assessment = build_structured_assessment(
        extension_id=pdiff.manifest_diff.old_version or "extension",
        new_version=pdiff.manifest_diff.new_version or "new",
        old_version=pdiff.manifest_diff.old_version,
        risk_score=risk_score,
        manifest_diff=pdiff.manifest_diff,
        code_diff=code_diff,
        package_diff=pdiff,
    )
    alert_res = exp.explain(assessment)

    if is_json:
        data = {
            "old_version": pdiff.manifest_diff.old_version,
            "new_version": pdiff.manifest_diff.new_version,
            "score": risk_score.score,
            "risk_level": risk_score.risk_level,
            "is_alert": risk_score.is_alert,
            "permission_summary": pdiff.permission_summary,
            "metadata_changes": [asdict(m) for m in pdiff.manifest_diff.metadata_changes],
            "new_hosts": sorted(code_diff.new_hosts),
            "new_findings": [f.to_dict() for f in code_diff.new_findings],
            "advanced_analysis": adv_new.to_dict(),
            "alert_text": alert_res.alert_text,
            "explainer_provider": alert_res.provider,
            "is_validated": alert_res.is_validated,
        }
        print(json.dumps(data, indent=2))
    else:
        if alert_res.provider.startswith("ollama:"):
            print(f"[{alert_res.provider.upper()} - VALIDATED EVIDENCE]")
        print(alert_res.alert_text)
        _print_advanced_summary(adv_new)

    return 0


def cmd_watch(
    watchlist_path: str,
    is_json: bool = False,
    db_path: Optional[str] = None,
    use_ai: bool = False,
    model: Optional[str] = None,
) -> int:
    p = Path(watchlist_path)
    if not p.is_file():
        print(f"Error: watchlist file not found: {p}", file=sys.stderr)
        return 1

    wl = Watchlist.load(p)
    db_file = Path(db_path or DEFAULT_DB_PATH)
    db_file.parent.mkdir(parents=True, exist_ok=True)
    store = HistoryStore(db_file)

    ai_active = use_ai or bool(os.environ.get("EXTWATCH_AI"))
    exp = HybridExplainer(use_ai=ai_active, model=model)
    results = check_watchlist(wl, store, explainer=exp)

    if is_json:
        data = [asdict(r) for r in results]
        print(json.dumps(data, indent=2))
    else:
        print("\n" + "=" * 65)
        print(f"EXTWATCH WATCHLIST CHECK ({len(results)} extensions)")
        print("=" * 65)
        for r in results:
            tag = f"[{r.status.upper()}]"
            ver = f"v{r.new_version}" if r.new_version else "unknown"
            score_str = f"Score: {r.score}/100 ({r.risk_level})" if r.score is not None else ""
            print(f"{tag:<20} {r.extension_id:<32} {ver:<10} {score_str}")
            if r.status == "new_version_alert" and r.alert_text:
                print("\n" + r.alert_text + "\n" + "-" * 65)
        print("=" * 65 + "\n")

    return 0


def cmd_backtest(target_dir: Optional[str] = None, is_json: bool = False) -> int:
    import tempfile
    td = Path(target_dir) if target_dir else Path(tempfile.mkdtemp(prefix="extwatch-backtest-"))
    cases = generate_synthetic_test_cases(td)
    report = run_backtest_suite(cases)

    if is_json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        report.print_summary()

    return 0


def cmd_dashboard(host: str = "127.0.0.1", port: int = 8000, db_path: Optional[str] = None) -> int:
    from .dashboard import run_dashboard
    p = Path(db_path or DEFAULT_DB_PATH)
    p.parent.mkdir(parents=True, exist_ok=True)
    run_dashboard(p, host=host, port=port)
    return 0


def _print_advanced_summary(adv: AdvancedAnalysisResult) -> None:
    """Print advanced intelligence sections (Dataflow, Sleeper, Least-Privilege)."""
    if adv.dataflow_chains:
        print("\n[DATAFLOW & TAINT CHAINS]")
        for c in adv.dataflow_chains:
            print(f"  - [{c.confidence.upper()}] {c.chain_type}: {c.description}")

    if adv.sleeper_signals:
        print("\n[SLEEPER & ANTI-ANALYSIS SIGNALS]")
        for s in adv.sleeper_signals:
            print(f"  - [{s.severity.upper()}] {s.rule_name} ({s.file}:{s.line}): {s.description}")

    if adv.privilege_audit:
        pa = adv.privilege_audit
        print(f"\n[LEAST-PRIVILEGE AUDIT] Hygiene Score: {pa.hygiene_score}/100")
        print(f"  - Summary: {pa.summary}")
        if pa.unused_declared_permissions:
            print(f"  - Unused/Staged Permissions: {', '.join(pa.unused_declared_permissions)}")
        if pa.shadow_capabilities:
            print(f"  - Permissionless Shadow Capabilities: {', '.join(pa.shadow_capabilities)}")


if __name__ == "__main__":
    sys.exit(main())
