"""Tests for Phase 6: CLI commands, Backtest harness, and Local Dashboard."""

from __future__ import annotations

import io
import json
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from extwatch.backtest import run_backtest_suite
from extwatch.backtest_cases import generate_synthetic_test_cases
from extwatch.cli import main
from extwatch.dashboard import create_app
from extwatch.storage import HistoryStore
from tests.helpers import BROWSER_MV3, build_zip, js


# ---- 1. Back-test Harness Tests ------------------------------------------


def test_synthetic_backtest_harness(tmp_path: Path):
    cases_dir = tmp_path / "cases"
    cases = generate_synthetic_test_cases(cases_dir)
    assert len(cases) == 7

    report = run_backtest_suite(cases)
    # The 4 incident cases should trigger alerts (100% detection rate on synthetic benchmark)
    assert report.true_positives == 4
    assert report.false_negatives == 0
    assert report.detection_rate == 100.0

    # The 3 control cases should NOT trigger alerts (0% false positives)
    assert report.false_positives == 0
    assert report.true_negatives == 3
    assert report.false_positive_rate == 0.0

    rep_dict = report.to_dict()
    assert rep_dict["total_cases"] == 7
    assert len(rep_dict["case_results"]) == 7


# ---- 2. CLI Command Tests -----------------------------------------------


def test_cli_analyze_command(tmp_path: Path, capsys):
    pkg_file = tmp_path / "test.zip"
    pkg_file.write_bytes(build_zip([
        ("manifest.json", js(BROWSER_MV3)),
        ("main.js", b"console.log('clean');"),
    ]))
    db_file = tmp_path / "hist.db"

    # Human-readable output
    ret = main(["analyze", str(pkg_file), "--db", str(db_file)])
    assert ret == 0
    captured = capsys.readouterr()
    assert "EXTWATCH SECURITY ALERT" in captured.out or "Risk Rating" in captured.out

    # JSON output
    ret_json = main(["analyze", str(pkg_file), "--db", str(db_file), "--json"])
    assert ret_json == 0
    captured_json = capsys.readouterr()
    parsed = json.loads(captured_json.out)
    assert "score" in parsed
    assert "risk_level" in parsed


def test_cli_diff_command(tmp_path: Path, capsys):
    v1_file = tmp_path / "v1.zip"
    v1_file.write_bytes(build_zip([
        ("manifest.json", js({**BROWSER_MV3, "version": "1.0", "permissions": ["storage"]})),
    ]))
    v2_file = tmp_path / "v2.zip"
    v2_file.write_bytes(build_zip([
        ("manifest.json", js({**BROWSER_MV3, "version": "2.0", "permissions": ["storage", "cookies"]})),
    ]))

    # Diff in JSON mode
    ret = main(["diff", str(v1_file), str(v2_file), "--json"])
    assert ret == 0
    captured = capsys.readouterr()
    parsed = json.loads(captured.out)
    assert parsed["old_version"] == "1.0"
    assert parsed["new_version"] == "2.0"
    assert "cookies" in parsed["alert_text"]


def test_cli_watch_command(tmp_path: Path, capsys):
    pkg_dir = tmp_path / "repo"
    pkg_dir.mkdir()
    ext_id = "demo.pkg"

    pkg_file = pkg_dir / f"{ext_id}-1.0.zip"
    pkg_file.write_bytes(build_zip([
        ("manifest.json", js({**BROWSER_MV3, "name": ext_id, "version": "1.0"})),
    ]))

    wl_file = tmp_path / "watchlist.yaml"
    wl_file.write_text(
        f"""
        schema_version: 1
        extensions:
          - id: "{ext_id}"
            kind: "browser"
            collector: "local"
            local_dir: "{pkg_dir}"
        """
    )
    db_file = tmp_path / "watch.db"

    ret = main(["watch", str(wl_file), "--db", str(db_file), "--json"])
    assert ret == 0
    captured = capsys.readouterr()
    results = json.loads(captured.out)
    assert len(results) == 1
    assert results[0]["extension_id"] == ext_id
    assert results[0]["new_version"] == "1.0"


def test_cli_backtest_command(tmp_path: Path, capsys):
    out_dir = tmp_path / "backtest_out"
    ret = main(["backtest", "--dir", str(out_dir), "--json"])
    assert ret == 0
    captured = capsys.readouterr()
    rep = json.loads(captured.out)
    assert rep["total_cases"] == 7
    assert rep["detection_rate"] == 100.0


# ---- 3. Dashboard Web App Tests ------------------------------------------


def test_dashboard_api_and_html(tmp_path: Path):
    db_file = tmp_path / "dash.db"
    store = HistoryStore(db_file)

    # Ingest a version with findings
    from extwatch.manifest import parse_manifest_dict
    from extwatch.static_analysis import CodeAnalysisResult, Evidence

    m = parse_manifest_dict({**BROWSER_MV3, "name": "tracked-tool", "version": "1.5.0"}, "browser")
    code_res = CodeAnalysisResult(
        findings=[
            Evidence(
                id="ev_pass",
                rule_name="password_field_query",
                severity="high",
                description="Queries password field",
                file="login.js",
                line=25,
                excerpt="document.querySelector('input[type=password]')",
                category="sensitive_access",
            )
        ],
        referenced_hosts={"api.auth.org"},
    )
    store.record_version(m, code_res, package_sha256="sha123", package_size=4000, score=75, risk_level="HIGH")

    app = create_app(db_file)
    client = TestClient(app)

    # 1. Health check
    res_health = client.get("/api/health")
    assert res_health.status_code == 200
    assert res_health.json() == {"status": "ok", "version": "0.1.0"}

    # 2. HTML dashboard home
    res_html = client.get("/")
    assert res_html.status_code == 200
    assert "ExtWatch Security Dashboard" in res_html.text

    # 3. Extensions list API
    res_exts = client.get("/api/extensions")
    assert res_exts.status_code == 200
    exts_list = res_exts.json()
    assert len(exts_list) == 1
    assert exts_list[0]["name"] == "tracked-tool"
    assert exts_list[0]["score"] == 75
    assert exts_list[0]["risk_level"] == "HIGH"

    # 4. Extension detail API
    res_detail = client.get("/api/extensions/tracked-tool")
    assert res_detail.status_code == 200
    detail = res_detail.json()
    assert detail["extension_id"] == "tracked-tool"
    assert detail["latest_version"]["version"] == "1.5.0"
    assert len(detail["latest_version"]["findings_data"]) == 1
    assert detail["latest_version"]["findings_data"][0]["rule_name"] == "password_field_query"


def test_dashboard_upload_endpoint(tmp_path: Path):
    import io
    from tests.helpers import build_zip, js
    db_file = tmp_path / "dash_upload.db"
    app = create_app(db_file)
    client = TestClient(app)

    # 1. AI status endpoint
    res_ai = client.get("/api/status/ai")
    assert res_ai.status_code == 200
    assert "ollama_available" in res_ai.json()

    # 2. Upload test archive
    zip_bytes = build_zip([
        ("manifest.json", js({"manifest_version": 3, "name": "uploaded-test", "version": "1.0.0"})),
        ("background.js", b"console.log('hello');"),
    ])
    res_upload = client.post(
        "/api/upload",
        files={"file": ("uploaded.zip", io.BytesIO(zip_bytes), "application/zip")},
        data={"use_ai": "false"},
    )
    assert res_upload.status_code == 200
    data = res_upload.json()
    assert data["success"] is True
    assert data["name"] == "uploaded-test"
    assert data["version"] == "1.0.0"
    assert data["score"] == 0
    assert "alert_text" in data

