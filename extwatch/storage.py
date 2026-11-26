"""SQLite history store for extension versions, manifests, diffs, and findings.

Automatically stores every analyzed version and retrieves the previous version
to compute version-over-version diffs.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .manifest import ExtensionManifest
from .static_analysis import CodeAnalysisResult, Evidence


@dataclass
class StoredVersion:
    """Historical record of an analyzed extension version."""

    extension_id: str
    version: str
    kind: str
    analyzed_at: str
    package_sha256: str
    package_size: int
    publisher: Optional[str]
    author: Optional[str]
    author_email: Optional[str]
    homepage: Optional[str]
    repository: Optional[str]
    manifest_data: dict[str, Any]
    findings_data: list[dict[str, Any]]
    referenced_hosts: list[str]
    score: int = 0
    risk_level: str = "LOW"

    def to_manifest(self) -> ExtensionManifest:
        from .manifest import parse_manifest_dict
        return parse_manifest_dict(self.manifest_data, self.kind)

    def to_code_analysis(self) -> CodeAnalysisResult:
        findings = [
            Evidence(
                id=f["id"],
                rule_name=f["rule_name"],
                severity=f["severity"],
                description=f["description"],
                file=f["file"],
                line=f["line"],
                excerpt=f["excerpt"],
                category=f.get("category", "code"),
            )
            for f in self.findings_data
        ]
        return CodeAnalysisResult(
            findings=findings,
            referenced_hosts=set(self.referenced_hosts),
            scanned_files_count=len({f.file for f in findings}),
            scanned_lines_count=0,
        )


class HistoryStore:
    """SQLite-backed history of analyzed extensions and versions."""

    def __init__(self, db_path: str | Path = ":memory:"):
        self.db_path = str(db_path)
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self.conn:
            self.conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS extensions (
                    extension_id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    name TEXT,
                    first_seen_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    latest_version TEXT
                );

                CREATE TABLE IF NOT EXISTS versions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    extension_id TEXT NOT NULL,
                    version TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    analyzed_at TEXT NOT NULL,
                    package_sha256 TEXT NOT NULL,
                    package_size INTEGER NOT NULL,
                    publisher TEXT,
                    author TEXT,
                    author_email TEXT,
                    homepage TEXT,
                    repository TEXT,
                    manifest_json TEXT NOT NULL,
                    findings_json TEXT NOT NULL,
                    hosts_json TEXT NOT NULL,
                    score INTEGER DEFAULT 0,
                    risk_level TEXT DEFAULT 'LOW',
                    UNIQUE(extension_id, version),
                    FOREIGN KEY(extension_id) REFERENCES extensions(extension_id)
                );

                CREATE INDEX IF NOT EXISTS idx_versions_ext
                ON versions(extension_id, analyzed_at DESC);
                """
            )

    def record_version(
        self,
        manifest: ExtensionManifest,
        code_result: CodeAnalysisResult,
        package_sha256: str,
        package_size: int,
        score: int = 0,
        risk_level: str = "LOW",
        analyzed_at: Optional[str] = None,
        extension_id: Optional[str] = None,
    ) -> StoredVersion:
        """Save an analyzed version into SQLite and update extension index."""
        ext_id = extension_id or manifest.extension_id or manifest.name or "unknown_extension"
        timestamp = analyzed_at or datetime.now(timezone.utc).isoformat()

        manifest_dict = manifest.to_dict()
        findings_list = [f.to_dict() for f in code_result.findings]
        hosts_list = sorted(code_result.referenced_hosts)

        with self.conn:
            # Upsert extension
            self.conn.execute(
                """
                INSERT INTO extensions (extension_id, kind, name, first_seen_at, last_seen_at, latest_version)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(extension_id) DO UPDATE SET
                    name = excluded.name,
                    last_seen_at = excluded.last_seen_at,
                    latest_version = excluded.latest_version
                """,
                (ext_id, manifest.kind, manifest.name, timestamp, timestamp, manifest.version or "0.0.0"),
            )

            # Insert or replace version
            self.conn.execute(
                """
                INSERT INTO versions (
                    extension_id, version, kind, analyzed_at,
                    package_sha256, package_size, publisher, author,
                    author_email, homepage, repository,
                    manifest_json, findings_json, hosts_json,
                    score, risk_level
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(extension_id, version) DO UPDATE SET
                    analyzed_at = excluded.analyzed_at,
                    package_sha256 = excluded.package_sha256,
                    package_size = excluded.package_size,
                    publisher = excluded.publisher,
                    author = excluded.author,
                    author_email = excluded.author_email,
                    homepage = excluded.homepage,
                    repository = excluded.repository,
                    manifest_json = excluded.manifest_json,
                    findings_json = excluded.findings_json,
                    hosts_json = excluded.hosts_json,
                    score = excluded.score,
                    risk_level = excluded.risk_level
                """,
                (
                    ext_id,
                    manifest.version or "0.0.0",
                    manifest.kind,
                    timestamp,
                    package_sha256,
                    package_size,
                    manifest.publisher,
                    manifest.author,
                    manifest.author_email,
                    manifest.homepage,
                    manifest.repository,
                    json.dumps(manifest_dict),
                    json.dumps(findings_list),
                    json.dumps(hosts_list),
                    score,
                    risk_level,
                ),
            )

        return StoredVersion(
            extension_id=ext_id,
            version=manifest.version or "0.0.0",
            kind=manifest.kind,
            analyzed_at=timestamp,
            package_sha256=package_sha256,
            package_size=package_size,
            publisher=manifest.publisher,
            author=manifest.author,
            author_email=manifest.author_email,
            homepage=manifest.homepage,
            repository=manifest.repository,
            manifest_data=manifest_dict,
            findings_data=findings_list,
            referenced_hosts=hosts_list,
            score=score,
            risk_level=risk_level,
        )

    def get_latest_version(self, extension_id: str) -> Optional[StoredVersion]:
        """Fetch the most recent analyzed version for an extension."""
        cur = self.conn.execute(
            """
            SELECT * FROM versions
            WHERE extension_id = ?
            ORDER BY id DESC
            LIMIT 1
            """,
            (extension_id,),
        )
        row = cur.fetchone()
        if not row:
            return None
        return self._row_to_version(row)

    def get_version(self, extension_id: str, version: str) -> Optional[StoredVersion]:
        """Fetch a specific version record."""
        cur = self.conn.execute(
            """
            SELECT * FROM versions
            WHERE extension_id = ? AND version = ?
            """,
            (extension_id, version),
        )
        row = cur.fetchone()
        if not row:
            return None
        return self._row_to_version(row)

    def list_versions(self, extension_id: str) -> list[StoredVersion]:
        """List all analyzed versions for an extension, oldest to newest."""
        cur = self.conn.execute(
            """
            SELECT * FROM versions
            WHERE extension_id = ?
            ORDER BY id ASC
            """,
            (extension_id,),
        )
        return [self._row_to_version(r) for r in cur.fetchall()]

    def list_extensions(self) -> list[dict[str, Any]]:
        """List all tracked extensions with their latest status."""
        cur = self.conn.execute(
            """
            SELECT e.extension_id, e.kind, e.name, e.first_seen_at, e.last_seen_at, e.latest_version,
                   v.score, v.risk_level
            FROM extensions e
            LEFT JOIN versions v ON e.extension_id = v.extension_id AND e.latest_version = v.version
            ORDER BY e.last_seen_at DESC
            """
        )
        return [dict(r) for r in cur.fetchall()]

    def close(self) -> None:
        self.conn.close()

    def _row_to_version(self, row: sqlite3.Row) -> StoredVersion:
        return StoredVersion(
            extension_id=row["extension_id"],
            version=row["version"],
            kind=row["kind"],
            analyzed_at=row["analyzed_at"],
            package_sha256=row["package_sha256"],
            package_size=row["package_size"],
            publisher=row["publisher"],
            author=row["author"],
            author_email=row["author_email"],
            homepage=row["homepage"],
            repository=row["repository"],
            manifest_data=json.loads(row["manifest_json"]),
            findings_data=json.loads(row["findings_json"]),
            referenced_hosts=json.loads(row["hosts_json"]),
            score=row["score"],
            risk_level=row["risk_level"],
        )
