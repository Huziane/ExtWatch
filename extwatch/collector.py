"""Conservative extension collectors: local files and Open VSX API.

DEFENSIVE ONLY:
- Local files collector (default, air-gapped, used for testing and local analysis).
- Open VSX public API collector with strict rate limiting, caching, timeouts,
  and descriptive User-Agent.
- NO store scraping, NO bulk crawling.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

USER_AGENT = "ExtWatch/0.1.0 (Defensive Extension Risk Monitor; non-commercial student research)"
OPEN_VSX_API_BASE = "https://open-vsx.org/api"
DEFAULT_REQUEST_TIMEOUT = 15.0  # seconds
DEFAULT_RATE_LIMIT_DELAY = 1.0  # seconds between HTTP calls


@dataclass(frozen=True)
class CollectorResult:
    """The result of fetching an extension package."""

    extension_id: str
    version: str
    package_path: Path
    package_sha256: str
    package_size: int
    source: str  # "local", "open-vsx"
    metadata: dict[str, Any] = field(default_factory=dict)


class CollectorInterface(ABC):
    """Abstract interface for fetching extension packages."""

    @abstractmethod
    def fetch_latest(self, extension_id: str) -> Optional[CollectorResult]:
        """Fetch the latest available version of an extension."""
        ...

    @abstractmethod
    def fetch_version(self, extension_id: str, version: str) -> Optional[CollectorResult]:
        """Fetch a specific version of an extension."""
        ...


# --------------------------------------------------------------------------- #
# 1. Local Files Collector (Default)
# --------------------------------------------------------------------------- #


class LocalCollector(CollectorInterface):
    """Collects packages from a local directory.

    Searches for files matching:
    - `<extension_id>-<version>.<ext>`
    - `<extension_id>.<ext>`
    Supported extensions: .crx, .zip, .xpi, .vsix
    """

    SUPPORTED_EXTS = {".crx", ".zip", ".xpi", ".vsix"}

    def __init__(self, directory: str | Path):
        self.directory = Path(directory)

    def fetch_latest(self, extension_id: str) -> Optional[CollectorResult]:
        if not self.directory.exists():
            return None

        candidates: list[Path] = []
        for file_path in self.directory.iterdir():
            if not file_path.is_file() or file_path.suffix.lower() not in self.SUPPORTED_EXTS:
                continue
            name = file_path.stem
            if name == extension_id or name.startswith(f"{extension_id}-") or name.startswith(f"{extension_id}_"):
                candidates.append(file_path)

        if not candidates:
            return None

        # Sort by mtime descending to get latest file
        candidates.sort(key=lambda p: p.stat().st_mtime, reverse=True)
        chosen = candidates[0]
        return self._build_result(extension_id, chosen)

    def fetch_version(self, extension_id: str, version: str) -> Optional[CollectorResult]:
        if not self.directory.exists():
            return None

        for ext in self.SUPPORTED_EXTS:
            for sep in ("-", "_"):
                target = self.directory / f"{extension_id}{sep}{version}{ext}"
                if target.is_file():
                    return self._build_result(extension_id, target, version=version)

        return None

    def _build_result(self, extension_id: str, file_path: Path, version: Optional[str] = None) -> CollectorResult:
        data = file_path.read_bytes()
        sha256 = hashlib.sha256(data).hexdigest()

        # Try to infer version from filename if not provided
        v = version
        if not v:
            stem = file_path.stem
            if stem.startswith(f"{extension_id}-"):
                v = stem[len(extension_id) + 1 :]
            elif stem.startswith(f"{extension_id}_"):
                v = stem[len(extension_id) + 1 :]
            else:
                v = "local"

        return CollectorResult(
            extension_id=extension_id,
            version=v,
            package_path=file_path,
            package_sha256=sha256,
            package_size=len(data),
            source="local",
        )


# --------------------------------------------------------------------------- #
# 2. Open VSX Collector (Conservative, Rate-Limited, Cached)
# --------------------------------------------------------------------------- #


class OpenVSXCollector(CollectorInterface):
    """Fetches VS Code extensions from Open VSX using its documented public API.

    Safety controls:
    - Conservative: only requests explicit extension IDs (no crawling).
    - Rate-limiting: enforces minimum delay between API requests.
    - Caching: downloaded VSIX files are cached locally by SHA256/version.
    - Descriptive User-Agent.
    """

    def __init__(
        self,
        cache_dir: Optional[str | Path] = None,
        rate_limit_delay: float = DEFAULT_RATE_LIMIT_DELAY,
        timeout: float = DEFAULT_REQUEST_TIMEOUT,
        api_base: str = OPEN_VSX_API_BASE,
    ):
        self.cache_dir = Path(cache_dir or Path.home() / ".cache" / "extwatch" / "open-vsx")
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.rate_limit_delay = rate_limit_delay
        self.timeout = timeout
        self.api_base = api_base.rstrip("/")
        self._last_request_time: float = 0.0

    def _rate_limit(self) -> None:
        elapsed = time.monotonic() - self._last_request_time
        if elapsed < self.rate_limit_delay:
            time.sleep(self.rate_limit_delay - elapsed)
        self._last_request_time = time.monotonic()

    def _http_get_json(self, url: str) -> Optional[dict[str, Any]]:
        self._rate_limit()
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                data = resp.read()
                return json.loads(data.decode("utf-8"))
        except (urllib.error.HTTPError, urllib.error.URLError, json.JSONDecodeError, OSError):
            return None

    def _http_download_file(self, url: str, dest_path: Path) -> bool:
        self._rate_limit()
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "application/octet-stream",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                data = resp.read()
                dest_path.write_bytes(data)
                return True
        except (urllib.error.HTTPError, urllib.error.URLError, OSError):
            return False

    def fetch_latest(self, extension_id: str) -> Optional[CollectorResult]:
        parts = extension_id.split(".", 1)
        if len(parts) != 2:
            return None
        namespace, name = parts
        url = f"{self.api_base}/{namespace}/{name}"
        meta = self._http_get_json(url)
        if not meta or "version" not in meta:
            return None

        latest_version = meta["version"]
        return self._fetch_vsix(namespace, name, latest_version, meta)

    def fetch_version(self, extension_id: str, version: str) -> Optional[CollectorResult]:
        parts = extension_id.split(".", 1)
        if len(parts) != 2:
            return None
        namespace, name = parts
        url = f"{self.api_base}/{namespace}/{name}/{version}"
        meta = self._http_get_json(url)
        if not meta:
            return None

        return self._fetch_vsix(namespace, name, version, meta)

    def _fetch_vsix(
        self,
        namespace: str,
        name: str,
        version: str,
        meta: dict[str, Any],
    ) -> Optional[CollectorResult]:
        ext_id = f"{namespace}.{name}"
        cached_file = self.cache_dir / f"{ext_id}-{version}.vsix"

        if not cached_file.exists():
            download_url = meta.get("files", {}).get("download")
            if not download_url:
                download_url = f"{self.api_base}/{namespace}/{name}/{version}/file/{namespace}.{name}-{version}.vsix"

            success = self._http_download_file(download_url, cached_file)
            if not success or not cached_file.exists():
                return None

        data = cached_file.read_bytes()
        sha256 = hashlib.sha256(data).hexdigest()

        return CollectorResult(
            extension_id=ext_id,
            version=version,
            package_path=cached_file,
            package_sha256=sha256,
            package_size=len(data),
            source="open-vsx",
            metadata=meta,
        )
