"""Tests for safe extraction. All archives are synthetic and built in memory."""

from __future__ import annotations

import stat
import warnings
import zipfile
from pathlib import Path

import pytest

from extwatch.errors import (
    ExtractionTimeoutError,
    MalformedArchiveError,
    UnsafeArchiveError,
    UnsupportedFormatError,
)
from extwatch.unpack import ExtractionLimits, unpack
from tests.helpers import BROWSER_MV3, VSCODE_PKG, build_zip, crx2, crx3, js


@pytest.fixture
def work(tmp_path: Path):
    """Return (write_package, extraction_parent)."""
    parent = tmp_path / "extract"
    parent.mkdir()

    def write(name: str, data: bytes) -> Path:
        p = tmp_path / name
        p.write_bytes(data)
        return p

    return write, parent


def _assert_nothing_left(parent: Path) -> None:
    assert list(parent.iterdir()) == [], "failed extraction must clean up"


# ---- happy paths ---------------------------------------------------------


def test_zip_xpi_extracts_files_with_hashes(work):
    write, parent = work
    pkg_path = write("ext.xpi", build_zip([("manifest.json", js(BROWSER_MV3)), ("lib/a.js", b"// inert")]))
    with unpack(pkg_path, dest_parent=parent) as pkg:
        assert pkg.container == "zip"
        assert pkg.file_paths == {"manifest.json", "lib/a.js"}
        assert len(pkg.package_sha256) == 64
        assert all(len(f.sha256) == 64 for f in pkg.files)
        assert (pkg.root / "lib" / "a.js").read_bytes() == b"// inert"
        root = pkg.root
    assert not root.exists(), "context manager must remove the temp folder"


@pytest.mark.parametrize("wrap,expected", [(crx3, "crx3"), (crx2, "crx2")])
def test_crx_header_is_skipped(work, wrap, expected):
    write, parent = work
    pkg_path = write("ext.crx", wrap(build_zip([("manifest.json", js(BROWSER_MV3))])))
    with unpack(pkg_path, dest_parent=parent) as pkg:
        assert pkg.container == expected
        assert pkg.file_paths == {"manifest.json"}


def test_vsix_layout(work):
    write, parent = work
    data = build_zip([
        ("extension.vsixmanifest", b"<PackageManifest/>"),
        ("extension/package.json", js(VSCODE_PKG)),
    ])
    with unpack(write("ext.vsix", data), dest_parent=parent) as pkg:
        assert "extension/package.json" in pkg.file_paths


def test_extracted_files_are_not_executable(work):
    write, parent = work
    info = zipfile.ZipInfo("run.sh")
    info.create_system = 3
    info.external_attr = (stat.S_IFREG | 0o755) << 16
    with unpack(write("x.zip", build_zip([(info, b"echo inert")])), dest_parent=parent) as pkg:
        mode = (pkg.root / "run.sh").stat().st_mode
        assert mode & 0o111 == 0


def test_extension_mismatch_is_warned(work):
    write, parent = work
    with unpack(write("ext.crx", build_zip([("manifest.json", b"{}")])), dest_parent=parent) as pkg:
        assert any("no CRX header" in w for w in pkg.warnings)


# ---- format errors -------------------------------------------------------


def test_not_an_archive(work):
    write, parent = work
    with pytest.raises(UnsupportedFormatError):
        unpack(write("x.crx", b"hello world, not a package"), dest_parent=parent)
    _assert_nothing_left(parent)


def test_unsupported_crx_version(work):
    write, parent = work
    data = b"Cr24" + (9).to_bytes(4, "little") + b"\x00" * 16
    with pytest.raises(UnsupportedFormatError):
        unpack(write("x.crx", data), dest_parent=parent)


def test_crx_header_pointing_past_eof(work):
    write, parent = work
    data = b"Cr24" + (3).to_bytes(4, "little") + (10_000).to_bytes(4, "little") + b"PK\x03\x04"
    with pytest.raises(MalformedArchiveError):
        unpack(write("x.crx", data), dest_parent=parent)


def test_truncated_zip(work):
    write, parent = work
    data = build_zip([("manifest.json", js(BROWSER_MV3))])[:40]
    with pytest.raises(MalformedArchiveError):
        unpack(write("x.zip", data), dest_parent=parent)
    _assert_nothing_left(parent)


# ---- zip slip ------------------------------------------------------------


@pytest.mark.parametrize("name", [
    "../evil.txt",
    "a/../../evil.txt",
    "..\\evil.txt",
    "/etc/evil.txt",
    "C:/evil.txt",
    "ok\x01.txt",
])
def test_path_traversal_rejected(work, tmp_path, name):
    write, parent = work
    info = zipfile.ZipInfo("placeholder")
    info.filename = name  # bypass any sanitizing by ZipInfo's constructor
    data = build_zip([("manifest.json", b"{}"), (info, b"x")])
    with pytest.raises(UnsafeArchiveError):
        unpack(write("x.zip", data), dest_parent=parent)
    assert not (tmp_path / "evil.txt").exists()
    _assert_nothing_left(parent)


# ---- symlinks and special files -----------------------------------------


@pytest.mark.parametrize("ftype", [stat.S_IFLNK, stat.S_IFIFO, stat.S_IFCHR])
def test_symlinks_and_special_files_rejected(work, ftype):
    write, parent = work
    info = zipfile.ZipInfo("link")
    info.create_system = 3
    info.external_attr = (ftype | 0o777) << 16
    data = build_zip([(info, b"/etc/passwd")])
    with pytest.raises(UnsafeArchiveError):
        unpack(write("x.zip", data), dest_parent=parent)
    _assert_nothing_left(parent)


# ---- bombs and limits ---------------------------------------------------


def test_compression_ratio_bomb(work):
    write, parent = work
    data = build_zip([("zeros.bin", b"\x00" * (4 * 1024 * 1024))])
    limits = ExtractionLimits(ratio_check_min_bytes=64 * 1024, max_compression_ratio=50)
    with pytest.raises(UnsafeArchiveError, match="ratio"):
        unpack(write("x.zip", data), limits, dest_parent=parent)
    _assert_nothing_left(parent)


def test_total_size_limit(work):
    write, parent = work
    data = build_zip([(f"f{i}.txt", b"a" * 1000) for i in range(5)], compression=zipfile.ZIP_STORED)
    with pytest.raises(UnsafeArchiveError):
        unpack(write("x.zip", data), ExtractionLimits(max_total_uncompressed_bytes=3000), dest_parent=parent)


def test_per_file_limit(work):
    write, parent = work
    data = build_zip([("big.txt", b"a" * 5000)], compression=zipfile.ZIP_STORED)
    with pytest.raises(UnsafeArchiveError):
        unpack(write("x.zip", data), ExtractionLimits(max_file_bytes=1000), dest_parent=parent)


def test_entry_count_limit(work):
    write, parent = work
    data = build_zip([(f"f{i}.txt", b"") for i in range(20)])
    with pytest.raises(UnsafeArchiveError, match="entries"):
        unpack(write("x.zip", data), ExtractionLimits(max_entries=10), dest_parent=parent)


def test_package_size_limit(work):
    write, parent = work
    data = build_zip([("a.txt", b"a" * 5000)], compression=zipfile.ZIP_STORED)
    with pytest.raises(UnsafeArchiveError):
        unpack(write("x.zip", data), ExtractionLimits(max_package_bytes=1000), dest_parent=parent)


def test_path_depth_limit(work):
    write, parent = work
    data = build_zip([("/".join(["d"] * 40) + "/f.txt", b"x")])
    with pytest.raises(UnsafeArchiveError, match="deeper"):
        unpack(write("x.zip", data), dest_parent=parent)


def test_timeout(work):
    write, parent = work
    ticks = iter([0.0] + [100.0] * 100)  # first call sets the deadline, then time jumps
    data = build_zip([("manifest.json", b"{}")])
    with pytest.raises(ExtractionTimeoutError):
        unpack(write("x.zip", data), ExtractionLimits(timeout_seconds=1), dest_parent=parent,
               clock=lambda: next(ticks))
    _assert_nothing_left(parent)


# ---- ambiguity tricks ----------------------------------------------------


def test_duplicate_entries_rejected(work):
    write, parent = work
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # zipfile warns on duplicate names
        data = build_zip([("manifest.json", b'{"a":1}'), ("manifest.json", b'{"a":2}')])
    with pytest.raises(UnsafeArchiveError, match="duplicate"):
        unpack(write("x.zip", data), dest_parent=parent)


def test_case_collision_warned(work):
    write, parent = work
    data = build_zip([("Manifest.json", b"{}"), ("manifest.json", b"{}")])
    with unpack(write("x.zip", data), dest_parent=parent) as pkg:
        assert any("case" in w for w in pkg.warnings)


def test_file_and_directory_conflict(work):
    write, parent = work
    data = build_zip([("a", b"file"), ("a/b.txt", b"x")])
    with pytest.raises(MalformedArchiveError):
        unpack(write("x.zip", data), dest_parent=parent)
    _assert_nothing_left(parent)


def test_encrypted_entry_rejected(work):
    write, parent = work
    data = bytearray(build_zip([("secret.js", b"not really encrypted")]))
    idx = data.find(b"PK\x03\x04")
    data[idx + 6] |= 0x01
    idx2 = data.find(b"PK\x01\x02")
    data[idx2 + 8] |= 0x01
    with pytest.raises(UnsafeArchiveError, match="encrypted"):
        unpack(write("x.zip", bytes(data)), dest_parent=parent)


def test_read_bytes_enforces_limit_and_paths(work):
    write, parent = work
    with unpack(write("x.zip", build_zip([("a.txt", b"0123456789")])), dest_parent=parent) as pkg:
        assert pkg.read_bytes("a.txt", 10) == b"0123456789"
        with pytest.raises(UnsafeArchiveError):
            pkg.read_bytes("a.txt", 5)
        with pytest.raises(UnsafeArchiveError):
            pkg.read_bytes("../x.zip", 100)


def test_invalid_limits():
    with pytest.raises(ValueError):
        ExtractionLimits(max_entries=0)
