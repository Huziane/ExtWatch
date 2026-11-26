"""Safe, non-executing extraction of packaged extensions.

Supported containers (detected by magic bytes, never by file extension):

* ``crx2`` / ``crx3``: Chrome CRX header (``Cr24``) followed by a ZIP archive.
  The header is skipped; its signature is NOT verified (see limits below).
* ``zip``: plain ZIP, which covers Firefox ``.xpi`` and VS Code ``.vsix``.

Security model: every package is hostile input.

* No ``ZipFile.extractall``: each entry is validated, then streamed to disk
  manually with byte counting.
* Zip slip: absolute paths, drive letters, ``..`` components, backslash
  separators, NUL/control characters are rejected; the final path is also
  re-checked to be inside the extraction root.
* Zip bombs: limits on package size, entry count, per-file size, total
  uncompressed size and compression ratio. Limits are enforced on the bytes
  actually decompressed, not only on (forgeable) header values.
* Symlinks and special files (devices, FIFOs, sockets) are rejected. Files are
  created with ``O_EXCL | O_NOFOLLOW`` and mode ``0600`` (never executable).
* Duplicate entry names are rejected (ambiguous: which ``manifest.json`` would
  a browser read?).
* Encrypted entries are rejected.
* A wall-clock timeout bounds the whole extraction.
* Any failure removes the temporary directory (fail closed).

Known limits:

* CRX signatures and the CRX3 protobuf header are not parsed or verified, so
  the extension ID embedded in the signed header is not extracted.
* Nested archives are not expanded (they are extracted as opaque files).
* ``O_NOFOLLOW`` is unavailable on Windows; there we rely on the path checks
  and on never creating links ourselves.
* The timeout is checked between 64 KiB chunks, not preemptively.
"""

from __future__ import annotations

import hashlib
import io
import os
import shutil
import stat
import struct
import tempfile
import time
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Callable

from .errors import (
    ExtractionTimeoutError,
    MalformedArchiveError,
    UnsafeArchiveError,
    UnsupportedFormatError,
)

CRX_MAGIC = b"Cr24"
ZIP_LOCAL_HEADER = b"PK\x03\x04"
ZIP_EMPTY_ARCHIVE = b"PK\x05\x06"

_CHUNK = 64 * 1024
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_BINARY = getattr(os, "O_BINARY", 0)

Clock = Callable[[], float]


@dataclass(frozen=True)
class ExtractionLimits:
    """Resource limits for extraction. Defaults are generous for real extensions."""

    max_package_bytes: int = 100 * 1024 * 1024
    max_total_uncompressed_bytes: int = 300 * 1024 * 1024
    max_file_bytes: int = 50 * 1024 * 1024
    max_entries: int = 10_000
    max_compression_ratio: float = 200.0
    # The ratio check only applies once an entry has produced this many bytes,
    # so tiny highly-compressible files (e.g. blank lines) are not flagged.
    ratio_check_min_bytes: int = 1024 * 1024
    max_path_length: int = 512
    max_path_depth: int = 32
    timeout_seconds: float = 30.0

    def __post_init__(self) -> None:
        for name in (
            "max_package_bytes",
            "max_total_uncompressed_bytes",
            "max_file_bytes",
            "max_entries",
            "max_compression_ratio",
            "max_path_length",
            "max_path_depth",
            "timeout_seconds",
        ):
            if getattr(self, name) <= 0:
                raise ValueError(f"ExtractionLimits.{name} must be > 0")
        if self.ratio_check_min_bytes < 0:
            raise ValueError("ExtractionLimits.ratio_check_min_bytes must be >= 0")


@dataclass(frozen=True)
class ExtractedFile:
    """One regular file written to disk."""

    path: str  # POSIX-style path relative to the extraction root
    size: int
    compressed_size: int
    sha256: str


@dataclass
class ExtractedPackage:
    """Result of :func:`unpack`. Use as a context manager to auto-clean."""

    source: Path
    root: Path
    container: str  # "crx2" | "crx3" | "zip"
    package_sha256: str
    package_size: int
    files: list[ExtractedFile] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def file_paths(self) -> set[str]:
        return {f.path for f in self.files}

    def read_bytes(self, relpath: str, max_bytes: int) -> bytes:
        """Read an extracted file with a size cap, refusing to follow links."""
        rel = _validate_member_name(relpath, max_path_length=4096, max_path_depth=128)
        target = self.root.joinpath(*rel.parts)
        _ensure_inside(self.root.resolve(), target)
        fd = os.open(target, os.O_RDONLY | _O_NOFOLLOW | _O_BINARY)
        with os.fdopen(fd, "rb") as fh:
            data = fh.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise UnsafeArchiveError(f"{relpath}: exceeds read limit of {max_bytes} bytes")
        return data

    def cleanup(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)

    def __enter__(self) -> "ExtractedPackage":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.cleanup()


def unpack(
    path: str | os.PathLike[str],
    limits: ExtractionLimits | None = None,
    *,
    dest_parent: str | os.PathLike[str] | None = None,
    clock: Clock = time.monotonic,
) -> ExtractedPackage:
    """Extract a package into a fresh temporary directory, without executing anything.

    Raises a subclass of :class:`~extwatch.errors.ArchiveError` on any problem;
    in that case nothing is left on disk.
    """
    limits = limits or ExtractionLimits()
    deadline = clock() + limits.timeout_seconds
    source = Path(path)

    data = _read_package(source, limits.max_package_bytes)
    container, offset = detect_container(data)

    root = Path(tempfile.mkdtemp(prefix="extwatch-", dir=dest_parent))
    pkg = ExtractedPackage(
        source=source,
        root=root,
        container=container,
        package_sha256=hashlib.sha256(data).hexdigest(),
        package_size=len(data),
        warnings=_extension_hint_warnings(source, container),
    )
    try:
        _extract_zip(io.BytesIO(data[offset:]), pkg, limits, deadline, clock)
    except BaseException:
        pkg.cleanup()
        raise
    return pkg


def detect_container(data: bytes) -> tuple[str, int]:
    """Return ``(container, zip_offset)`` from magic bytes."""
    if data.startswith(CRX_MAGIC):
        return _crx_zip_offset(data)
    if data.startswith(ZIP_LOCAL_HEADER) or data.startswith(ZIP_EMPTY_ARCHIVE):
        return "zip", 0
    raise UnsupportedFormatError(
        f"not a CRX or ZIP-based package (first bytes: {data[:4]!r})"
    )


# --------------------------------------------------------------------------- #
# Internals
# --------------------------------------------------------------------------- #


def _read_package(source: Path, max_bytes: int) -> bytes:
    try:
        size = source.stat().st_size
    except OSError as exc:
        raise UnsupportedFormatError(f"cannot read package {source}: {exc}") from exc
    if size > max_bytes:
        raise UnsafeArchiveError(f"package is {size} bytes, limit is {max_bytes}")
    with source.open("rb") as fh:
        data = fh.read(max_bytes + 1)
    if len(data) > max_bytes:  # file grew while reading
        raise UnsafeArchiveError(f"package exceeds limit of {max_bytes} bytes")
    return data


def _crx_zip_offset(data: bytes) -> tuple[str, int]:
    """CRX layout: magic(4) | version u32 LE | ... | ZIP.

    * v2: pubkey_len u32 | sig_len u32 | pubkey | signature | ZIP
    * v3: header_len u32 | header (protobuf) | ZIP
    """
    if len(data) < 12:
        raise MalformedArchiveError("truncated CRX header")
    (version,) = struct.unpack_from("<I", data, 4)
    if version == 3:
        (header_len,) = struct.unpack_from("<I", data, 8)
        offset = 12 + header_len
    elif version == 2:
        if len(data) < 16:
            raise MalformedArchiveError("truncated CRX2 header")
        pub_len, sig_len = struct.unpack_from("<II", data, 8)
        offset = 16 + pub_len + sig_len
    else:
        raise UnsupportedFormatError(f"unsupported CRX version {version}")
    if offset >= len(data):
        raise MalformedArchiveError("CRX header length points past end of file")
    if not (data.startswith(ZIP_LOCAL_HEADER, offset) or data.startswith(ZIP_EMPTY_ARCHIVE, offset)):
        raise MalformedArchiveError("CRX header does not point to a ZIP archive")
    return f"crx{version}", offset


def _extension_hint_warnings(source: Path, container: str) -> list[str]:
    suffix = source.suffix.lower()
    if container.startswith("crx") and suffix in {".xpi", ".vsix", ".zip"}:
        return [f"file extension {suffix} but content is a CRX package"]
    if container == "zip" and suffix == ".crx":
        return ["file extension .crx but content is a plain ZIP (no CRX header)"]
    return []


def _validate_member_name(name: str, *, max_path_length: int, max_path_depth: int) -> PurePosixPath:
    """Return a safe relative path or raise :class:`UnsafeArchiveError`."""
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in name):
        raise UnsafeArchiveError(f"entry name contains control characters: {name!r}")
    if len(name) > max_path_length:
        raise UnsafeArchiveError(f"entry name longer than {max_path_length}: {name[:80]!r}...")
    norm = name.replace("\\", "/")
    if norm.startswith("/") or (len(norm) >= 2 and norm[1] == ":"):
        raise UnsafeArchiveError(f"absolute path in archive: {name!r}")
    parts = [p for p in norm.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise UnsafeArchiveError(f"path traversal in archive: {name!r}")
    if not parts:
        raise UnsafeArchiveError(f"empty entry name: {name!r}")
    if len(parts) > max_path_depth:
        raise UnsafeArchiveError(f"entry nested deeper than {max_path_depth}: {name[:80]!r}")
    return PurePosixPath(*parts)


def _ensure_inside(root_resolved: Path, target: Path) -> None:
    resolved = target.resolve()
    if resolved != root_resolved and root_resolved not in resolved.parents:
        raise UnsafeArchiveError(f"entry resolves outside extraction root: {target}")


def _check_entry_type(info: zipfile.ZipInfo) -> None:
    mode = (info.external_attr >> 16) & 0xFFFF
    if stat.S_IFMT(mode) == 0:
        return  # no Unix file-type information (e.g. archive created on Windows)
    if stat.S_ISLNK(mode):
        raise UnsafeArchiveError(f"symbolic link entry rejected: {info.filename!r}")
    if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
        raise UnsafeArchiveError(f"special file entry rejected: {info.filename!r}")


def _check_deadline(clock: Clock, deadline: float) -> None:
    if clock() > deadline:
        raise ExtractionTimeoutError("extraction timed out")


def _extract_zip(
    stream: io.BytesIO,
    pkg: ExtractedPackage,
    limits: ExtractionLimits,
    deadline: float,
    clock: Clock,
) -> None:
    try:
        zf = zipfile.ZipFile(stream)
    except (zipfile.BadZipFile, zipfile.LargeZipFile, ValueError) as exc:
        raise MalformedArchiveError(f"invalid ZIP structure: {exc}") from exc

    with zf:
        infos = zf.infolist()
        if len(infos) > limits.max_entries:
            raise UnsafeArchiveError(f"{len(infos)} entries, limit is {limits.max_entries}")
        declared_total = sum(i.file_size for i in infos)
        if declared_total > limits.max_total_uncompressed_bytes:
            raise UnsafeArchiveError(
                f"declared uncompressed size {declared_total} exceeds "
                f"{limits.max_total_uncompressed_bytes}"
            )

        root_resolved = pkg.root.resolve()
        seen: set[str] = set()
        seen_lower: set[str] = set()
        total = 0

        for info in infos:
            _check_deadline(clock, deadline)
            rel = _validate_member_name(
                info.filename,
                max_path_length=limits.max_path_length,
                max_path_depth=limits.max_path_depth,
            )
            key = rel.as_posix()
            if key in seen:
                raise UnsafeArchiveError(f"duplicate entry name: {key!r}")
            seen.add(key)
            if key.lower() in seen_lower:
                pkg.warnings.append(f"entries differing only by case: {key!r}")
            seen_lower.add(key.lower())

            _check_entry_type(info)
            if info.flag_bits & 0x1:
                raise UnsafeArchiveError(f"encrypted entry rejected: {key!r}")

            target = pkg.root.joinpath(*rel.parts)
            _ensure_inside(root_resolved, target)

            try:
                if info.is_dir():
                    target.mkdir(mode=0o700, parents=True, exist_ok=True)
                    continue
                if info.file_size > limits.max_file_bytes:
                    raise UnsafeArchiveError(
                        f"{key!r} declares {info.file_size} bytes, limit is {limits.max_file_bytes}"
                    )
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                _ensure_inside(root_resolved, target.parent)
                written, digest = _stream_entry(zf, info, key, target, limits, deadline, clock, total)
            except OSError as exc:
                raise MalformedArchiveError(f"cannot extract {key!r}: {exc}") from exc

            total += written
            pkg.files.append(
                ExtractedFile(path=key, size=written, compressed_size=info.compress_size, sha256=digest)
            )


def _stream_entry(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    key: str,
    target: Path,
    limits: ExtractionLimits,
    deadline: float,
    clock: Clock,
    total_before: int,
) -> tuple[int, str]:
    hasher = hashlib.sha256()
    written = 0
    ratio_cap = limits.max_compression_ratio * max(info.compress_size, 1)

    try:
        src = zf.open(info)
    except NotImplementedError as exc:
        raise UnsupportedFormatError(f"{key!r}: unsupported compression: {exc}") from exc
    except (zipfile.BadZipFile, RuntimeError, ValueError) as exc:
        raise MalformedArchiveError(f"{key!r}: {exc}") from exc

    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_BINARY, 0o600)
    with src, os.fdopen(fd, "wb") as dst:
        while True:
            _check_deadline(clock, deadline)
            try:
                chunk = src.read(_CHUNK)
            except (zipfile.BadZipFile, zlib.error, EOFError, ValueError) as exc:
                raise MalformedArchiveError(f"{key!r}: corrupt data: {exc}") from exc
            if not chunk:
                break
            written += len(chunk)
            if written > limits.max_file_bytes:
                raise UnsafeArchiveError(f"{key!r} exceeds per-file limit {limits.max_file_bytes}")
            if total_before + written > limits.max_total_uncompressed_bytes:
                raise UnsafeArchiveError(
                    f"total uncompressed size exceeds {limits.max_total_uncompressed_bytes}"
                )
            if written > limits.ratio_check_min_bytes and written > ratio_cap:
                raise UnsafeArchiveError(
                    f"{key!r} compression ratio exceeds {limits.max_compression_ratio}:1 (zip bomb?)"
                )
            hasher.update(chunk)
            dst.write(chunk)
    return written, hasher.hexdigest()
