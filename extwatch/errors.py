"""Exception hierarchy for ExtWatch.

Every error raised while handling an untrusted package derives from
:class:`ExtWatchError`, so callers can fail closed with a single ``except``.
"""


class ExtWatchError(Exception):
    """Base class for all ExtWatch errors."""


class ArchiveError(ExtWatchError):
    """The package could not be extracted."""


class UnsupportedFormatError(ArchiveError):
    """The file is not a supported package format (CRX, ZIP, XPI, VSIX)."""


class MalformedArchiveError(ArchiveError):
    """The archive structure is corrupt or inconsistent."""


class UnsafeArchiveError(ArchiveError):
    """The archive was rejected for a security reason (traversal, bomb, symlink...)."""


class ExtractionTimeoutError(UnsafeArchiveError):
    """Extraction exceeded its wall-clock budget."""


class ManifestError(ExtWatchError):
    """The manifest is missing or cannot be parsed."""


class RiskDictionaryError(ExtWatchError):
    """The risk dictionary YAML is invalid."""
