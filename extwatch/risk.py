"""Risk dictionary loading and manifest risk assessment.

The dictionary (YAML) holds the policy: risk level and one-line explanation for
each permission, host-pattern category, activation event and manifest feature.
This module holds only the mechanics: loading, validation, lookup and a
deterministic assessment of a parsed manifest. No scoring happens here.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from .errors import RiskDictionaryError
from .manifest import ExtensionManifest

RISK_LEVELS = ("low", "medium", "high", "unknown")
REVIEW_STATES = ("TODO", "reviewed")
SECTIONS = ("permissions", "host_patterns", "host_pattern_overrides", "activation_events", "manifest_features")
HOST_CATEGORIES = ("all_urls", "all_hosts", "file_scheme", "localhost", "wildcard_subdomain", "single_host", "invalid")
ENV_VAR = "EXTWATCH_RISK_DICTIONARY"
MAX_DICTIONARY_BYTES = 1024 * 1024
MAX_EXPLANATION_CHARS = 200

_MATCH_PATTERN_RE = re.compile(r"^(?P<scheme>\*|[A-Za-z][A-Za-z0-9+.\-]*)://(?P<host>[^/]*)(?P<path>/.*)?$")


@dataclass(frozen=True)
class RiskEntry:
    section: str
    key: str
    risk: str
    explanation: str
    review: str


@dataclass(frozen=True)
class RiskAssessment:
    """One manifest item matched against the dictionary."""

    subject: str  # e.g. "cookies", "<all_urls>", "onStartupFinished"
    source: str  # manifest field, e.g. "host_permissions", "content_scripts[0].matches"
    category: str  # permission | host_pattern | activation_event | manifest_feature
    rule: str  # "<section>:<key>" of the dictionary entry used
    risk: str
    explanation: str
    review: str
    optional: bool = False  # requested as optional (granted at runtime by the user)


class RiskDictionary:
    def __init__(self, sections: dict[str, dict[str, RiskEntry]], defaults: dict[str, RiskEntry], origin: str):
        self._sections = sections
        self._defaults = defaults
        self.origin = origin

    # ---- loading ---------------------------------------------------------

    @classmethod
    def load(cls, path: str | os.PathLike[str] | None = None) -> "RiskDictionary":
        """Load from ``path``, else ``$EXTWATCH_RISK_DICTIONARY``, else the bundled file."""
        chosen = path or os.environ.get(ENV_VAR)
        if chosen:
            p = Path(chosen)
            try:
                raw = p.read_bytes()
            except OSError as exc:
                raise RiskDictionaryError(f"cannot read risk dictionary {p}: {exc}") from exc
            origin = str(p)
        else:
            res = resources.files("extwatch").joinpath("data/risk_dictionary.yaml")
            raw = res.read_bytes()
            origin = "bundled:extwatch/data/risk_dictionary.yaml"
        if len(raw) > MAX_DICTIONARY_BYTES:
            raise RiskDictionaryError(f"{origin}: larger than {MAX_DICTIONARY_BYTES} bytes")
        return cls.from_text(raw.decode("utf-8"), origin)

    @classmethod
    def from_text(cls, text: str, origin: str = "<string>") -> "RiskDictionary":
        try:
            doc = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise RiskDictionaryError(f"{origin}: invalid YAML: {exc}") from exc
        if not isinstance(doc, dict):
            raise RiskDictionaryError(f"{origin}: top level must be a mapping")
        if doc.get("schema_version") != 1:
            raise RiskDictionaryError(f"{origin}: unsupported schema_version {doc.get('schema_version')!r}")
        unknown = set(doc) - set(SECTIONS) - {"schema_version", "defaults"}
        if unknown:
            raise RiskDictionaryError(f"{origin}: unknown top-level keys {sorted(unknown)}")

        sections: dict[str, dict[str, RiskEntry]] = {}
        for section in SECTIONS:
            sections[section] = _parse_section(doc.get(section) or {}, section, origin)
        missing = set(HOST_CATEGORIES) - set(sections["host_patterns"])
        if missing:
            raise RiskDictionaryError(f"{origin}: host_patterns missing categories {sorted(missing)}")

        defaults = _parse_section(doc.get("defaults") or {}, "defaults", origin)
        for key in ("unknown_permission", "unknown_activation_event"):
            if key not in defaults:
                raise RiskDictionaryError(f"{origin}: defaults.{key} is required")
        return cls(sections, defaults, origin)

    # ---- lookups ---------------------------------------------------------

    def permission(self, name: str) -> RiskEntry:
        perms = self._sections["permissions"]
        if name in perms:
            return perms[name]
        for key, entry in perms.items():  # prefix entries such as "system.*"
            if key.endswith(".*") and name.startswith(key[:-1]):
                return entry
        return self._defaults["unknown_permission"]

    def host_pattern(self, pattern: str) -> RiskEntry:
        overrides = self._sections["host_pattern_overrides"]
        if pattern in overrides:
            return overrides[pattern]
        return self._sections["host_patterns"][classify_host_pattern(pattern)]

    def activation_event(self, event: str) -> RiskEntry:
        events = self._sections["activation_events"]
        if event in events:
            return events[event]
        prefix = event.split(":", 1)[0]
        return events.get(prefix, self._defaults["unknown_activation_event"])

    def feature(self, name: str) -> RiskEntry:
        try:
            return self._sections["manifest_features"][name]
        except KeyError as exc:
            raise RiskDictionaryError(f"manifest_features.{name} missing from {self.origin}") from exc

    def entries(self) -> list[RiskEntry]:
        out = [e for section in self._sections.values() for e in section.values()]
        return out + list(self._defaults.values())

    def todo_entries(self) -> list[RiskEntry]:
        return [e for e in self.entries() if e.review == "TODO"]


def _parse_section(raw: Any, section: str, origin: str) -> dict[str, RiskEntry]:
    if not isinstance(raw, dict):
        raise RiskDictionaryError(f"{origin}: {section} must be a mapping")
    out: dict[str, RiskEntry] = {}
    for key, value in raw.items():
        where = f"{origin}: {section}.{key}"
        if not isinstance(key, str) or not isinstance(value, dict):
            raise RiskDictionaryError(f"{where}: must map a string key to a mapping")
        extra = set(value) - {"risk", "explanation", "review"}
        if extra:
            raise RiskDictionaryError(f"{where}: unknown fields {sorted(extra)}")
        risk, explanation, review = value.get("risk"), value.get("explanation"), value.get("review")
        if risk not in RISK_LEVELS:
            raise RiskDictionaryError(f"{where}: risk must be one of {RISK_LEVELS}, got {risk!r}")
        if not isinstance(explanation, str) or not explanation.strip():
            raise RiskDictionaryError(f"{where}: explanation is required")
        if "\n" in explanation.strip() or len(explanation) > MAX_EXPLANATION_CHARS:
            raise RiskDictionaryError(f"{where}: explanation must be one line, <= {MAX_EXPLANATION_CHARS} chars")
        if review not in REVIEW_STATES:
            raise RiskDictionaryError(f"{where}: review must be one of {REVIEW_STATES}, got {review!r}")
        out[key] = RiskEntry(section, key, risk, explanation.strip(), review)
    return out


# --------------------------------------------------------------------------- #
# Host pattern classification
# --------------------------------------------------------------------------- #


def classify_host_pattern(pattern: str) -> str:
    """Map a match pattern to one of :data:`HOST_CATEGORIES`.

    Follows the documented match-pattern shape ``<scheme>://<host><path>``
    where host is ``*``, ``*.domain`` or an exact host. Anything else is
    ``invalid`` (we do not try to guess what a browser would accept).
    """
    if pattern == "<all_urls>":
        return "all_urls"
    m = _MATCH_PATTERN_RE.match(pattern.strip())
    if not m:
        return "invalid"
    scheme = m.group("scheme").lower()
    host = m.group("host").lower()
    if scheme == "file":
        return "file_scheme"
    if host.startswith("["):  # IPv6 literal, optional port after "]"
        host = host.split("]", 1)[0] + "]"
    else:
        host = host.split(":", 1)[0]
    if host == "*":
        return "all_hosts"
    if not host:
        return "invalid"
    bare = host[2:] if host.startswith("*.") else host
    if bare in ("localhost", "127.0.0.1", "[::1]") or bare.endswith(".localhost"):
        return "localhost"
    if "*" in bare:
        return "invalid"
    if host.startswith("*."):
        return "wildcard_subdomain"
    return "single_host"


# --------------------------------------------------------------------------- #
# Manifest assessment
# --------------------------------------------------------------------------- #

_LOCAL_CSP_SOURCES = ("'", "blob:", "filesystem:", "data:", "chrome-extension:", "moz-extension:")


def csp_features(policy: str) -> list[str]:
    """Return manifest-feature keys triggered by one CSP string.

    Limits: only ``script-src``, ``script-src-elem`` and the ``default-src``
    fallback are inspected; ``data:`` sources and nonces/hashes are not flagged.
    """
    directives: dict[str, list[str]] = {}
    for part in policy.split(";"):
        tokens = part.split()
        if tokens:
            directives.setdefault(tokens[0].lower(), tokens[1:])  # first occurrence wins
    sources = directives.get("script-src", directives.get("default-src", [])) + directives.get("script-src-elem", [])
    found: list[str] = []
    for token in sources:
        low = token.lower()
        if low == "'unsafe-eval'":
            found.append("csp_unsafe_eval")
        elif low == "'unsafe-inline'":
            found.append("csp_unsafe_inline")
        elif low == "'wasm-unsafe-eval'":
            found.append("csp_wasm_unsafe_eval")
        elif not low.startswith(_LOCAL_CSP_SOURCES):
            found.append("csp_remote_script_source")
    return list(dict.fromkeys(found))


def assess_manifest(manifest: ExtensionManifest, dictionary: RiskDictionary) -> list[RiskAssessment]:
    """Deterministically match every risky manifest item against the dictionary."""
    out: list[RiskAssessment] = []
    seen: set[tuple[str, str]] = set()

    def add(subject: str, source: str, category: str, entry: RiskEntry, optional: bool = False) -> None:
        if (source, subject) in seen:
            return
        seen.add((source, subject))
        out.append(
            RiskAssessment(
                subject=subject,
                source=source,
                category=category,
                rule=f"{entry.section}:{entry.key}",
                risk=entry.risk,
                explanation=entry.explanation,
                review=entry.review,
                optional=optional,
            )
        )

    for name in manifest.permissions:
        add(name, "permissions", "permission", dictionary.permission(name))
    for name in manifest.optional_permissions:
        add(name, "optional_permissions", "permission", dictionary.permission(name), optional=True)
    for pattern in manifest.host_permissions:
        add(pattern, "host_permissions", "host_pattern", dictionary.host_pattern(pattern))
    for pattern in manifest.optional_host_permissions:
        add(pattern, "optional_host_permissions", "host_pattern", dictionary.host_pattern(pattern), optional=True)
    for i, cs in enumerate(manifest.content_scripts):
        for pattern in cs.matches:
            add(pattern, f"content_scripts[{i}].matches", "host_pattern", dictionary.host_pattern(pattern))

    ec = manifest.externally_connectable
    if ec:
        for pattern in ec.matches:
            if classify_host_pattern(pattern) in ("all_urls", "all_hosts"):
                add(pattern, "externally_connectable.matches", "manifest_feature",
                    dictionary.feature("externally_connectable_broad"))
        if "*" in ec.ids:
            add("*", "externally_connectable.ids", "manifest_feature",
                dictionary.feature("externally_connectable_any_extension"))

    for context, policy in manifest.content_security_policy.items():
        for feature in csp_features(policy):
            add(feature, f"content_security_policy.{context}", "manifest_feature", dictionary.feature(feature))

    if manifest.update_url:
        add(manifest.update_url, "update_url", "manifest_feature", dictionary.feature("custom_update_url"))

    for event in manifest.activation_events:
        add(event, "activation_events", "activation_event", dictionary.activation_event(event))
    return out
