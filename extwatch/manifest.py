"""Parse extension manifests into a normalized, typed structure.

Supported inputs:

* Browser extensions (Chrome/Chromium ``.crx``/``.zip``, Firefox ``.xpi``):
  ``manifest.json`` at the package root, Manifest V2 and V3.
* VS Code extensions (``.vsix``): ``extension/package.json``.

Parsing is purely declarative: JSON is decoded with the standard library and
never evaluated. Unexpected types are ignored with a warning instead of
crashing, because packages are hostile input.

Known limits:

* Browser extensions have no "publisher" field in the package; the store
  account that published it is not visible here. ``author`` and the Firefox
  ``gecko.id`` are the only in-package identity signals.
* The Chrome extension ID (derived from the signing key) is not computed.
* ``extension.vsixmanifest`` (XML) is not parsed yet; publisher comes from
  ``package.json``.
* VS Code adds implicit ``onCommand`` activation for contributed commands
  (since 1.74); we report declared ``activationEvents`` only, plus the
  contributed commands separately.
* JSON with comments is accepted (with a warning); trailing commas are not.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Optional

from .errors import ManifestError
from .unpack import ExtractedPackage

MAX_MANIFEST_BYTES = 2 * 1024 * 1024
MAX_LOCALE_FILE_BYTES = 2 * 1024 * 1024

BROWSER_MANIFEST = "manifest.json"
VSCODE_MANIFEST = "extension/package.json"

KIND_BROWSER = "browser"
KIND_VSCODE = "vscode"

_MSG_RE = re.compile(r"^__MSG_([A-Za-z0-9_@]+)__$")
_NLS_RE = re.compile(r"^%([^%\s]+)%$")
_LOCALE_RE = re.compile(r"^[A-Za-z0-9_-]{1,20}$")
_PERSON_RE = re.compile(r"^\s*([^<(]*?)\s*(?:<([^>]*)>)?\s*(?:\(([^)]*)\))?\s*$")

FileReader = Callable[[str], Optional[bytes]]


# --------------------------------------------------------------------------- #
# Normalized structure
# --------------------------------------------------------------------------- #


@dataclass
class ContentScript:
    matches: list[str] = field(default_factory=list)
    exclude_matches: list[str] = field(default_factory=list)
    js: list[str] = field(default_factory=list)
    css: list[str] = field(default_factory=list)
    run_at: str | None = None
    all_frames: bool = False
    match_about_blank: bool = False
    world: str | None = None  # "ISOLATED" | "MAIN" (Chrome)


@dataclass
class Background:
    service_worker: str | None = None
    scripts: list[str] = field(default_factory=list)
    page: str | None = None
    persistent: bool | None = None
    module_type: str | None = None  # background.type, e.g. "module"


@dataclass
class ExternallyConnectable:
    matches: list[str] = field(default_factory=list)
    ids: list[str] = field(default_factory=list)
    accepts_tls_channel_id: bool | None = None


@dataclass
class WebAccessibleResource:
    resources: list[str] = field(default_factory=list)
    matches: list[str] = field(default_factory=list)
    extension_ids: list[str] = field(default_factory=list)


@dataclass
class ContributedCommand:
    command: str
    title: str | None = None


@dataclass
class ExtensionManifest:
    kind: str  # KIND_BROWSER | KIND_VSCODE
    manifest_path: str
    # identity and metadata (both kinds)
    name: str | None = None
    display_name: str | None = None
    version: str | None = None
    description: str | None = None
    publisher: str | None = None
    author: str | None = None
    author_email: str | None = None
    author_url: str | None = None
    extension_id: str | None = None
    homepage: str | None = None
    repository: str | None = None
    bugs_url: str | None = None
    # browser extensions
    manifest_version: int | None = None
    permissions: list[str] = field(default_factory=list)
    optional_permissions: list[str] = field(default_factory=list)
    host_permissions: list[str] = field(default_factory=list)
    optional_host_permissions: list[str] = field(default_factory=list)
    content_scripts: list[ContentScript] = field(default_factory=list)
    background: Background | None = None
    externally_connectable: ExternallyConnectable | None = None
    content_security_policy: dict[str, str] = field(default_factory=dict)
    web_accessible_resources: list[WebAccessibleResource] = field(default_factory=list)
    update_url: str | None = None
    # editor extensions (VS Code)
    activation_events: list[str] = field(default_factory=list)
    main: str | None = None
    browser_main: str | None = None
    contributed_commands: list[ContributedCommand] = field(default_factory=list)
    contribution_points: list[str] = field(default_factory=list)
    extension_dependencies: list[str] = field(default_factory=list)
    extension_pack: list[str] = field(default_factory=list)
    engines: dict[str, str] = field(default_factory=dict)
    untrusted_workspaces: str | None = None  # "true" | "false" | "limited"
    # parser diagnostics (never silently dropped)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #


def locate_manifest(file_paths: set[str]) -> tuple[str, str, list[str]]:
    """Return ``(kind, manifest_path, warnings)`` for an extracted file list."""
    if VSCODE_MANIFEST in file_paths:
        return KIND_VSCODE, VSCODE_MANIFEST, []
    if BROWSER_MANIFEST in file_paths:
        return KIND_BROWSER, BROWSER_MANIFEST, []
    if "package.json" in file_paths:
        return KIND_VSCODE, "package.json", ["package.json found at package root"]

    # Filter out macOS and hidden system files
    valid_paths = [p for p in file_paths if not p.startswith("__MACOSX/") and not p.startswith(".")]

    # Search for browser manifests in subdirectories (e.g. folder/manifest.json or folder/sub/manifest.json)
    browser_candidates = [p for p in valid_paths if p.endswith("/manifest.json")]
    if browser_candidates:
        browser_candidates.sort(key=lambda p: (p.count("/"), len(p)))
        chosen = browser_candidates[0]
        return KIND_BROWSER, chosen, [
            f"manifest found in sub-folder {chosen!r}, not at package root"
        ]

    # Search for VS Code manifests in subdirectories (e.g. folder/package.json or folder/extension/package.json)
    vscode_candidates = [p for p in valid_paths if p.endswith("/extension/package.json") or p.endswith("/package.json")]
    if vscode_candidates:
        vscode_candidates.sort(key=lambda p: (p.count("/"), len(p)))
        chosen = vscode_candidates[0]
        return KIND_VSCODE, chosen, [
            f"manifest found in sub-folder {chosen!r}, not at package root"
        ]

    raise ManifestError("no manifest.json or extension/package.json found in package")


def load_manifest(pkg: ExtractedPackage) -> ExtensionManifest:
    """Locate, read and parse the manifest of an extracted package."""
    kind, path, warnings = locate_manifest(pkg.file_paths)
    raw = pkg.read_bytes(path, MAX_MANIFEST_BYTES)
    data, json_warnings = parse_json_document(raw, path)
    base_dir = path.rsplit("/", 1)[0] if "/" in path else ""
    manifest = parse_manifest_dict(data, kind, manifest_path=path, read_file=_package_reader(pkg, base_dir))
    manifest.warnings[:0] = warnings + json_warnings
    return manifest


def parse_json_document(raw: bytes, label: str) -> tuple[dict[str, Any], list[str]]:
    """Decode a JSON object from untrusted bytes. Returns ``(object, warnings)``."""
    warnings: list[str] = []
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ManifestError(f"{label}: not valid UTF-8: {exc}") from exc

    duplicates: list[str] = []

    def hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for key, value in pairs:
            if key in obj:
                duplicates.append(key)
            obj[key] = value
        return obj

    try:
        try:
            data = json.loads(text, object_pairs_hook=hook)
        except json.JSONDecodeError as first_error:
            stripped = strip_json_comments(text)
            if stripped == text:
                raise ManifestError(f"{label}: invalid JSON: {first_error}") from first_error
            try:
                data = json.loads(stripped, object_pairs_hook=hook)
            except json.JSONDecodeError as exc:
                raise ManifestError(f"{label}: invalid JSON: {exc}") from exc
            warnings.append(f"{label}: contains comments (accepted)")
    except RecursionError as exc:
        raise ManifestError(f"{label}: JSON nested too deeply") from exc

    if not isinstance(data, dict):
        raise ManifestError(f"{label}: top-level JSON value must be an object")
    for key in sorted(set(duplicates)):
        warnings.append(f"{label}: duplicate key {key!r} (last value used; parsers may disagree)")
    return data, warnings


def strip_json_comments(text: str) -> str:
    """Replace ``//`` and ``/* */`` comments outside strings with spaces.

    Newlines are preserved so JSON error line numbers stay meaningful.
    """
    out: list[str] = []
    i, n = 0, len(text)
    in_string = False
    while i < n:
        c = text[i]
        if in_string:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_string = False
            i += 1
        elif c == '"':
            in_string = True
            out.append(c)
            i += 1
        elif text.startswith("//", i):
            end = text.find("\n", i)
            end = n if end == -1 else end
            out.append(" " * (end - i))
            i = end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end == -1 else end + 2
            out.append("".join(ch if ch == "\n" else " " for ch in text[i:end]))
            i = end
        else:
            out.append(c)
            i += 1
    return "".join(out)


def parse_manifest_dict(
    data: dict[str, Any],
    kind: str,
    *,
    manifest_path: str = "",
    read_file: FileReader | None = None,
) -> ExtensionManifest:
    """Normalize an already-decoded manifest object."""
    reader: FileReader = read_file or (lambda _rel: None)
    if kind == KIND_BROWSER:
        return _parse_browser(data, manifest_path or BROWSER_MANIFEST, reader)
    if kind == KIND_VSCODE:
        return _parse_vscode(data, manifest_path or VSCODE_MANIFEST, reader)
    raise ManifestError(f"unknown manifest kind {kind!r}")


def is_host_pattern(value: str) -> bool:
    """True for match patterns such as ``<all_urls>`` or ``*://*.example.com/*``."""
    return value == "<all_urls>" or "://" in value


# --------------------------------------------------------------------------- #
# Browser manifest.json
# --------------------------------------------------------------------------- #


def _parse_browser(data: dict[str, Any], path: str, reader: FileReader) -> ExtensionManifest:
    w: list[str] = []
    m = ExtensionManifest(kind=KIND_BROWSER, manifest_path=path, warnings=w)

    mv = data.get("manifest_version")
    if isinstance(mv, int) and not isinstance(mv, bool):
        m.manifest_version = mv
    else:
        w.append(f"manifest_version: missing or not an integer ({mv!r})")

    default_locale = _as_str(data.get("default_locale"), "default_locale", w)
    resolve = _browser_message_resolver(default_locale, reader, w)
    m.name = resolve(_as_str(data.get("name"), "name", w), "name")
    m.display_name = resolve(_as_str(data.get("short_name"), "short_name", w), "short_name")
    m.description = resolve(_as_str(data.get("description"), "description", w), "description")
    m.version = _as_str(data.get("version"), "version", w)
    if m.name is None:
        w.append("name: missing")
    if m.version is None:
        w.append("version: missing")

    m.author, m.author_email, m.author_url = _parse_person(data.get("author"), "author", w)
    developer = data.get("developer")  # Firefox
    if isinstance(developer, dict):
        m.author = m.author or _as_str(developer.get("name"), "developer.name", w)
        m.author_url = m.author_url or _as_str(developer.get("url"), "developer.url", w)

    m.homepage = _as_str(data.get("homepage_url"), "homepage_url", w)
    m.update_url = _as_str(data.get("update_url"), "update_url", w)

    gecko = _gecko_settings(data, w)
    if gecko:
        m.extension_id = _as_str(gecko.get("id"), "browser_specific_settings.gecko.id", w)
        m.update_url = m.update_url or _as_str(
            gecko.get("update_url"), "browser_specific_settings.gecko.update_url", w
        )

    perms, hosts = _split_permissions(_as_str_list(data.get("permissions"), "permissions", w))
    opt_perms, opt_hosts = _split_permissions(
        _as_str_list(data.get("optional_permissions"), "optional_permissions", w)
    )
    if m.manifest_version == 3 and (hosts or opt_hosts):
        w.append("host patterns found in 'permissions' under MV3; expected in 'host_permissions'")
    m.permissions = _dedupe(perms, "permissions", w)
    m.optional_permissions = _dedupe(opt_perms, "optional_permissions", w)
    m.host_permissions = _dedupe(
        hosts + _as_str_list(data.get("host_permissions"), "host_permissions", w), "host_permissions", w
    )
    m.optional_host_permissions = _dedupe(
        opt_hosts
        + _as_str_list(data.get("optional_host_permissions"), "optional_host_permissions", w),
        "optional_host_permissions",
        w,
    )

    m.content_scripts = _parse_content_scripts(data.get("content_scripts"), w)
    m.background = _parse_background(data.get("background"), w)
    m.externally_connectable = _parse_externally_connectable(data.get("externally_connectable"), w)
    m.content_security_policy = _parse_csp(data.get("content_security_policy"), w)
    m.web_accessible_resources = _parse_war(data.get("web_accessible_resources"), w)
    return m


def _gecko_settings(data: dict[str, Any], w: list[str]) -> dict[str, Any] | None:
    for key in ("browser_specific_settings", "applications"):
        bss = data.get(key)
        if bss is None:
            continue
        if not isinstance(bss, dict):
            w.append(f"{key}: expected object")
            continue
        gecko = bss.get("gecko")
        if isinstance(gecko, dict):
            return gecko
    return None


def _split_permissions(items: list[str]) -> tuple[list[str], list[str]]:
    perms = [p for p in items if not is_host_pattern(p)]
    hosts = [p for p in items if is_host_pattern(p)]
    return perms, hosts


def _browser_message_resolver(
    locale: str | None, reader: FileReader, w: list[str]
) -> Callable[[str | None, str], str | None]:
    cache: dict[str, Any] = {}

    def messages() -> dict[str, Any] | None:
        if "messages" in cache:
            return cache["messages"]
        cache["messages"] = None
        if locale is None:
            w.append("localized string used but default_locale is missing")
        elif not _LOCALE_RE.match(locale):
            w.append(f"default_locale has unexpected format: {locale!r}")
        else:
            rel = f"_locales/{locale}/messages.json"
            raw = reader(rel)
            if raw is None:
                w.append(f"{rel}: not found")
            else:
                try:
                    data, extra = parse_json_document(raw, rel)
                    w.extend(extra)
                    cache["messages"] = {k.lower(): v for k, v in data.items()}
                except ManifestError as exc:
                    w.append(str(exc))
        return cache["messages"]

    def resolve(value: str | None, field_name: str) -> str | None:
        if value is None:
            return None
        match = _MSG_RE.match(value)
        if not match:
            return value
        table = messages()
        entry = table.get(match.group(1).lower()) if table else None
        if isinstance(entry, dict) and isinstance(entry.get("message"), str):
            return entry["message"]
        if table is not None:
            w.append(f"{field_name}: localized message {value!r} not found")
        return value

    return resolve


def _parse_content_scripts(value: Any, w: list[str]) -> list[ContentScript]:
    if value is None:
        return []
    if not isinstance(value, list):
        w.append("content_scripts: expected list")
        return []
    out: list[ContentScript] = []
    for i, item in enumerate(value):
        f = f"content_scripts[{i}]"
        if not isinstance(item, dict):
            w.append(f"{f}: expected object")
            continue
        out.append(
            ContentScript(
                matches=_as_str_list(item.get("matches"), f"{f}.matches", w),
                exclude_matches=_as_str_list(item.get("exclude_matches"), f"{f}.exclude_matches", w),
                js=_as_str_list(item.get("js"), f"{f}.js", w),
                css=_as_str_list(item.get("css"), f"{f}.css", w),
                run_at=_as_str(item.get("run_at"), f"{f}.run_at", w),
                all_frames=bool(_as_bool(item.get("all_frames"), f"{f}.all_frames", w)),
                match_about_blank=bool(_as_bool(item.get("match_about_blank"), f"{f}.match_about_blank", w)),
                world=_as_str(item.get("world"), f"{f}.world", w),
            )
        )
    return out


def _parse_background(value: Any, w: list[str]) -> Background | None:
    if value is None:
        return None
    if not isinstance(value, dict):
        w.append("background: expected object")
        return None
    return Background(
        service_worker=_as_str(value.get("service_worker"), "background.service_worker", w),
        scripts=_as_str_list(value.get("scripts"), "background.scripts", w),
        page=_as_str(value.get("page"), "background.page", w),
        persistent=_as_bool(value.get("persistent"), "background.persistent", w),
        module_type=_as_str(value.get("type"), "background.type", w),
    )


def _parse_externally_connectable(value: Any, w: list[str]) -> ExternallyConnectable | None:
    if value is None:
        return None
    if not isinstance(value, dict):
        w.append("externally_connectable: expected object")
        return None
    return ExternallyConnectable(
        matches=_as_str_list(value.get("matches"), "externally_connectable.matches", w),
        ids=_as_str_list(value.get("ids"), "externally_connectable.ids", w),
        accepts_tls_channel_id=_as_bool(
            value.get("accepts_tls_channel_id"), "externally_connectable.accepts_tls_channel_id", w
        ),
    )


def _parse_csp(value: Any, w: list[str]) -> dict[str, str]:
    if value is None:
        return {}
    if isinstance(value, str):  # MV2: single policy for extension pages
        return {"extension_pages": value}
    if isinstance(value, dict):  # MV3: {"extension_pages": ..., "sandbox": ...}
        out: dict[str, str] = {}
        for key, policy in value.items():
            if isinstance(policy, str):
                out[key] = policy
            else:
                w.append(f"content_security_policy.{key}: expected string")
        return out
    w.append("content_security_policy: expected string or object")
    return {}


def _parse_war(value: Any, w: list[str]) -> list[WebAccessibleResource]:
    if value is None:
        return []
    if not isinstance(value, list):
        w.append("web_accessible_resources: expected list")
        return []
    legacy: list[str] = []
    out: list[WebAccessibleResource] = []
    for i, item in enumerate(value):
        f = f"web_accessible_resources[{i}]"
        if isinstance(item, str):  # MV2
            legacy.append(item)
        elif isinstance(item, dict):  # MV3
            out.append(
                WebAccessibleResource(
                    resources=_as_str_list(item.get("resources"), f"{f}.resources", w),
                    matches=_as_str_list(item.get("matches"), f"{f}.matches", w),
                    extension_ids=_as_str_list(item.get("extension_ids"), f"{f}.extension_ids", w),
                )
            )
        else:
            w.append(f"{f}: expected string or object")
    if legacy:
        out.insert(0, WebAccessibleResource(resources=legacy))
    return out


# --------------------------------------------------------------------------- #
# VS Code package.json
# --------------------------------------------------------------------------- #


def _parse_vscode(data: dict[str, Any], path: str, reader: FileReader) -> ExtensionManifest:
    w: list[str] = []
    m = ExtensionManifest(kind=KIND_VSCODE, manifest_path=path, warnings=w)
    resolve = _nls_resolver(reader, w)

    m.name = _as_str(data.get("name"), "name", w)
    m.display_name = resolve(_as_str(data.get("displayName"), "displayName", w), "displayName")
    m.description = resolve(_as_str(data.get("description"), "description", w), "description")
    m.version = _as_str(data.get("version"), "version", w)
    m.publisher = _as_str(data.get("publisher"), "publisher", w)
    for attr, label in (("name", "name"), ("version", "version"), ("publisher", "publisher")):
        if getattr(m, attr) is None:
            w.append(f"{label}: missing")
    if m.publisher and m.name:
        m.extension_id = f"{m.publisher}.{m.name}"

    m.author, m.author_email, m.author_url = _parse_person(data.get("author"), "author", w)
    m.homepage = _as_str(data.get("homepage"), "homepage", w)
    m.repository = _url_field(data.get("repository"), "repository", w)
    m.bugs_url = _url_field(data.get("bugs"), "bugs", w)

    m.activation_events = _dedupe(
        _as_str_list(data.get("activationEvents"), "activationEvents", w), "activationEvents", w
    )
    m.main = _as_str(data.get("main"), "main", w)
    m.browser_main = _as_str(data.get("browser"), "browser", w)
    m.extension_dependencies = _as_str_list(data.get("extensionDependencies"), "extensionDependencies", w)
    m.extension_pack = _as_str_list(data.get("extensionPack"), "extensionPack", w)

    engines = data.get("engines")
    if isinstance(engines, dict):
        m.engines = {k: v for k, v in engines.items() if isinstance(v, str)}
    elif engines is not None:
        w.append("engines: expected object")

    contributes = data.get("contributes")
    if isinstance(contributes, dict):
        m.contribution_points = sorted(str(k) for k in contributes)
        m.contributed_commands = _parse_vscode_commands(contributes.get("commands"), resolve, w)
    elif contributes is not None:
        w.append("contributes: expected object")

    caps = data.get("capabilities")
    if isinstance(caps, dict) and isinstance(caps.get("untrustedWorkspaces"), dict):
        supported = caps["untrustedWorkspaces"].get("supported")
        if isinstance(supported, bool):
            m.untrusted_workspaces = "true" if supported else "false"
        elif isinstance(supported, str):
            m.untrusted_workspaces = supported
    return m


def _parse_vscode_commands(
    value: Any, resolve: Callable[[str | None, str], str | None], w: list[str]
) -> list[ContributedCommand]:
    if value is None:
        return []
    if isinstance(value, dict):
        value = [value]
    if not isinstance(value, list):
        w.append("contributes.commands: expected list")
        return []
    out: list[ContributedCommand] = []
    for i, item in enumerate(value):
        f = f"contributes.commands[{i}]"
        if not isinstance(item, dict) or not isinstance(item.get("command"), str):
            w.append(f"{f}: expected object with string 'command'")
            continue
        title = item.get("title")
        if isinstance(title, dict):
            title = title.get("value")
        title = title if isinstance(title, str) else None
        out.append(ContributedCommand(command=item["command"], title=resolve(title, f"{f}.title")))
    return out


def _nls_resolver(reader: FileReader, w: list[str]) -> Callable[[str | None, str], str | None]:
    cache: dict[str, Any] = {}

    def table() -> dict[str, Any] | None:
        if "nls" not in cache:
            cache["nls"] = None
            raw = reader("package.nls.json")
            if raw is None:
                w.append("package.nls.json: not found (localized strings unresolved)")
            else:
                try:
                    data, extra = parse_json_document(raw, "package.nls.json")
                    w.extend(extra)
                    cache["nls"] = data
                except ManifestError as exc:
                    w.append(str(exc))
        return cache["nls"]

    def resolve(value: str | None, field_name: str) -> str | None:
        if value is None:
            return None
        match = _NLS_RE.match(value)
        if not match:
            return value
        nls = table()
        if nls is None:
            return value
        entry = nls.get(match.group(1))
        if isinstance(entry, dict):
            entry = entry.get("message")
        if isinstance(entry, str):
            return entry
        w.append(f"{field_name}: NLS key {value!r} not found")
        return value

    return resolve


# --------------------------------------------------------------------------- #
# Generic helpers
# --------------------------------------------------------------------------- #


def _package_reader(pkg: ExtractedPackage, base_dir: str) -> FileReader:
    known = pkg.file_paths

    def read(rel: str) -> bytes | None:
        full = f"{base_dir}/{rel}" if base_dir else rel
        if full not in known:  # only files we extracted ourselves
            return None
        return pkg.read_bytes(full, MAX_LOCALE_FILE_BYTES)

    return read


def _as_str(value: Any, field_name: str, w: list[str]) -> str | None:
    if value is None or isinstance(value, str):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        w.append(f"{field_name}: expected string, got number (converted)")
        return str(value)
    w.append(f"{field_name}: expected string, got {type(value).__name__} (ignored)")
    return None


def _as_bool(value: Any, field_name: str, w: list[str]) -> bool | None:
    if value is None or isinstance(value, bool):
        return value
    w.append(f"{field_name}: expected boolean, got {type(value).__name__} (ignored)")
    return None


def _as_str_list(value: Any, field_name: str, w: list[str]) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        w.append(f"{field_name}: expected list, got string (treated as one item)")
        return [value]
    if not isinstance(value, list):
        w.append(f"{field_name}: expected list, got {type(value).__name__} (ignored)")
        return []
    out: list[str] = []
    for i, item in enumerate(value):
        if isinstance(item, str):
            out.append(item)
        else:
            w.append(f"{field_name}[{i}]: expected string, got {type(item).__name__} (ignored)")
    return out


def _dedupe(items: list[str], field_name: str, w: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item in seen:
            w.append(f"{field_name}: duplicate entry {item!r}")
            continue
        seen.add(item)
        out.append(item)
    return out


def _parse_person(value: Any, field_name: str, w: list[str]) -> tuple[str | None, str | None, str | None]:
    """Accept ``"Name <email> (url)"`` strings or ``{name, email, url}`` objects."""
    if value is None:
        return None, None, None
    if isinstance(value, str):
        match = _PERSON_RE.match(value)
        if not match:
            return value.strip() or None, None, None
        name, email, url = (g.strip() if g else None for g in match.groups())
        return name or None, email or None, url or None
    if isinstance(value, dict):
        return (
            _as_str(value.get("name"), f"{field_name}.name", w),
            _as_str(value.get("email"), f"{field_name}.email", w),
            _as_str(value.get("url"), f"{field_name}.url", w),
        )
    w.append(f"{field_name}: expected string or object")
    return None, None, None


def _url_field(value: Any, field_name: str, w: list[str]) -> str | None:
    if isinstance(value, dict):
        return _as_str(value.get("url"), f"{field_name}.url", w)
    return _as_str(value, field_name, w)
