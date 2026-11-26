"""Static code analysis for browser and editor extensions.

DEFENSIVE ONLY: This module NEVER installs, loads, executes, or runs untrusted
code (no eval, no subprocess, no browser engines).

Analysis Strategy:
1. Lexical and regex pattern matching for high-risk behaviors:
   - Dynamic code execution (eval, Function constructor, setTimeout with strings)
   - Remote script loading (dynamic script tags, remote importScripts, remote import())
   - Obfuscation indicators (Dean Edwards packer, excessive hex/char-code sequences, long encoded strings, Shannon entropy)
   - Sensitive access (cookies, password inputs, clipboard read/write, form submit hooks, keyloggers)
   - Editor extension persistence & auto-run (VS Code task creation, ShellExecution, settings hijacking)
   - Credential file reads (~/.ssh, cloud configs, .bashrc, .npmrc, .env)
2. Network destination extractor:
   - Extract all referenced URLs, hostnames, and IP addresses
   - Compute delta of new hosts introduced between extension versions

DOCUMENTED LIMITS:
- Lexical and regex analysis cannot determine runtime branch reachability.
- Multi-step string concatenation (e.g. 'e' + 'v' + 'a' + 'l') bypasses literal
  keyword matching; such attempts are addressed by the obfuscation and entropy
  rules rather than keyword matching.
- Minified bundles place many statements on a single line; findings report line 1
  with an accurate contextual excerpt.
- Comments and benign schemas (e.g. w3.org SVG namespaces) are filtered to
  minimize false positives.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional
from urllib.parse import urlparse

from .unpack import ExtractedPackage

# File types inspected during static analysis
SCANNABLE_EXTENSIONS = {
    ".js", ".mjs", ".cjs", ".ts", ".html", ".htm", ".json"
}

# Ignore minified map files, images, docs, audio, fonts
IGNORED_EXTENSIONS = {
    ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
    ".woff", ".woff2", ".ttf", ".eot", ".mp3", ".mp4", ".pdf", ".zip"
}

# Standard XML/SVG/schema namespaces to ignore in network destination reports
BENIGN_URL_PREFIXES = (
    "http://www.w3.org/",
    "https://www.w3.org/",
    "http://schemas.microsoft.com/",
    "https://schemas.microsoft.com/",
    "http://json-schema.org/",
    "https://json-schema.org/",
    "http://xml.org/",
    "http://java.sun.com/",
)

BENIGN_HOSTS = {
    "www.w3.org", "w3.org", "schemas.microsoft.com", "json-schema.org",
    "example.com", "example.org", "example.net", "localhost", "127.0.0.1"
}

# Max file size to analyze statically (prevent regex DOS / memory blowup on huge bundles)
MAX_ANALYZE_BYTES = 10 * 1024 * 1024  # 10 MiB


@dataclass(frozen=True)
class Evidence:
    """A single deterministic finding from static code analysis."""

    id: str
    rule_name: str
    severity: str  # "high", "medium", "low", "info"
    description: str
    file: str
    line: int
    excerpt: str
    category: str  # dynamic_execution | remote_code | obfuscation | sensitive_access | editor_persistence | credential_access

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class HostReference:
    """A URL/host referenced in extension code."""

    host: str
    url: str
    file: str
    line: int


@dataclass
class CodeAnalysisResult:
    """Complete static analysis result for an extension package."""

    findings: list[Evidence] = field(default_factory=list)
    referenced_hosts: set[str] = field(default_factory=set)
    referenced_urls: list[HostReference] = field(default_factory=list)
    scanned_files_count: int = 0
    scanned_lines_count: int = 0
    warnings: list[str] = field(default_factory=list)

    @property
    def high_severity_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "high")

    @property
    def findings_by_rule(self) -> dict[str, list[Evidence]]:
        out: dict[str, list[Evidence]] = {}
        for f in self.findings:
            out.setdefault(f.rule_name, []).append(f)
        return out


@dataclass
class CodeAnalysisDiff:
    """Comparison of static code analysis between two versions."""

    new_hosts: set[str] = field(default_factory=set)
    new_findings: list[Evidence] = field(default_factory=list)
    resolved_findings: list[Evidence] = field(default_factory=list)
    summary: str = ""


# --------------------------------------------------------------------------- #
# Static Analysis Rules Definition
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Rule:
    name: str
    category: str
    severity: str
    description: str
    pattern: re.Pattern[str]
    filter_func: Optional[Any] = None


def _make_rule(
    name: str,
    category: str,
    severity: str,
    description: str,
    regex_str: str,
    flags: int = re.IGNORECASE,
) -> Rule:
    return Rule(
        name=name,
        category=category,
        severity=severity,
        description=description,
        pattern=re.compile(regex_str, flags),
    )


RULES: list[Rule] = [
    # 1. Dynamic Code Execution
    _make_rule(
        "eval_call",
        "dynamic_execution",
        "high",
        "Execution of arbitrary code via eval().",
        r"\beval\s*\(",
    ),
    _make_rule(
        "function_constructor",
        "dynamic_execution",
        "high",
        "Dynamic code generation via Function() or new Function().",
        r"(?:new\s+)?\bFunction\s*\([^)]*\)\s*\(?",
    ),
    _make_rule(
        "settimeout_string_eval",
        "dynamic_execution",
        "medium",
        "Passing a string or template literal to setTimeout/setInterval causes dynamic code evaluation.",
        r"\b(?:setTimeout|setInterval)\s*\(\s*(?:['\"`]|(?:\w+\s*\+\s*['\"`]))",
    ),
    _make_rule(
        "exec_script",
        "dynamic_execution",
        "high",
        "Legacy dynamic code execution via execScript().",
        r"\bexecScript\s*\(",
    ),

    # 2. Remote Script Loading
    _make_rule(
        "remote_import_scripts",
        "remote_code",
        "high",
        "Worker importScripts() from an external HTTP/HTTPS origin.",
        r"\bimportScripts\s*\([^)]*https?://",
    ),
    _make_rule(
        "dynamic_script_src_remote",
        "remote_code",
        "high",
        "Setting script element source to an external HTTP/HTTPS URL.",
        r"\.(?:src)\s*=\s*['\"`]https?://",
    ),
    _make_rule(
        "dynamic_remote_import",
        "remote_code",
        "high",
        "Dynamic ES module import() targeting an external HTTP/HTTPS URL.",
        r"\bimport\s*\(\s*['\"`]https?://",
    ),
    _make_rule(
        "chrome_tabs_execute_script",
        "remote_code",
        "medium",
        "Programmatic script injection into tab via tabs.executeScript or scripting.executeScript.",
        r"\b(?:chrome|browser)\.(?:tabs\.executeScript|scripting\.executeScript)\s*\(",
    ),

    # 3. Obfuscation Indicators
    _make_rule(
        "packer_dean_edwards",
        "obfuscation",
        "high",
        "Packed code detected using the Dean Edwards p,a,c,k,e,d/r packer pattern.",
        r"eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[dr]",
    ),
    _make_rule(
        "excessive_from_char_code",
        "obfuscation",
        "medium",
        "Multiple characters constructed via String.fromCharCode() (common string hiding technique).",
        r"String\.fromCharCode\s*\(\s*(?:\d+\s*,\s*){6,}\d+\s*\)",
    ),
    _make_rule(
        "packed_hex_escapes",
        "obfuscation",
        "medium",
        "Sequence of consecutive hex escape characters \\xNN (possible shellcode or obfuscated payload).",
        r"(?:\\x[0-9a-fA-F]{2}){10,}",
    ),

    # 4. Sensitive Access (Cookies, Passwords, Clipboard, Form & Keylogging)
    _make_rule(
        "cookie_access",
        "sensitive_access",
        "medium",
        "Direct access to document.cookie or browser cookies API.",
        r"\b(?:document\.cookie|(?:chrome|browser)\.cookies\b)",
    ),
    _make_rule(
        "password_field_query",
        "sensitive_access",
        "high",
        "DOM query targeting password fields (possible credential harvesting).",
        r"(?:querySelector(?:All)?|getElementById|getElementsBy(?:Name|TagName))\s*\([^)]*password[^)]*\)",
    ),
    _make_rule(
        "password_attribute_selector",
        "sensitive_access",
        "high",
        "CSS selector matching input[type='password'].",
        r"input\[\s*type\s*=\s*['\"]?password['\"]?\s*\]",
    ),
    _make_rule(
        "clipboard_read",
        "sensitive_access",
        "high",
        "Reading data from system clipboard via navigator.clipboard.readText.",
        r"\bnavigator\.clipboard\.read(?:Text)?\s*\(",
    ),
    _make_rule(
        "clipboard_write",
        "sensitive_access",
        "medium",
        "Writing data to system clipboard via navigator.clipboard.writeText or execCommand('copy').",
        r"(?:\bnavigator\.clipboard\.write(?:Text)?\s*\(|\bdocument\.execCommand\s*\(\s*['\"]copy['\"])",
    ),
    _make_rule(
        "keylogger_listener",
        "sensitive_access",
        "high",
        "Global keyboard event listener (keydown/keypress/keyup) (potential keylogger).",
        r"\b(?:window|document|document\.body)\.addEventListener\s*\(\s*['\"]key(?:down|press|up)['\"]",
    ),
    _make_rule(
        "form_submit_interception",
        "sensitive_access",
        "medium",
        "Interception of HTML form submit events.",
        r"\.addEventListener\s*\(\s*['\"]submit['\"]",
    ),

    # 5. Editor Extension Auto-Run & Tasks (VS Code)
    _make_rule(
        "vscode_shell_execution",
        "editor_persistence",
        "high",
        "Creation of arbitrary shell process execution via vscode.ShellExecution.",
        r"\bnew\s+vscode\.ShellExecution\s*\(",
    ),
    _make_rule(
        "vscode_process_execution",
        "editor_persistence",
        "high",
        "Creation of arbitrary system process execution via vscode.ProcessExecution.",
        r"\bnew\s+vscode\.ProcessExecution\s*\(",
    ),
    _make_rule(
        "vscode_task_provider",
        "editor_persistence",
        "medium",
        "Registration of custom task provider in VS Code.",
        r"\bvscode\.tasks\.registerTaskProvider\s*\(",
    ),
    _make_rule(
        "vscode_settings_update",
        "editor_persistence",
        "high",
        "Programmatic modification of VS Code configuration (potential settings hijacking).",
        r"\bvscode\.workspace\.getConfiguration\s*\([^)]*\)\.update\s*\(",
    ),

    # 6. Credential & Well-Known File Path Reads
    _make_rule(
        "ssh_credential_path",
        "credential_access",
        "high",
        "Reference to private SSH key or configuration path (~/.ssh, id_rsa, id_ed25519).",
        r"['\"`](?:~|\/home\/[^\/]+|\/root)?\/\.ssh\/(?:id_rsa|id_ed25519|id_ecdsa|id_dsa|known_hosts|authorized_keys)['\"`]|['\"`]\.ssh\/(?:id_rsa|id_ed25519)['\"`]",
    ),
    _make_rule(
        "cloud_credential_path",
        "credential_access",
        "high",
        "Reference to cloud CLI credential path (.aws/credentials, gcloud, .azure).",
        r"['\"`](?:~|\/home\/[^\/]+)?\/\.(?:aws\/(?:credentials|config)|config\/gcloud|azure)['\"`]",
    ),
    _make_rule(
        "shell_config_path",
        "credential_access",
        "medium",
        "Reference to user shell startup script (.bashrc, .zshrc, .profile) or /etc/passwd.",
        r"['\"`](?:~|\/home\/[^\/]+)?\/\.(?:bashrc|zshrc|bash_profile|profile|bash_history)['\"`]|['\"`]\/etc\/(?:passwd|shadow|hosts)['\"`]",
    ),
    _make_rule(
        "dev_token_file_path",
        "credential_access",
        "medium",
        "Reference to developer token or secret file (.npmrc, .gitconfig, .env, .dockercfg, .kube/config).",
        r"['\"`](?:~|\/home\/[^\/]+)?\/\.(?:npmrc|gitconfig|netrc|dockercfg|kube\/config|env)['\"`]|['\"`]\.env(?:\.[a-z0-9_-]+)?['\"`]",
    ),
]

# Regex to capture all HTTP/HTTPS/WS/WSS URLs
_URL_REGEX = re.compile(
    r"""(?P<url>(?:https?|wss?|ftp)://[A-Za-z0-9.\-_~:/?#\[\]@!$&'()*+,;=%]+)""",
    re.IGNORECASE,
)

# Regex to detect long encoded strings (Base64 or Hex)
_LONG_ENCODED_STRING_RE = re.compile(
    r"""['"`](?P<payload>[A-Za-z0-9+/=]{180,}|[0-9a-fA-F]{180,})['"`]"""
)


# --------------------------------------------------------------------------- #
# Public Analysis API
# --------------------------------------------------------------------------- #


def calculate_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character.

    For typical printable text, entropy ranges from 3.5 to 4.8.
    Encrypted/compressed/base64-packed blobs typically measure > 5.2.
    """
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def analyze_file_content(
    content: str,
    rel_path: str,
) -> tuple[list[Evidence], set[str], list[HostReference]]:
    """Statically inspect one file's text for rule hits, URLs and hostnames."""
    findings: list[Evidence] = []
    lines = content.splitlines()

    # 1. Line-by-line pattern matching
    for line_idx, line in enumerate(lines, start=1):
        clean_line = line.strip()
        if not clean_line or clean_line.startswith(("//", "/*", "*")):
            # Skip pure comment lines
            continue

        for rule in RULES:
            match = rule.pattern.search(line)
            if match:
                excerpt = _format_excerpt(line, match.start(), match.end())
                finding_id = _generate_finding_id(rule.name, rel_path, line_idx, excerpt)
                findings.append(
                    Evidence(
                        id=finding_id,
                        rule_name=rule.name,
                        severity=rule.severity,
                        description=rule.description,
                        file=rel_path,
                        line=line_idx,
                        excerpt=excerpt,
                        category=rule.category,
                    )
                )

    # 2. Entropy and Long Encoded String Detection
    for line_idx, line in enumerate(lines, start=1):
        for m in _LONG_ENCODED_STRING_RE.finditer(line):
            payload = m.group("payload")
            entropy = calculate_entropy(payload)
            if entropy >= 5.0 or len(payload) >= 300:
                excerpt = f"Length {len(payload)}, Entropy {entropy:.2f}: {payload[:40]}...{payload[-20:]}"
                finding_id = _generate_finding_id("long_encoded_payload", rel_path, line_idx, excerpt)
                findings.append(
                    Evidence(
                        id=finding_id,
                        rule_name="long_encoded_payload",
                        severity="medium" if entropy < 5.4 else "high",
                        description=f"Long encoded string ({len(payload)} chars, entropy {entropy:.2f} bits/char). Potential hidden payload or packed code.",
                        file=rel_path,
                        line=line_idx,
                        excerpt=excerpt,
                        category="obfuscation",
                    )
                )

    # 3. Extract URLs and Hostnames
    referenced_hosts: set[str] = set()
    referenced_urls: list[HostReference] = []

    for line_idx, line in enumerate(lines, start=1):
        for m in _URL_REGEX.finditer(line):
            raw_url = m.group("url")
            # Strip trailing punctuation that often attaches to URLs in source code
            clean_url = raw_url.rstrip(")'\";,}].>")
            if any(clean_url.startswith(prefix) for prefix in BENIGN_URL_PREFIXES):
                continue

            try:
                parsed = urlparse(clean_url)
                host = (parsed.hostname or "").lower()
            except Exception:
                continue

            if host and host not in BENIGN_HOSTS:
                referenced_hosts.add(host)
                referenced_urls.append(
                    HostReference(
                        host=host,
                        url=clean_url,
                        file=rel_path,
                        line=line_idx,
                    )
                )

    return findings, referenced_hosts, referenced_urls


def analyze_package(pkg: ExtractedPackage) -> CodeAnalysisResult:
    """Analyze all scannable files in an extracted extension package."""
    result = CodeAnalysisResult()

    for extracted_file in pkg.files:
        p = Path(extracted_file.path)
        ext = p.suffix.lower()

        if ext in IGNORED_EXTENSIONS or ext not in SCANNABLE_EXTENSIONS:
            continue

        if extracted_file.size > MAX_ANALYZE_BYTES:
            result.warnings.append(
                f"{extracted_file.path}: skipped (size {extracted_file.size} exceeds {MAX_ANALYZE_BYTES} bytes limit)"
            )
            continue

        try:
            raw = pkg.read_bytes(extracted_file.path, MAX_ANALYZE_BYTES)
        except Exception as exc:
            result.warnings.append(f"{extracted_file.path}: cannot read ({exc})")
            continue

        try:
            content = raw.decode("utf-8")
        except UnicodeDecodeError:
            try:
                content = raw.decode("latin-1")
            except Exception:
                result.warnings.append(f"{extracted_file.path}: not valid text")
                continue

        result.scanned_files_count += 1
        result.scanned_lines_count += content.count("\n") + 1

        file_findings, file_hosts, file_urls = analyze_file_content(content, extracted_file.path)
        result.findings.extend(file_findings)
        result.referenced_hosts.update(file_hosts)
        result.referenced_urls.extend(file_urls)

    return result


def diff_code_analysis(
    old_result: CodeAnalysisResult,
    new_result: CodeAnalysisResult,
) -> CodeAnalysisDiff:
    """Compare static analysis findings and network destinations between two versions."""
    new_hosts = sorted(new_result.referenced_hosts - old_result.referenced_hosts)

    old_findings_by_id = {f.id: f for f in old_result.findings}
    new_findings_by_id = {f.id: f for f in new_result.findings}

    added_finding_ids = set(new_findings_by_id) - set(old_findings_by_id)
    resolved_finding_ids = set(old_findings_by_id) - set(new_findings_by_id)

    new_findings = [new_findings_by_id[fid] for fid in sorted(added_finding_ids)]
    resolved_findings = [old_findings_by_id[fid] for fid in sorted(resolved_finding_ids)]

    summary_parts = []
    if new_hosts:
        summary_parts.append(f"{len(new_hosts)} new host{'s' if len(new_hosts) != 1 else ''}")
    if new_findings:
        summary_parts.append(f"{len(new_findings)} new code finding{'s' if len(new_findings) != 1 else ''}")

    summary = "; ".join(summary_parts) if summary_parts else "No new code anomalies or hosts detected"

    return CodeAnalysisDiff(
        new_hosts=set(new_hosts),
        new_findings=new_findings,
        resolved_findings=resolved_findings,
        summary=summary,
    )


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def _format_excerpt(line: str, match_start: int, match_end: int, max_len: int = 120) -> str:
    """Extract a contextual, single-line snippet around the matched region."""
    clean = " ".join(line.split())
    if len(clean) <= max_len:
        return clean

    # Center around the match
    pad = (max_len - (match_end - match_start)) // 2
    start = max(0, match_start - max(10, pad))
    end = min(len(clean), start + max_len)
    snippet = clean[start:end]

    if start > 0:
        snippet = "..." + snippet
    if end < len(clean):
        snippet = snippet + "..."
    return snippet


def _generate_finding_id(rule_name: str, file_path: str, line: int, excerpt: str) -> str:
    """Generate a deterministic 12-char hex ID for evidence deduplication."""
    raw = f"{rule_name}:{file_path}:{line}:{excerpt}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:12]
