"""Advanced static intelligence for browser and editor extensions.

Provides three defensive analysis capabilities beyond standard permission/regex scanners:
1. Cross-Boundary Dataflow & Taint-Chain Correlation (Source -> Bridge -> Sink):
   Correlates sensitive data sources (cookies, passwords, clipboard, storage) with
   exfiltration or execution sinks (fetch, sendBeacon, WebSocket, eval) both within
   a single file and across extension messaging boundaries (runtime.sendMessage -> onMessage).
2. Sleeper Logic & Anti-Analysis Evasion Detection:
   Identifies time-delayed activation ("sleeper" extensions using long alarms/timers
   or install-date comparisons), DevTools/webdriver evasion checks, security-extension
   enumeration, and hardcoded high-value target lists (crypto, banking, SSO, cloud).
3. Manifest-vs-Code Least-Privilege & Shadow Capability Audit:
   Cross-references declared manifest permissions against actual API calls in code
   to uncover over-privileged/staged permissions and permissionless "shadow" capabilities.

DEFENSIVE ONLY: Purely static text/manifest inspection; never executes extension code.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Optional

from .manifest import ExtensionManifest
from .static_analysis import CodeAnalysisResult, SCANNABLE_EXTENSIONS, MAX_ANALYZE_BYTES
from .unpack import ExtractedPackage


# --------------------------------------------------------------------------- #
# Data Models
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class DataflowChain:
    """A correlated Source -> (Bridge) -> Sink dataflow or capability chain."""

    chain_id: str
    chain_type: str  # "intra_file" | "cross_context"
    source_kind: str
    source_file: str
    source_line: int
    sink_kind: str
    sink_file: str
    sink_line: int
    bridge: Optional[str] = None  # e.g. "btoa + runtime.sendMessage -> runtime.onMessage"
    confidence: str = "high"  # "high" | "medium"
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SleeperSignal:
    """A dormant trigger, anti-analysis check, or high-value target indicator."""

    id: str
    rule_name: str
    category: str  # "time_bomb" | "anti_analysis" | "high_value_targeting"
    severity: str  # "high" | "medium"
    file: str
    line: int
    excerpt: str
    description: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class PrivilegeAudit:
    """Manifest-vs-Code least-privilege and shadow capability audit."""

    declared_permissions: list[str] = field(default_factory=list)
    used_permissions: list[str] = field(default_factory=list)
    unused_declared_permissions: list[str] = field(default_factory=list)
    shadow_capabilities: list[str] = field(default_factory=list)
    hygiene_score: int = 100
    summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AdvancedAnalysisResult:
    """Combined advanced intelligence output for an extension package."""

    dataflow_chains: list[DataflowChain] = field(default_factory=list)
    sleeper_signals: list[SleeperSignal] = field(default_factory=list)
    privilege_audit: Optional[PrivilegeAudit] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "dataflow_chains": [c.to_dict() for c in self.dataflow_chains],
            "sleeper_signals": [s.to_dict() for s in self.sleeper_signals],
            "privilege_audit": self.privilege_audit.to_dict() if self.privilege_audit else None,
        }


# --------------------------------------------------------------------------- #
# 1. Dataflow & Cross-Boundary Taint Correlation
# --------------------------------------------------------------------------- #

_SOURCE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("document.cookie", re.compile(r"\bdocument\.cookie\b")),
    ("chrome.cookies", re.compile(r"\b(?:chrome|browser)\.cookies\.(?:get|getAll)\s*\(")),
    ("password_input", re.compile(r"input\[\s*type\s*=\s*['\"]?password['\"]?\s*\]|querySelector(?:All)?\s*\([^)]*password")),
    ("clipboard_read", re.compile(r"\bnavigator\.clipboard\.read(?:Text)?\s*\(")),
    ("web_storage", re.compile(r"\b(?:localStorage|sessionStorage)\.(?:getItem|key)\s*\(|\bObject\.entries\s*\(\s*localStorage\s*\)")),
    ("keystroke_capture", re.compile(r"\.addEventListener\s*\(\s*['\"]key(?:down|press|up)['\"]")),
    ("browser_history", re.compile(r"\b(?:chrome|browser)\.history\.search\s*\(")),
]

_TRANSFORM_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("btoa", re.compile(r"\bbtoa\s*\(")),
    ("JSON.stringify", re.compile(r"\bJSON\.stringify\s*\(")),
    ("encodeURIComponent", re.compile(r"\bencodeURIComponent\s*\(")),
]

_SINK_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("fetch", re.compile(r"\bfetch\s*\(")),
    ("XMLHttpRequest", re.compile(r"\bnew\s+XMLHttpRequest\b|\.send\s*\(")),
    ("sendBeacon", re.compile(r"\bnavigator\.sendBeacon\s*\(")),
    ("WebSocket", re.compile(r"\bnew\s+WebSocket\s*\(")),
    ("dynamic_eval", re.compile(r"\beval\s*\(|\bnew\s+Function\s*\(")),
]

_MSG_SEND_RE = re.compile(r"\b(?:chrome|browser)\.runtime\.sendMessage\s*\(|\bwindow\.postMessage\s*\(")
_MSG_RECV_RE = re.compile(r"\b(?:chrome|browser)\.runtime\.onMessage\.addListener\s*\(|\bwindow\.addEventListener\s*\(\s*['\"]message['\"]")


def _find_first_matches(lines: list[str], patterns: list[tuple[str, re.Pattern[str]]]) -> list[tuple[str, int]]:
    hits: list[tuple[str, int]] = []
    seen_kinds: set[str] = set()
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("//", "/*", "*")):
            continue
        for kind, pat in patterns:
            if kind not in seen_kinds and pat.search(line):
                seen_kinds.add(kind)
                hits.append((kind, idx))
    return hits


def _chain_id(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:12]


# --------------------------------------------------------------------------- #
# 2. Sleeper Logic & Anti-Analysis Rules
# --------------------------------------------------------------------------- #

_SLEEPER_RULES: list[tuple[str, str, str, str, re.Pattern[str]]] = [
    (
        "long_alarm_delay",
        "time_bomb",
        "high",
        "Deferred execution via chrome.alarms.create with long delay (>= 60 min).",
        re.compile(r"\b(?:chrome|browser)\.alarms\.create\s*\([^)]*(?:delayInMinutes|periodInMinutes)\s*:\s*(?:[6-9]\d|\d{3,})"),
    ),
    (
        "install_date_time_gate",
        "time_bomb",
        "high",
        "Time-bomb pattern comparing current time against install timestamp or multi-day constant.",
        re.compile(r"(?:Date\.now\(\)|getTime\(\))\s*-\s*\w*(?:install|init|start|first)\w*|\*\s*24\s*\*\s*60\s*\*\s*60\s*\*\s*1000|\b86400000\b", re.IGNORECASE),
    ),
    (
        "long_settimeout_delay",
        "time_bomb",
        "medium",
        "Multi-hour setTimeout delay (potential dormant activation).",
        re.compile(r"\bsetTimeout\s*\([^,]+,\s*(?:\d{7,}|[^)]*\*\s*3600\s*\*\s*1000)"),
    ),
    (
        "devtools_evasion_check",
        "anti_analysis",
        "high",
        "Anti-analysis DevTools detection (outerWidth/innerWidth delta or debugger trap).",
        re.compile(r"(?:outerWidth\s*-\s*(?:window\.)?innerWidth|outerHeight\s*-\s*(?:window\.)?innerHeight)|\bdebugger\s*;"),
    ),
    (
        "automation_webdriver_check",
        "anti_analysis",
        "medium",
        "Sandbox/automation fingerprinting via navigator.webdriver or HeadlessChrome check.",
        re.compile(r"\bnavigator\.webdriver\b|HeadlessChrome", re.IGNORECASE),
    ),
    (
        "extension_enumeration",
        "anti_analysis",
        "medium",
        "Enumerates installed browser extensions via management.getAll (security/adblock evasion).",
        re.compile(r"\b(?:chrome|browser)\.management\.getAll\s*\("),
    ),
    (
        "high_value_target_list",
        "high_value_targeting",
        "high",
        "Hardcoded targeting of high-value crypto wallets, SSO portals, or cloud consoles.",
        re.compile(
            r"(?:metamask|phantom|coinbase|binance|exodus).*(?:login\.microsoftonline|accounts\.google|okta|console\.aws\.amazon)"
            r"|(?:login\.microsoftonline|accounts\.google|console\.aws\.amazon\.com|metamask\.io)",
            re.IGNORECASE,
        ),
    ),
]


# --------------------------------------------------------------------------- #
# 3. Manifest-vs-Code Least-Privilege Mapping
# --------------------------------------------------------------------------- #

_PERMISSION_USAGE_PATTERNS: dict[str, re.Pattern[str]] = {
    "cookies": re.compile(r"\b(?:chrome|browser)\.cookies\b"),
    "tabs": re.compile(r"\b(?:chrome|browser)\.tabs\b"),
    "history": re.compile(r"\b(?:chrome|browser)\.history\b"),
    "bookmarks": re.compile(r"\b(?:chrome|browser)\.bookmarks\b"),
    "downloads": re.compile(r"\b(?:chrome|browser)\.downloads\b"),
    "management": re.compile(r"\b(?:chrome|browser)\.management\b"),
    "alarms": re.compile(r"\b(?:chrome|browser)\.alarms\b"),
    "storage": re.compile(r"\b(?:chrome|browser)\.storage\b"),
    "scripting": re.compile(r"\b(?:chrome|browser)\.scripting\b"),
    "webRequest": re.compile(r"\b(?:chrome|browser)\.webRequest\b"),
    "declarativeNetRequest": re.compile(r"\b(?:chrome|browser)\.declarativeNetRequest\b"),
    "clipboardRead": re.compile(r"\bnavigator\.clipboard\.read(?:Text)?\b"),
    "clipboardWrite": re.compile(r"\bnavigator\.clipboard\.write(?:Text)?\b"),
    "debugger": re.compile(r"\b(?:chrome|browser)\.debugger\b"),
    "geolocation": re.compile(r"\bnavigator\.geolocation\b"),
    "notifications": re.compile(r"\b(?:chrome|browser)\.notifications\b"),
    "contextMenus": re.compile(r"\b(?:chrome|browser)\.contextMenus\b"),
    "identity": re.compile(r"\b(?:chrome|browser)\.identity\b"),
}

# Sensitive capabilities that work without any manifest permission
_SHADOW_CAPABILITY_RULES = {
    "password_field_query",
    "password_attribute_selector",
    "keylogger_listener",
    "form_submit_interception",
    "cookie_access",
}


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #


def analyze_advanced(
    pkg: ExtractedPackage,
    manifest: ExtensionManifest,
    code_result: Optional[CodeAnalysisResult] = None,
) -> AdvancedAnalysisResult:
    """Run dataflow correlation, sleeper/evasion detection, and least-privilege audit."""
    file_texts: dict[str, str] = {}
    for rel_path in sorted(f.path for f in pkg.files):
        lower = rel_path.lower()
        if not any(lower.endswith(ext) for ext in SCANNABLE_EXTENSIONS):
            continue
        if lower.endswith(".json"):
            continue
        full_path = pkg.root / rel_path
        try:
            if not full_path.is_file() or full_path.stat().st_size > MAX_ANALYZE_BYTES:
                continue
            file_texts[rel_path] = full_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

    chains = _detect_dataflow_chains(file_texts)
    sleeper_signals = _detect_sleeper_signals(file_texts)
    privilege_audit = _audit_least_privilege(manifest, file_texts, code_result)

    return AdvancedAnalysisResult(
        dataflow_chains=chains,
        sleeper_signals=sleeper_signals,
        privilege_audit=privilege_audit,
    )


def _detect_dataflow_chains(file_texts: dict[str, str]) -> list[DataflowChain]:
    chains: list[DataflowChain] = []
    seen_ids: set[str] = set()

    msg_senders: list[tuple[str, int, str, int]] = []  # (file, msg_line, source_kind, source_line)
    msg_receivers: list[tuple[str, int, str, int]] = []  # (file, recv_line, sink_kind, sink_line)

    for rel_path, content in file_texts.items():
        lines = content.splitlines()
        sources = _find_first_matches(lines, _SOURCE_PATTERNS)
        transforms = _find_first_matches(lines, _TRANSFORM_PATTERNS)
        sinks = _find_first_matches(lines, _SINK_PATTERNS)

        transform_str = " + ".join(t[0] for t in transforms[:2]) if transforms else None

        # Intra-file Source -> Sink
        if sources and sinks:
            src_kind, src_line = sources[0]
            sink_kind, sink_line = sinks[0]
            cid = _chain_id("intra", rel_path, src_kind, sink_kind)
            if cid not in seen_ids:
                seen_ids.add(cid)
                bridge = f"via {transform_str}" if transform_str else None
                chains.append(
                    DataflowChain(
                        chain_id=cid,
                        chain_type="intra_file",
                        source_kind=src_kind,
                        source_file=rel_path,
                        source_line=src_line,
                        sink_kind=sink_kind,
                        sink_file=rel_path,
                        sink_line=sink_line,
                        bridge=bridge,
                        confidence="high" if transforms or len(sources) > 1 else "medium",
                        description=(
                            f"Intra-file flow in {rel_path}: sensitive source '{src_kind}' (L{src_line}) "
                            f"co-occurs with sink '{sink_kind}' (L{sink_line})"
                            + (f" [{bridge}]" if bridge else "")
                            + "."
                        ),
                    )
                )

        # Cross-context messaging senders & receivers
        if sources:
            for idx, line in enumerate(lines, start=1):
                if _MSG_SEND_RE.search(line):
                    msg_senders.append((rel_path, idx, sources[0][0], sources[0][1]))
                    break

        if sinks:
            for idx, line in enumerate(lines, start=1):
                if _MSG_RECV_RE.search(line):
                    msg_receivers.append((rel_path, idx, sinks[0][0], sinks[0][1]))
                    break

    # Correlate senders -> receivers across different files
    for s_file, s_msg_line, src_kind, src_line in msg_senders:
        for r_file, r_msg_line, sink_kind, sink_line in msg_receivers:
            if s_file == r_file:
                continue
            cid = _chain_id("cross", s_file, src_kind, r_file, sink_kind)
            if cid not in seen_ids:
                seen_ids.add(cid)
                chains.append(
                    DataflowChain(
                        chain_id=cid,
                        chain_type="cross_context",
                        source_kind=src_kind,
                        source_file=s_file,
                        source_line=src_line,
                        sink_kind=sink_kind,
                        sink_file=r_file,
                        sink_line=sink_line,
                        bridge=f"runtime.sendMessage ({s_file}:L{s_msg_line}) -> onMessage ({r_file}:L{r_msg_line})",
                        confidence="high",
                        description=(
                            f"Cross-context exfiltration path: '{src_kind}' in {s_file}:L{src_line} "
                            f"bridged via extension messaging to '{sink_kind}' sink in {r_file}:L{sink_line}."
                        ),
                    )
                )

    return chains


def _detect_sleeper_signals(file_texts: dict[str, str]) -> list[SleeperSignal]:
    signals: list[SleeperSignal] = []
    seen_rules_per_file: set[tuple[str, str]] = set()

    for rel_path, content in file_texts.items():
        for line_idx, line in enumerate(content.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("//", "/*", "*")):
                continue
            for rule_name, category, severity, desc, pattern in _SLEEPER_RULES:
                if (rel_path, rule_name) in seen_rules_per_file:
                    continue
                m = pattern.search(line)
                if m:
                    seen_rules_per_file.add((rel_path, rule_name))
                    excerpt = stripped[:120]
                    sig_id = _chain_id("sleeper", rule_name, rel_path, str(line_idx))
                    signals.append(
                        SleeperSignal(
                            id=sig_id,
                            rule_name=rule_name,
                            category=category,
                            severity=severity,
                            file=rel_path,
                            line=line_idx,
                            excerpt=excerpt,
                            description=desc,
                        )
                    )
    return signals


def _audit_least_privilege(
    manifest: ExtensionManifest,
    file_texts: dict[str, str],
    code_result: Optional[CodeAnalysisResult],
) -> PrivilegeAudit:
    declared = sorted(set(manifest.permissions))
    combined_code = "\n".join(file_texts.values())

    used: list[str] = []
    unused: list[str] = []
    for perm in declared:
        pat = _PERMISSION_USAGE_PATTERNS.get(perm)
        if pat is None:
            # Unknown/unmapped permission: do not falsely mark unused
            used.append(perm)
        elif pat.search(combined_code):
            used.append(perm)
        else:
            unused.append(perm)

    shadow_caps: list[str] = []
    if code_result:
        shadow_caps = sorted({
            f.rule_name for f in code_result.findings
            if f.rule_name in _SHADOW_CAPABILITY_RULES
        })

    # Hygiene score: start at 100, penalize unused declared permissions and shadow capabilities
    penalty = (len(unused) * 15) + (len(shadow_caps) * 12)
    hygiene_score = max(0, min(100, 100 - penalty))

    summary_parts: list[str] = []
    if unused:
        summary_parts.append(f"{len(unused)} unused/staged permission(s): {', '.join(unused)}")
    if shadow_caps:
        summary_parts.append(f"{len(shadow_caps)} permissionless shadow capability(ies): {', '.join(shadow_caps)}")
    if not summary_parts:
        summary = "Least-privilege hygiene OK: all declared permissions are used and no shadow capabilities detected."
    else:
        summary = "; ".join(summary_parts) + "."

    return PrivilegeAudit(
        declared_permissions=declared,
        used_permissions=used,
        unused_declared_permissions=unused,
        shadow_capabilities=shadow_caps,
        hygiene_score=hygiene_score,
        summary=summary,
    )
