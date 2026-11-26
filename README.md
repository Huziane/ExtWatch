# ExtWatch

**ExtWatch** is a defensive, static analysis and risk monitoring tool for browser (`.crx`, `.xpi`, `.zip`) and code-editor (`.vsix`) extensions. Designed specifically for small technical engineering teams without a dedicated Security Operations Center (SOC), ExtWatch monitors extensions and alerts whenever an update changes the extension's risk profile.

Every alert is **explainable**: no score is assigned without concrete, traceable evidence IDs and human-readable rationale.

---

## Safety Disclaimer

> **IMPORTANT NOTICE:**  
> ExtWatch is a defensive static analysis tool. ExtWatch **never** installs, executes, or sandboxes untrusted extension packages. All analysis is strictly static (lexical parsing, AST/regex pattern detection, and manifest evaluation).
> 
> The bundled back-test cases (`extwatch/backtest_cases.py`) are **synthetic demonstrations** designed to prove detection logic against canonical supply chain attack patterns (phished publisher, sold extension, trojanized editor update, server-side remote script weaponization). They are **not** real malware samples and do not represent statistical epidemiological real-world distributions.
>
> **Live malware samples must only be inspected on dedicated, isolated analysis machines.**

---

## Key Capabilities

1. **Hostile-Package Hardened Unpacking:**
   - Enforces strict decompression ratio caps ($100\times$), max package size ($50\text{ MB}$), max entry counts ($10{,}000$), and uncompressed volume limits ($250\text{ MB}$).
   - Rejects Zip Slip path traversal, absolute paths, windows drive letters, control characters, encrypted archives, and symlinks/hardlinks.
   - Non-fatal warning on trailing/prepended non-ZIP bytes (e.g., standard `.crx` binary headers).

2. **Unified Manifest Parsing:**
   - Chrome / Chromium Manifest V2 & Manifest V3.
   - Firefox Manifest V2 & Manifest V3 (supports Gecko ID and applications block).
   - VS Code / Open VSX `package.json` (activation events, `contributes`, commands, browser/node entrypoints).

3. **Multi-Vector Risk & Static Analysis:**
   - **Static lexical & regex scanning:** Detects `eval()`, `Function()`, `document.write()`, remote script tags (`<script src="...">`), dynamic imports, and WebAssembly compilation.
   - **High-entropy payload detection:** Measures Shannon entropy across token literals to catch obfuscated hex/base64 strings.
   - **Sensitive resource access:** Flags clipboard, cookies, geolocation, webcam, and debugger APIs.
   - **Editor supply chain threats:** Identifies auto-run task contributions (`contributes.taskDefinitions`, `onStartupFinished`) and credential file path accesses (`~/.ssh`, `~/.aws`, `.kube/config`, `.env`, `id_rsa`).
   - **Host permission & network destination extraction:** Detects hardcoded URLs, IPs, WebSocket endpoints, and broad host wildcards (`<all_urls>`, `*://*/*`).

4. **Version Diffing & Signal Correlation:**
   - Identifies publisher/maintainer changes (ownership transfers).
   - Flags expansion of permission scope and host match patterns (e.g., specific domain escalated to `<all_urls>`).
   - Tracks file churn, new network destinations, and binary size inflation.

5. **Deterministic Explainable Scoring (0–100):**
   - Pure, rule-driven scoring matrix in YAML (`risk_dictionary.yaml`) + compound signals (e.g., remote script combined with dynamic code execution).
   - Scores correlate with clear thresholds: **PASS** ($< 25$), **INFO** ($25 - 39$), **WARN** ($40 - 54$), and **ALERT** ($\ge 55$).
   - Strict evidence validation ensures zero hallucinations. All alerts fall back safely to deterministic offline templates.

6. **Conservative Collectors & Watchlist Automation:**
   - Local directory/file collector.
   - Rate-limited, cached Open VSX API collector with exponential backoff and `ETag`/`Last-Modified` conditional requests.
   - YAML watchlist monitoring with SQLite persistence.

7. **Minimal Local Dashboard:**
   - FastAPI and modern single-page dashboard with zero heavy external runtime dependencies.

---

## Architecture

```
                       +---------------------------------------+
                       |   Extension Package (.zip/.crx/.vsix) |
                       +-------------------+-------------------+
                                           |
                                           v
                       +---------------------------------------+
                       |         Safe Streaming Unpack         |
                       | (Zip Slip, Bomb, Symlink & Ratio Guard|
                       +-------------------+-------------------+
                                           |
                    +----------------------+----------------------+
                    |                                             |
                    v                                             v
     +------------------------------+             +------------------------------+
     |   Manifest & Metadata Parser |             |     Static Code Scanner      |
     |   (MV2, MV3, VS Code package)|             | (Entropy, APIs, Net, Tasks)  |
     +--------------+---------------+             +--------------+---------------+
                    |                                             |
                    +----------------------+----------------------+
                                           |
                                           v
                       +---------------------------------------+
                       |          Version Diff Engine          |
                       | (Publisher, Perms, Hosts, Code Diffs) |
                       +-------------------+-------------------+
                                           |
                                           v
                       +---------------------------------------+
                       |     Deterministic Scoring Engine      |
                       |  (Risk Dict YAML + Compound Signals)  |
                       +-------------------+-------------------+
                                           |
                    +----------------------+----------------------+
                    |                                             |
                    v                                             v
     +------------------------------+             +------------------------------+
     |    Evidence Explainer        |             |        History Store         |
     | (Template & Evidence Guard)  |             |      (SQLite Persistence)    |
     +--------------+---------------+             +--------------+---------------+
                    |                                             |
                    +----------------------+----------------------+
                                           |
                                           v
                       +---------------------------------------+
                       |    CLI Reports & Local Web Dashboard  |
                       +---------------------------------------+
```

---

## Installation

### Prerequisites
- Python 3.11+ (Python 3.12+ recommended)
- `pip`

### Install Locally
Clone the repository and install dependencies:
```bash
git clone https://github.com/pretty-hacker/extwatch.git
cd extwatch

# Create and activate virtual environment
python3 -m venv .venv
source .venv/bin/activate

# Install core and dev dependencies
pip install -e .
pip install -r requirements.txt
pip install fastapi uvicorn httpx
```

ExtWatch provides the `extwatch` command-line executable via `pyproject.toml`.

---

## CLI Usage Guide

The CLI supports five primary subcommands: `analyze`, `diff`, `watch`, `backtest`, and `dashboard`.

### 1. Single Package Analysis (`analyze`)
Analyzes a single extension package statically:
```bash
extwatch analyze path/to/extension.zip
```
To enable local AI explanation using your local Ollama model (e.g. `qwen2.5-coder`):
```bash
extwatch analyze path/to/extension.zip --ai
```
For JSON output:
```bash
extwatch analyze path/to/extension.zip --json
```

### 2. Version Diffing (`diff`)
Compares two versions of an extension to detect risk profile changes:
```bash
extwatch diff path/to/v1.0.0.zip path/to/v2.0.0.zip
```
With integrated local AI explanation:
```bash
extwatch diff path/to/v1.0.0.zip path/to/v2.0.0.zip --ai
```
Sample terminal output:
```text
============================================================
EXTWATCH VERSION DIFF REPORT
Old: v1.0.0.zip (1.0.0) -> New: v2.0.0.zip (2.0.0)
Verdict: ALERT (Score: 85/100)
============================================================
Publisher: Trusted Corp -> Malicious Buyer LLC [CHANGED]
Permission Changes:
  + cookies (HIGH)
  + webRequest (CRITICAL)
Host Pattern Changes:
  + <all_urls> (CRITICAL)
Static Findings Diff:
  + Found dynamic code evaluation (eval / Function)
  + High Shannon entropy string literal (obfuscation)
  + Found hardcoded credential file path (~/.ssh/id_rsa)
```

### 3. Watchlist Automation (`watch`)
Runs automated checks across a list of extensions defined in a YAML watchlist:
```bash
extwatch watch --watchlist watchlist.yaml --db-path extwatch.db
```
To run once and check for updates:
```bash
extwatch watch --watchlist watchlist.yaml --once
```

Example `watchlist.yaml`:
```yaml
extensions:
  - id: "com.example.extension"
    name: "Example Helper"
    source: "local"
    path: "./extensions/helper-1.2.0.zip"
  - id: "golang.Go"
    name: "Go Language Support"
    source: "openvsx"
```

### 4. Synthetic Back-test Harness (`backtest`)
Runs the synthetic evaluation suite to verify detection logic and measure metrics:
```bash
extwatch backtest
```
Output includes detailed confusion matrix metrics:
```text
======================================================================
EXTWATCH BACK-TEST EVALUATION RESULTS
======================================================================
Cases Evaluated : 7
True Positives  : 4
True Negatives  : 3
False Positives : 0
False Negatives : 0
Accuracy        : 100.0%
Precision       : 100.0%
Recall          : 100.0%
F1-Score        : 1.000
All test cases passed expected verdicts.
```

### 5. Local Web Dashboard (`dashboard`)
Starts a lightweight, zero-dependency local dashboard interface:
```bash
extwatch dashboard --port 8000 --db-path extwatch.db
```
Open `http://127.0.0.1:8000` in any web browser to view watchlist status, history, diffs, and evidence breakdowns.

---

## 3-Minute Live Demo Walkthrough

Try ExtWatch in 3 minutes using the built-in synthetic incident generator:

```bash
# 1. Run the back-test benchmark to see real supply-chain scenarios in action
extwatch backtest

# 2. Generate and inspect two synthetic versions in Python
python3 -c '
from extwatch.backtest_cases import get_all_test_cases
from extwatch.diff import diff_versions
from extwatch.scoring import calculate_risk_score
from extwatch.explainer import TemplateExplainer

cases = get_all_test_cases()
incident = cases[0]  # Phished developer account scenario
print(f"Scenario: {incident.description}")

res = incident.generator()
score = calculate_risk_score(res.diff, res.new_findings)
explainer = TemplateExplainer()
narrative = explainer.explain(score.evidence)

print(f"Resulting Score: {score.score} ({score.verdict})")
print("Summary:", narrative.summary)
print("Key Findings:", narrative.findings)
print("Actionable Advice:", narrative.actionable_advice)
'

# 3. Start the local dashboard
extwatch dashboard --port 8000
```

---

## How to Add & Customize Rules

ExtWatch's detection logic is modular and can be extended without recompilation.

### 1. Adding Rules to `risk_dictionary.yaml`
Edit [`extwatch/data/risk_dictionary.yaml`](file:///home/pretty-hacker/browser_res/extwatch/data/risk_dictionary.yaml):
```yaml
permissions:
  new_sensitive_perm:
    weight: 20
    severity: "HIGH"
    category: "system_access"
    description: "Access to newly added sensitive browser capability"

static_patterns:
  eval_usage:
    weight: 15
    severity: "MEDIUM"
    category: "dynamic_code"
    description: "Dynamic code evaluation via eval() or Function()"
```

### 2. Adding Static Lexical/Regex Rules in `static_analysis.py`
Add new pattern matchers in [`extwatch/static_analysis.py`](file:///home/pretty-hacker/browser_res/extwatch/static_analysis.py):
1. Define your regex or lexical rule in `_STATIC_PATTERNS`.
2. Specify the matching `rule_id`, `category`, and severity.
3. If the pattern involves compound signals (such as remote script loading followed by execution), register a compound rule in [`extwatch/scoring.py`](file:///home/pretty-hacker/browser_res/extwatch/scoring.py).

---

## Documented Limitations & Expected False Positives

While ExtWatch delivers high fidelity on supply chain transitions, users should consider the following operational trade-offs:

1. **Obfuscation & Minification:**
   - Production web extensions frequently run code minifiers (e.g., Terser, Webpack). Minification alone can raise Shannon entropy moderately ($>4.5$), but ExtWatch calibrates high-entropy detection to long strings ($>40$ chars with entropy $>4.8$).
   - Legitimate extensions bundling large binary blobs or math tables may trigger low-severity entropy findings.
2. **Framework Bundles:**
   - Bundled dependencies (such as React, Angular, or polyfills) may reference `Function("return this")()` for global environment sniffing. ExtWatch reports these under `dynamic_execution`, but scoring combines this with version diffs to prevent false alarms on un-updated dependencies.
3. **Broad Host Access:**
   - Extensions designed specifically for ad-blocking, developer tooling, or password management legitimately require `<all_urls>` or `webRequest`. In such cases, baseline the extension's v1.0.0; ExtWatch will only raise high alerts when an extension *expands* from a narrow domain to broad access upon update.
4. **Static Analysis Bounds:**
   - ExtWatch does not run dynamic taint analysis or headless browser emulation. Advanced steganographic evasion (e.g., hiding payloads in image pixels or downloading payloads without invoking `eval`) requires defense-in-depth along with network-level perimeter monitoring.

---

## Testing & Quality Assurance

ExtWatch features an exhaustive test suite covering all phases:
- Unpack safety (Zip slip, symlinks, bombs, size limits, CRX header offset).
- Manifest parsing (Chrome MV2/MV3, Firefox MV2/MV3, VS Code package.json).
- Static lexical scanner, Shannon entropy, credential path detections.
- Version diff engine and permission host escalation.
- History SQLite storage and concurrent access.
- Template and evidence ID validation.
- Local and Open VSX collectors with mock server rate limits and caching.
- CLI commands and FastAPI dashboard endpoints.

Run the test suite:
```bash
pytest -v
```
