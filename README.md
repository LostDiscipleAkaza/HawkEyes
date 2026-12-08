# HawkEyes — Autonomous URL Threat Intelligence Engine

```
  ██╗  ██╗ █████╗ ██╗    ██╗██╗  ██╗███████╗██╗   ██╗███████╗███████╗
  ██║  ██║██╔══██╗██║    ██║██║ ██╔╝██╔════╝╚██╗ ██╔╝██╔════╝██╔════╝
  ███████║███████║██║ █╗ ██║█████═╝ █████╗   ╚████╔╝ █████╗  ███████╗
  ██╔══██║██╔══██║██║███╗██║██╔═██╗ ██╔══╝    ╚██╔╝  ██╔══╝  ╚════██║
  ██║  ██║██║  ██║╚███╔███╔╝██║ ╚██╗███████╗   ██║   ███████╗███████║
  ╚═╝  ╚═╝╚═╝  ╚═╝ ╚══╝╚══╝ ╚═╝  ╚═╝╚══════╝   ╚═╝   ╚══════╝╚══════╝
  ┌─────────────────────────────────────────────────────────────────┐
  │  H A W K E Y E S :: Advanced URL Threat Intelligence Radar  │
  │      Autonomous Threat Hunting, Phishing & Fraud Engine       
  └─────────────────────────────────────────────────────────────────┘
```

**HawkEyes** is a modular, multi-engine cybersecurity tool designed for SOC analysts, security researchers, and developers. It unmasks cloaked links, dissects infrastructure, hunts phishing kits, and cross-references global threat intelligence feeds to compute a calibrated 0–100 risk score and entity relationship graph.

---

## ⚡ Quick Start: Interactive Mode

Simply start HawkEyes without arguments. It will display the console banner, prompt you for the target URL on a new line, and let you select the scan type interactively:

```bash
python scan.py
```

```text
  [ HawkEyes Interactive Threat Investigation Console ]

  Enter target URL (or 'h' for history, 'k' for keys, 'q' to exit):
  hawk-eyes> https://suspicious-login.xyz

  Select Scan Mode:
    [1] Standard Threat Scan    - Fast: Heuristics, DNS, TLS, WHOIS, CT, Phishing, URLhaus
    [2] Deep Security Scan      - Standard + ASCII Threat Graph + VT Wait (Recommended)
    [3] Comprehensive Sandbox   - Live sandboxed execution (urlscan.io) + Extended VT (~30-45s)
    [4] Threat Graph Visualizer - Standard scan + exports interactive visual HTML graph
    [5] Quick Recon             - Instant offline analysis (heuristics, typosquatting, homoglyphs)
  Select mode [1-5] (default: 2): 2

  [+] Launching HawkEyes inspection against: https://suspicious-login.xyz ...
```

---

## 🚀 Command-Line Usage (CI/CD & Scripting)

HawkEyes also supports direct non-interactive command-line execution for pipelines and automated triage:

```bash
# Standard terminal report
python scan.py https://example.com

# Print ASCII threat relationship tree in terminal
python scan.py https://paypaal.com --graph

# Export standalone interactive HTML visual graph (SOC UI)
python scan.py https://paypaal.com --graph-html threat.html

# Full-wait scan (waits up to 60s for fresh VirusTotal analysis)
python scan.py https://paypaal.com --full-scan

# Live sandboxed DOM execution via urlscan.io
python scan.py https://paypaal.com --scan

# Output raw JSON (for SIEM / ELK ingestion)
python scan.py https://example.com --json
```

---

## 📊 Pipeline Architecture

```
URL parser
  │
  ├──> Redirect Analysis (unmask shorteners, hop tracking, open redirects, protocol downgrades)
  │      │
  │      └──> Real Destination URL
  │             ├──> Homoglyph & IDN Detection (confusables, Punycode, mixed scripts)
  │             ├──> Typosquatting Detection (Levenshtein, omission, combosquatting, bitsquatting)
  │             ├──> DNS Lookup (A, AAAA, MX, NS, TXT)
  │             ├──> TLS Handshake & Cert Inspection (validity, self-signed, expiration)
  │             ├──> Certificate Transparency (crt.sh logs, issuance churn, subdomains)
  │             ├──> WHOIS / RDAP (registration age, registrar)
  │             ├──> URL Heuristics (offline rules engine)
  │             ├──> Page Content Analysis (forms, camera/location, credentials)
  │             ├──> Phishing Detection (brand targeting, webhook exfiltration drops, kit signatures)
  │             ├──> VirusTotal v3 (multi-engine verdicts)
  │             ├──> URLhaus (abuse.ch malware intelligence)
  │             ├──> Google Safe Browsing v4 (threat blacklist)
  │             └──> urlscan.io (live sandboxed DOM scan)
  │
  └──> Composite Risk Score (0-100 score, verdict, categorized reasons)
  │
  ├──> Threat Relationship Graph (ASCII tree, interactive HTML, DOT, JSON)
  └──> Persistent Scan History (SQLite storage, search, export)
```

---

## 🛡️ Core Capabilities

| Module | Engine | Description |
|---|---|---|
| `redirect_resolver.py` | **Redirect Analysis** | Unmasks shorteners (bit.ly, t.co), follows client-side meta-refresh & JS redirects, logs per-hop HTTP status codes, flags open redirects and HTTPS-to-HTTP downgrades |
| `homoglyph.py` | **Homoglyph & IDN Detection** | Catches Punycode (`xn--`), confusable Unicode characters (Cyrillic, Greek, fullwidth), zero-width invisible characters, and mixed-script brand spoofing |
| `typosquatting.py` | **Typosquatting Engine** | Detects domain impersonation via omission, transposition, QWERTY substitution, repetition, combosquatting (`paypal-verify`), bitsquatting, and Levenshtein edit distance |
| `phishing_detector.py` | **Phishing Hunter** | Detects credential harvesting forms, known exfiltration endpoints (Discord webhooks, Telegram bots, Formspree), packed/obfuscated JS (`eval/unescape`), and urgency lures |
| `urlhaus.py` | **URLhaus Intelligence** | Queries abuse.ch threat intelligence for active malware distribution links, malware payloads, tags, and host reputation |
| `safe_browsing.py` | **Google Safe Browsing** | Checks targets against Google Safe Browsing v4 API for malware, social engineering (phishing), and unwanted software |
| `cert_transparency.py` | **Certificate Transparency** | Searches crt.sh CT logs, calculates domain certificate longevity, tracks certificate churn (burst re-issuance), and discovers subdomains |
| `threat_graph.py` | **Threat Relationship Graph** | Constructs an entity graph connecting URLs, domains, IPs, nameservers, TLS certs, target brands, and threat indicators; outputs ASCII trees and interactive HTML |
| `history.py` | **Scan History** | SQLite database (`scan_history.db`) + automatic local JSON mirror (`scans.json`) recording all scans with timestamps, scores, verdicts, threats, and full JSON reports with CLI search & CSV/JSON export |
| `ssrf_protection.py` | **SSRF & Anti-Abuse Shield** | Restricts outbound scanning to public routable addresses; blocks RFC 1918 private subnets, loopback, cloud metadata (169.254.169.254), and Dword/Hex IP encodings |
| `tls_check.py` | **TLS Health** | Real TLS handshake, certificate validity, expiration countdown, and self-signed detection |
| `dns_lookup.py` | **DNS Enumeration** | DNS record resolution (A, AAAA, TXT, MX, NS) |
| `whois_lookup.py` | **WHOIS / RDAP** | WHOIS domain age and registrar intelligence |
| `risk_score.py` | **Risk Scoring Engine** | Aggregates all intelligence into a calibrated 0–100 risk score and verdict |
| `scan.py` | **HawkEyes CLI** | Unified interactive console and CLI runner |

---

## 🗄️ Scan History Management

Every scan is recorded automatically into local SQLite storage (`scan_history.db`) and `scans.json` (gitignored). Manage history directly from the terminal:

```bash
# View recent scan history table
python scan.py --history
python scan.py --history 50

# Re-inspect a previous scan without re-running network queries
python scan.py --history-show <id>

# Search scan history by domain, URL, or verdict
python scan.py --history-search paypal

# Export scan history
python scan.py --history-export scans.csv
python scan.py --history-export scans.json

# Wipe all scan records
python scan.py --history-clear
```

---

## 🔑 API Keys (Optional)

HawkEyes works completely out-of-the-box offline and with free public endpoints. Adding API keys enables live multi-engine aggregation:

```bash
# Check key detection status
python scan.py --check-keys
```

Configure keys in `.env`:
```ini
VT_API_KEY=your_virustotal_api_key_here
URLSCAN_API_KEY=your_urlscan_api_key_here
SAFE_BROWSING_API_KEY=your_google_safe_browsing_api_key_here
URLHAUS_API_KEY=your_urlhaus_api_key_here
```

---

## 🧪 Live Testing Examples (Legally Testable Sites)

All examples below use authorized public security sandboxes and demo applications. Never scan private third-party targets without permission.

| Target | Purpose | Command |
|---|---|---|
| **OWASP Juice Shop (Demo)** | Redirect/domain, CT logs, shared-host (`herokuapp.com`) & Threat Graph | `python scan.py https://demo.owasp-juice.shop --graph` |
| **OWASP Juice Shop (Heroku)** | Shared PaaS hosting signal + TLS + WHOIS age | `python scan.py https://juice-shop.herokuapp.com` |
| **BadSSL (Self-Signed)** | Broken/untrusted TLS certificate inspection | `python scan.py https://self-signed.badssl.com/` |
| **httpbin.org (Open Redirect)** | Cross-domain unmasking, `?url=` open redirect & HTTPS→HTTP downgrade | `python scan.py "https://httpbin.org/redirect-to?url=http://example.com"` |
| **Acunetix TestPHP** | Plaintext HTTP + credential keyword detection + WHOIS age | `python scan.py http://testphp.vulnweb.com/login.php` |

> **Local Docker OWASP Juice Shop (`http://localhost:3000`):** HawkEyes blocks loopback and RFC 1918 targets by default via [ssrf_protection.py](ssrf_protection.py). Enable deliberate local lab scans with `HAWKEYES_ALLOW_PRIVATE_IPS=1`.

### Sample Output 1: OWASP Juice Shop (`demo.owasp-juice.shop --graph`)

```text
python scan.py https://demo.owasp-juice.shop --no-color --no-history --no-vt-wait --graph
```

```text
══════════════════════════════════════════════════════════════════════
 HAWKEYES THREAT INTELLIGENCE REPORT
══════════════════════════════════════════════════════════════════════
  Input:  https://demo.owasp-juice.shop
  Target: https://demo.owasp-juice.shop

RISK SCORE
──────────────────────────────────────────────────────────────────────
  ██░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░  5/100
  Verdict: No Known Threats

  Key Findings & Red Flags:
    ● Redirect resolution failed: HTTPSConnectionPool(host='demo.owasp-juice.shop', port=443): Max retries exceeded with url: / (Caused by ResponseError('too many 503 error responses'))
    ● VirusTotal: 1/93 engines flagged this as malicious (a single hit out of many is often a false positive — worth a second look, not a verdict)

THREAT INTELLIGENCE (FEEDS & BLACKLISTS)
──────────────────────────────────────────────────────────────────────
  URLhaus                Clean (not listed)
  Safe Browsing          Clean (no threat matches)
  VirusTotal             1 malicious / 0 suspicious

CERTIFICATE TRANSPARENCY & TLS
──────────────────────────────────────────────────────────────────────
  TLS Issuer             Sectigo Limited
  TLS Expires            2027-04-12T23:59:59+00:00 (131 days)
  Self-signed            No
  CT Total Certs         15
  CT First Logged        2019-10-15 (2538 days of history)
  Discovered Subs        1 subdomains logged in CT

INFRASTRUCTURE & DNS
──────────────────────────────────────────────────────────────────────
  Hostname               demo.owasp-juice.shop
  Registered domain      owasp-juice.shop
  A                      81.169.145.156
  AAAA                   2a01:238:20a:202:1156::
  MX                     5 smtpin.rzone.de.
  NS                     docks10.rzone.de., shades01.rzone.de.
══════════════════════════════════════════════════════════════════════

HAWKEYES THREAT RELATIONSHIP GRAPH
──────────────────────────────────────────────────────────────────────
[URL] https://demo.owasp-juice.shop
  ──(HOSTED_UNDER)──>
  ├─ [DOMAIN] owasp-juice.shop
  │  ──(DELEGATES_SUBDOMAIN)──>
  │  ├─ [DOMAIN] demo.owasp-juice.shop
  │  │  ──(RESOLVES_TO)──>
  │  │  ├─ [IP] 81.169.145.156
  │  │  ──(RESOLVES_TO)──>
  │  │  ├─ [IP] 2a01:238:20a:202:1156::
  │  │  ──(SECURED_BY)──>
  │  │  └─ [TLS] TLS: 2027-04-12
  │  │     ──(ISSUED_BY)──>
  │  │     └─ [TLS] CA: Sectigo Limited
  │  ──(MANAGED_BY_NS)──>
  │  ├─ [DNS] docks10.rzone.de
  │  ──(MANAGED_BY_NS)──>
  │  ├─ [DNS] shades01.rzone.de
  │  ──(ROUTES_MAIL_VIA)──>
  │  └─ [DNS] smtpin.rzone.de
  ──(RESOLVES_VIA)──>
  └─ [REF] demo.owasp-juice.shop
──────────────────────────────────────────────────────────────────────
  Entities: 10 | Relationships: 10
```

*(Scanning `https://juice-shop.herokuapp.com` additionally flags `Hosted on a free/shared hosting platform (herokuapp.com)` for `10/100` alongside `Amazon` TLS and `MarkMonitor Inc.` WHOIS.)*

### Sample Output 2: Open Redirect & HTTPS Downgrade (`httpbin.org`)

```text
python scan.py "https://httpbin.org/redirect-to?url=http://example.com" --no-color --no-history --no-vt-wait
```

```text
══════════════════════════════════════════════════════════════════════
 HAWKEYES THREAT INTELLIGENCE REPORT
══════════════════════════════════════════════════════════════════════
  Input:  https://httpbin.org/redirect-to?url=http://example.com
  Real destination: http://example.com  (unmasked)

REDIRECT ANALYSIS
──────────────────────────────────────────────────────────────────────
  Total Hops             1
  Cross-domain           Yes
  Protocol downgrade     Yes (HTTPS -> HTTP)
  Open redirect          Suspected via '?url='

  Hop Chain:
  https://httpbin.org/redirect-to?url=http://example.com [Initial URL]
  └─> http://example.com [HTTP 200 (OK)]

RISK SCORE
──────────────────────────────────────────────────────────────────────
  ██████████████████████████████░░░░░░░░░░  76/100
  Verdict: High Risk

  Key Findings & Red Flags:
    ● No HTTPS (plaintext HTTP)
    ● URL redirects 1 time(s) before landing
    ● Redirects to a different domain than shown (https://httpbin.org/redirect-to?url=http://example.com -> http://example.com)
    ● Protocol downgrade detected: redirected from HTTPS to insecure plaintext HTTP
    ● Suspected open redirect parameter 'url' used to bounce traffic
    ● No valid TLS certificate (failed validation)
```

### Sample Output 3: Self-Signed TLS & Plaintext Login URLs

```text
$ python scan.py https://self-signed.badssl.com/ --no-color --no-history --no-vt-wait
  Score   : 15/100 (Low Risk)
  Flag    : Self-signed TLS certificate (untrusted authority)
  TLS     : TLS Error: certificate verification failed: self-signed certificate

$ python scan.py http://testphp.vulnweb.com/login.php --no-color --no-history --no-vt-wait
  Score   : 16/100 (Low Risk)
  Flags   : No HTTPS (plaintext HTTP), Contains phishing-style keywords: login
  WHOIS   : Gandi SAS (Domain age: 6015 days)
```

---

## 📊 Internal Benchmarking (Accuracy & Detailing)

Evaluate HawkEyes internally across large labeled datasets (**PhreshPhish 2026**, **Kaggle Malicious URLs**, **UCI PhiUSIIL**, and **Kaggle PhishTank**) using multi-core chunked streaming:

```bash
# Check local dataset status
python dataset_loader.py --list

# Direct download (UCI PhiUSIIL 54.2 MB CSV & PhreshPhish HF Parquet shards / JSONL sample)
python dataset_loader.py --download phiusiil
python dataset_loader.py --download phreshphish-sample
python dataset_loader.py --download phreshphish --shards 3

# Run internal benchmark with multi-threshold accuracy, ROC-AUC, feature parity & detailing
python benchmark.py --dataset phiusiil
python benchmark.py --dataset phreshphish --with-html --limit 25000
python benchmark.py --dataset kaggle_malicious --limit 100000
python benchmark.py --dataset phishtank --online-sample 20

# Benchmark any local CSV/TSV/JSONL/ZIP/Parquet file directly
python benchmark.py --file datasets/my_urls.csv --limit 50000
```

Benchmark outputs (JSON metrics + `false_negatives` / `false_positives` error-analysis CSVs) are saved under `benchmark_reports/`.

---

## 🧪 Unit Testing

Run the full automated test suite covering all engines:
```bash
python tests.py
```
