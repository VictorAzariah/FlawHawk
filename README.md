<div align="center">
  <img src="docs/branding/flawhawk-hero.gif" alt="FlawHawk — Automated Vulnerability Assessment" width="100%" />

  <br/><br/>

  <p>
    <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.11%2B-00B4D8?style=plastic&logo=python&logoColor=white&labelColor=1F2937" alt="Python 3.11+" /></a>
    <a href="https://github.com/VictorAzariah/FlawHawk/releases/latest"><img src="https://img.shields.io/github/v/release/VictorAzariah/FlawHawk?label=version&color=EC4899&style=plastic&logo=github&logoColor=white&labelColor=1F2937" alt="Latest Release" /></a>
    <a href="INSTALLATION.md"><img src="https://img.shields.io/badge/platform-Linux%20%7C%20Windows%20%7C%20Docker-16A34A?style=plastic&logo=linux&logoColor=white&labelColor=1F2937" alt="Platform Linux | Windows | Docker" /></a>
    <a href="THIRD_PARTY_LICENSES.md"><img src="https://img.shields.io/badge/license-MIT-64748B?style=plastic&logo=opensourceinitiative&logoColor=white&labelColor=1F2937" alt="MIT License" /></a>
  </p>

  <p>
    <a href="DOCKER_SETUP.md"><img src="https://img.shields.io/badge/docker-9%20containers-0EA5E9?style=plastic&logo=docker&logoColor=white&labelColor=111827" alt="Docker Compose 9 Containers" /></a>
    <a href="TOOL_INVENTORY.md"><img src="https://img.shields.io/badge/tools-45%20integrated-10B981?style=plastic&logo=kalilinux&logoColor=white&labelColor=111827" alt="45 Integrated Tools" /></a>
    <a href="TOOL_INVENTORY.md"><img src="https://img.shields.io/badge/wordlists-76%20bundled-8B5CF6?style=plastic&logo=gnubash&logoColor=white&labelColor=111827" alt="76 Bundled Wordlists" /></a>
    <a href="AI_PRIVACY.md"><img src="https://img.shields.io/badge/local%20AI-qwen3.5%3A2b-A855F7?style=plastic&logo=ollama&logoColor=white&labelColor=111827" alt="Local AI qwen3.5:2b" /></a>
  </p>

  <h3>Automated Attack-Surface Discovery &amp; Security Assessment Platform</h3>
  <p><strong>Find the Flaw. Prove the Risk.</strong> — Built for Windows, Kali Linux / WSL2, and Docker Compose.</p>
</div>

<p>
  <img src="docs/branding/flawhawk-logo.png" alt="FlawHawk Emblem" width="88" align="left" hspace="14" />
  <strong>FlawHawk</strong> (<code>v2.2.0</code>) unifies <strong>45 offensive &amp; cloud security tools</strong>, <strong>76 bundled wordlists</strong>, non-destructive protocol probing across <strong>30+ network services</strong>, intelligent web/API/CSPM scanning (including <strong>Prowler v5</strong>), and evidence-backed VAPT reporting (HTML/DOCX/PDF + optional <strong>SMTP Email</strong> &amp; <code>gcloud</code> sync) inside a single scope-locked, pitch-black security operations workspace. It operates deterministically without external cloud dependencies and includes built-in local AI inference via <strong>Ollama (<code>qwen3.5:2b</code>)</strong>.
</p>
<br clear="left"/>

> [!IMPORTANT]
> FlawHawk enforces strict project scope allowlists, exclusions, permitted testing windows, per-host rate limits, and safety guardrails before every tool execution. Destructive SQLMap options (`--dump`, `--os-shell`), DoS/exploit Nuclei tags, automated credential brute-forcing (`Hydra`, `Medusa`), raw multi-wordlist HTTP POST Intruder spraying, and out-of-scope third-party crawling remain disabled.

---

## Why FlawHawk — Flagship Capabilities

- **Brand-First Pitch-Black & High-Contrast Light UI**: Crisp Obsidian & Electric Cyan cybersecurity identity across Web UI, favicon, HTML/DOCX/PDF report covers, and colorful CLI ASCII telemetry — toggleable anytime between Pitch-Black (`#000000`) and Light Mode.
- **Strict Scope & Safety Governance Engine**: Explicit IP/CIDR/domain allowlists, exclusions, active testing hours, per-host request-rate governors, Global Pause/Resume/Emergency Stop, per-task stop/restart, and full command audit logs.
- **45 Integrated Security Tools & 76 Bundled Wordlists**:
  - **Bundled Internal Modules & Wordlists**: Built-in **PathPlunderer v4.3** (`74` wordlists including `common.txt`), **EndpointGalaxy v4.12.0**, and **Kiterunner** `routes-small.kite` + `routes-large.kite` (`wordlists/kiterunner/`).
  - **Network, Protocol & AD Stack**: `Nmap`, `NetExec`, `Enum4linux-ng`, `smbclient`, `rpcclient`, `ldapsearch`, `snmpwalk`, `showmount`, `rpcinfo`, `ssh-audit`, `testssl.sh`, `sslscan`, and `BloodHound` / `bloodhound-python` — plus FlawHawk's **30+ protocol** non-destructive analyzer (including silent Telnet `CWE-319` detection).
  - **Web, Crawling, JS/TS & SQLi**: `Nuclei`, `httpx`, `Katana`, `OWASP OFFAT`, `Wapiti`, `SQLMap` + `Ghauri` compatibility fallback, `WPScan` (OS-vaulted API key), `Nikto`, `WhatWeb`, `Gobuster`, `Feroxbuster`, `OWASP ZAP`, optional **Burp Suite** proxy/REST bridge (Community & Pro edition-aware), and FlawHawk's **JS/TS Shannon-entropy secret & route analyzer**.
  - **Dedicated API, Recon & Cloud Stack**: `Prowler v5` (isolated `/opt/prowler-venv` in `worker-cloud` for IaC/AWS/Azure/GCP/Kubernetes CSPM), `Kiterunner` (`v1.0.2`), `Schemathesis`, `Arjun`, `Pynt` (isolated `.venv_pynt` / `/opt/pynt-venv`), `Subfinder`, `dnsx`, `Amass`, `CloudEnum`, `LazyS3` (scoped metadata policy), `Trivy`, and opt-in `gcloud storage` report export/fetch.
- **All-Port Web Detection & Automated 6-Stage Web Pipeline**: Probes every discovered open TCP port (beyond `80`/`443`/`8080`/`8443`) to catch HTTP/HTTPS services on non-standard ports, feeding verified web apps automatically into `httpx` -> `Nuclei` -> `PathPlunderer` -> `Katana` -> `Wapiti` -> `SQLi`.
- **Nmap (`-oN`/`-oX`/`-oG`) & Nessus (`.csv`/`.nessus`) Import Follow-Up**: Upload prior scan artifacts, validate scope before ingesting, automatically probe non-standard web ports, and launch follow-up Nuclei, directory discovery, CVE verification, and service checks.
- **Targeted Specific CVE Testing (`Nuclei -id CVE-...`) & Ready-Made Presets**: Validate strict `CVE-YYYY-NNNN` targets inside Network Assessment Modes 1/2/3/Import, paired with one-click **Light / Normal / Aggressive / `--wayback` / `cve_lookup`** presets, custom validated flags, and live `? Tool Help` CLI inspection.
- **Version-to-CVE, Exploit-DB, CISA KEV & Banner Disclosure Intelligence**: Every exposed service version or web banner (Nmap, HTTP headers, `httpx`, `WhatWeb`, `Nuclei`, protocol probes) is reported as **`Info Disclosure - Service Version Exposed` / `Web Application Banner Exposed`** (`CWE-200`) and correlated against **NVD API v2.0**, **CISA KEV**, **FIRST EPSS**, and **Exploit-DB metadata** (`files_exploits.csv` + optional local `searchsploit -j`, URLs/metadata only — never downloads or runs exploit code) with distro backport awareness (`Ubuntu`, `Debian`, `RHEL/Alma`, `Alpine`).
- **Privacy-First Built-In Local AI (`qwen3.5:2b`)**: Docker Compose provisions `flawhawk-ollama` (`127.0.0.1:11435`) and pre-pulls `qwen3.5:2b` automatically with **Local AI Only** privacy lock and secret vault scrubbing enabled — while still supporting custom Ollama endpoints, OpenRouter, or completely AI-free deterministic operation.
- **20-Field Evidence Reports, Optional Email & Cloud Export**: Generate unified or module-filtered `.html`, `.docx`, and `.pdf` reports with reproduced commands, evidence snippets, endpoint screenshots, historical diff views, **optional SMTP email report delivery** (SecretVault-encrypted password, disabled by default), and optional `gcloud storage` sync.

---

## What's New in v2.2.0

- **Prowler v5 CSPM & IaC Integration (`worker-cloud`)**: Added `prowler` (Tool #45) in an isolated `/opt/prowler-venv` virtualenv inside `flawhawk-worker-cloud` with OCSF JSON parsing, zero-credential local `iac` scanning, approval-gated live `aws`/`azure`/`gcp`/`kubernetes` audits, presets, `? Prowler` Help docs, and `CloudAssessmentPage.tsx` controls.
- **Optional SMTP Email Report Delivery**: Send redacted HTML/DOCX/PDF/JSON reports to any email address from **Reports** or opt into automatic post-scan delivery in **Settings** (`enabled=False` by default, SMTP password vaulted in `SecretVault`, STARTTLS/SSL enforced, CRLF injection rejected).
- **Full 45-Tool Wiring Audit & Distributed Docker Worker Dispatch**: Wired `flawhawk.web.exec_tool` and `flawhawk.network.exec_probe` Celery tasks so Docker UI scans dispatch directly to `worker-web` (`nuclei`, `katana`, `whatweb`, `subfinder`, `dnsx`, `arjun`, `sqlmap`, `testssl.sh`, `wapiti`, `offat`, `gobuster`, `kr`, `pynt`) and `worker-network` (`nmap`, `ssh_audit`, `sslscan`, `smbclient`, `rpcclient`, `ldapsearch`, `snmpwalk`, `showmount`, `rpcinfo`), plus added `netexec`, `enum4linux-ng`, `rpcclient`, `arjun`, `zap`, `subfinder`, `dnsx`, `amass`, and scoped `cloud_enum` adapters.

> Prior `v2.1.1` highlights: Official minimal perched-hawk crest, hero banner, Light Mode contrast fix, favicon & HTML report emblems. See [CHANGELOG.md](CHANGELOG.md).

---

## Assessment Entry Modes

FlawHawk provides three core assessment entry modes plus scan-artifact import and specialized domain modules — all defaulting to **`MEDIUM` risk** and enforcing explicit project scope allowlists before any execution:

| Entry Mode | Input Accepted | Workflow Summary |
| --- | --- | --- |
| **Mode 1 — IP Address List** | Multiline IPv4/IPv6 targets or `.txt` upload | Validates, deduplicates, normalizes, and flags invalid/out-of-scope IPs -> Nmap TCP port enum (`default_ports` top-1000 or `all_ports` `-p-`; `-sS` with `-sT` fallback) -> conservative UDP top ports -> Nmap `-sV -sC` + risk-scaled NSE -> **30+ protocol** posture audit -> all-port HTTP/HTTPS web detection -> automatic 6-stage web pipeline (`httpx` -> `Nuclei` -> `PathPlunderer` -> `Katana` -> `Wapiti` -> optional SQLi) -> optional targeted `CVE-YYYY-NNNN` check via `Nuclei -id` |
| **Mode 2 — Existing Port List** | `ip\|80,443,8443` records or `.txt`/`.csv` upload | Validates IPs, port syntax/ranges, duplicates, and scope -> skips full port sweep -> runs Nmap `-sV -sC` on supplied ports -> deep service posture checks -> all-port web detection across every supplied TCP port -> automatic web pipeline on verified web endpoints -> optional targeted `CVE-YYYY-NNNN` check |
| **Mode 3 — Web Application Assessment** | Single or multiple domains / HTTP(S) URLs | DNS/TLS/header/tech recon (`robots.txt`, `sitemap.xml`, `security.txt`, redirects) -> `httpx` -> `Nuclei` -> **`PathPlunderer` (`common.txt`)** -> `Katana` -> JS/TS secret & endpoint analyzer -> `WhatWeb` / `Nikto` / `WPScan` / `Wapiti` / `OFFAT` / `ZAP` / optional **Burp Suite** bridge -> non-destructive `SQLMap` (with `Ghauri` fallback) |
| **Import Nmap / Nessus Follow-Up** | Nmap `-oN` / `-oX` / `-oG` or Nessus `.csv` / `.nessus` | Previews & scope-filters imported hosts/ports/findings before ingestion -> runs non-standard web port detection -> launches follow-up `Nuclei`, `PathPlunderer`, service posture, Version-to-CVE intelligence, and targeted `CVE-YYYY-NNNN` verification |
| **Specialized Launches** | Domain, API spec/URL, cloud/IaC path, or target URL | Dedicated **API Security** (OpenAPI/Postman/WSDL), **9-Stage Red Team Recon** (passive -> approval-gated active -> asset graph -> diff), **Cloud & IaC CSPM** (`Prowler v5`, `Trivy`, `CloudEnum`, `LazyS3`), and **Brute Force / Discovery** (automatic `PathPlunderer` dir discovery + approval-gated posture/wordlist controls) |

---

## Platform Modules & Integrated Tools (45 Tools)

Every tool registered in `backend/app/adapters/tool_registry.py` exposes version probing, enable/disable toggles, execution telemetry, and live `? Help` inspection inside **Tool Manager** and **Tool Help & Docs**.

### 1. Network Assessment, Service Posture, TLS & Active Directory (`14` tools)

Runs via `worker-network` (`CAP_NET_RAW`/`CAP_NET_ADMIN`), built-in async protocol probes, and Kali WSL where tools are Linux-only. Covers **30+ protocols** across Windows/AD, Linux/Unix, databases (`MySQL`, `PostgreSQL`, `MSSQL`, `Oracle`, `MongoDB`, `Redis`, `Elasticsearch`, `Memcached`), messaging (`SMTP`, `POP3`, `IMAP`, `MQTT`, `AMQP`, `SIP`), `RDP`, `WinRM`, `VNC`, `TFTP`, `Docker/Kubernetes APIs`, and cleartext **`Telnet` (`CWE-319`)** detection.

| Tool | Role in FlawHawk | Runtime / Policy |
| --- | --- | --- |
| `nmap` | TCP/UDP port enumeration, `-sV -sC` version detection, risk-scaled NSE scripts | `worker-network` & native/WSL; DoS/exploit/brute NSE excluded |
| `ssh_audit` | SSH KEX, cipher, MAC, host-key & CVE posture audit | `worker-network` & native/WSL |
| `sslscan` | Fast TLS protocol & cipher-suite XML diagnostics | `worker-network` & native/WSL |
| `testssl` (`testssl.sh`) | Comprehensive TLS/SSL protocol, cipher & certificate-chain audit | `worker-web` & WSL |
| `smbclient` | Anonymous SMB share listing & dialect inspection | `worker-network` & WSL |
| `rpcclient` | MS-RPC null-session exposure check (no credential guessing) | `worker-network` & WSL |
| `ldapsearch` | OpenLDAP `rootDSE` anonymous bind & naming-context check | `worker-network` & WSL |
| `snmpwalk` | SNMP MIB verification strictly with user-supplied strings | `worker-network` & WSL (no community guessing) |
| `showmount` | NFS `mountd` exported filesystem enumeration | `worker-network` & WSL |
| `rpcinfo` | RPC portmapper registered program/port enumeration | `worker-network` & WSL |
| `netexec` (`nxc`) | Multi-protocol Windows/SMB/WinRM/RDP/MSSQL posture inspector | Kali WSL (credential spraying disabled) |
| `enum4linux_ng` | Next-gen SMB/NetBIOS/RPC/LDAP Windows host posture enumerator | Kali WSL |
| `bloodhound_python` | Optional Active Directory collection (manual approval required) | Kali WSL (never auto-started) |
| `bloodhound` | Optional AD attack-path platform (imports collections locally) | External (Neo4j never auto-started) |

### 2. Web Assessment, Crawling, SQLi & Burp Suite Bridge (`12` tools)

All discovered open TCP ports are probed for HTTP/HTTPS — not just `80`/`443`/`8080`/`8443` — and confirmed web endpoints enter the automated pipeline alongside FlawHawk's internal **JS/TS Shannon-entropy secret & endpoint analyzer** (`.js`, `.ts`, minified bundles, source maps).

| Tool | Role in FlawHawk | Runtime / Policy |
| --- | --- | --- |
| `pathplunderer` | **Default** rate-governed directory, subdomain & vhost discovery (`v4.3`, `74` wordlists incl. `common.txt`) | Bundled internal module (Apache-2.0) |
| `nuclei` | Template vulnerability scanner & targeted `-id CVE-YYYY-NNNN` verification | `worker-web` (`3.11.1`) & native/WSL; DoS/exploit/brute excluded |
| `httpx` | Fast HTTP/HTTPS service probing, titles, headers, TLS & tech fingerprinting | `worker-web` (`1.13.1`) & native/WSL |
| `katana` | In-scope web, JS, sitemap, `robots.txt` & parameter crawler (JSONL) | `worker-web` (`1.9.0`) & native/WSL |
| `wapiti` | Modular web vulnerability scanner (safe config profile by default) | `worker-web` & native/WSL (intrusive modules approval-gated) |
| `whatweb` | Aggression-1 CMS & web technology fingerprinting | `worker-web` & WSL |
| `nikto` | Web server misconfiguration & dangerous file checks (safe tuning) | Kali WSL |
| `wpscan` | Passive WordPress plugin/theme/version enumeration (vaulted API key) | Native/WSL (API key masked & vaulted) |
| `zap` (OWASP ZAP) | Optional passive/baseline web configuration scanning | External / optional |
| `sqlmap` | Non-destructive SQL injection verification on login/suspicious params | `worker-web` & native/WSL (`--dump` / `--os-shell` blocked) |
| `ghauri` | Non-destructive SQLi detection & automatic fallback if `sqlmap` fails | Native/WSL (`--dump` disabled) |
| `burpsuite` | Optional proxy forwarding, CA verification & Pro REST issue correlation | Host loopback (`127.0.0.1:8080` / `:1337`); Community & Pro aware |

### 3. API Security Assessment (`5` tools)

Dedicated module supporting **OpenAPI/Swagger**, **Postman**, and **WSDL** imports, dual-identity **BOLA/BFLA** verification, **JWT/OAuth**, **CORS**, **mass assignment**, **rate-limit**, **SSRF/SQLi**, and **error-disclosure** checks, plus standalone API assessment reports.

| Tool | Role in FlawHawk | Runtime / Policy |
| --- | --- | --- |
| `offat` | OWASP API Security analyzer (offline spec inspection & approved live checks) | `worker-web` & native/WSL |
| `kiterunner` (`kr`) | Contextual API route discovery using bundled `routes-small.kite` (default) & `routes-large.kite` (Git LFS) | `worker-web` (`1.0.2`) & native/WSL (built-in fallback) |
| `arjun` | HTTP/API query & JSON parameter discovery | Native/WSL (`pip` install) |
| `schemathesis` | Property-based OpenAPI & GraphQL conformance / 5xx check | Native/WSL |
| `pynt` | Postman/OpenAPI collection security runner | Isolated `.venv_pynt` / `/opt/pynt-venv` (requires Docker socket if run in-container) |

### 4. Red Team Reconnaissance & Attack-Surface Discovery (`4` tools)

Executes a structured **9-stage workflow** (Scope confirmation -> Passive recon -> Approval-gated active recon -> Asset correlation -> Service discovery -> Assessment -> Findings consolidation -> Evidence capture -> Report + historical run diff), classifying newly discovered external infrastructure as **unverified** until approved.

| Tool | Role in FlawHawk | Runtime / Policy |
| --- | --- | --- |
| `endpoint_galaxy` | External attack-surface & subdomain discovery, OSINT recon, JS/file secret checks & reporting (`v4.12.0`) | Bundled internal module (MIT) |
| `subfinder` | Passive subdomain discovery via CT logs & public feeds | `worker-web` (`2.17.0`) & native/WSL |
| `amass` | OWASP ASN/DNS intelligence & attack-surface mapping | Native/WSL |
| `dnsx` | Structured DNS resolution, CNAME tracing & wildcard validation | `worker-web` (`1.3.1`) & native/WSL |

### 5. Brute Force & Discovery (`4` tools)

Dedicated module separating **automatic, rate-governed directory discovery** from **explicitly approval-gated** subdomain wordlist enumeration and authentication posture checks.

| Tool | Role in FlawHawk | Runtime / Policy |
| --- | --- | --- |
| `gobuster` | **Fallback #1** directory discovery when `PathPlunderer` fails or user chooses it | `worker-web` (`3.8.2`) & native/WSL |
| `feroxbuster` | **Fallback #2** directory discovery when `PathPlunderer` & `Gobuster` fail | Native/WSL |
| `hydra` | Diagnostic/help reference & version check only | Kali WSL (automated brute force disabled by policy) |
| `medusa` | Diagnostic/help reference & version check only | Kali WSL (automated credential attacks disabled) |

> **Directory Discovery Default (`PathPlunderer` First):** Whenever directory discovery runs automatically (Modes 1, 2, 3, Import Follow-Up, or Brute Force with `preference="auto"`), FlawHawk **always runs bundled `PathPlunderer` (`common.txt`) first**. It falls back to **`Gobuster` -> `Feroxbuster` -> `builtin_safe_dir`** only if `PathPlunderer` fails/errors or is unavailable, or if you explicitly select another tool in the UI or API (`dir_tool_preference` / `tool_preference`).

### 6. Cloud, Container & IaC Security (`5` tools)

| Tool | Role in FlawHawk | Runtime / Policy |
| --- | --- | --- |
| `prowler` | CSPM & IaC compliance auditor (`v5.55.0`): zero-cred local `iac` & approval-gated `aws`/`azure`/`gcp`/`kubernetes` | `worker-cloud` (`/opt/prowler-venv`) |
| `trivy` | Container image, filesystem, dependency & IaC vulnerability scanner (`v0.77.0`) | `worker-cloud` & native/WSL |
| `cloud_enum` | Scoped cloud asset enumeration metadata checks (no blind expansion) | Built-in scoped `CloudAssessor` |
| `lazys3` | Scoped S3 bucket metadata policy checks (blind brute force disabled) | Built-in scoped metadata adapter |
| `gcloud` | Optional opt-in Google Cloud Storage export/fetch for reports & scan results | Native host CLI (opt-in) |

### 7. Operations, Reporting & Platform Modules (`1` tool + Core UI Modules)

- **`git`** (`reporting` / lifecycle): Verified release inspection and safe application updates (`flawhawk --update`) with uncommitted-change protection and rollback backups.
- **Core Platform UI Modules** (16 sidebar sections total):
  - **Dashboard** — KPI totals, severity breakdown, asset/port charts, live task status, Docker health, and Burp connection badge.
  - **Projects** — Multi-project isolation, IP/CIDR/domain allowlists, exclusions, testing windows, rate governors, and scheduled assessments.
  - **Vulnerabilities** — Filterable ledger by severity, project, IP, domain, port, service, tool, CVE, CWE, confidence, and verification status, plus Version-to-CVE intelligence with distro backport awareness.
  - **Evidence** — Captured terminal output, reproduced commands, HTTP request/response excerpts, and endpoint screenshots.
  - **Reports** — 20-field `.html`, `.docx`, `.pdf`, and `.json` exports, module-filtered reports, historical diff views, optional **SMTP email delivery** (SecretVault-encrypted password), and optional `gcloud storage` sync.
  - **Tool Manager** & **Tool Help & Docs** — Availability badges (Local / Docker / Kali WSL), versions, enable/disable toggles, Light/Normal/Aggressive presets, and live searchable CLI `--help` output.
  - **AI Assistant** — Optional local **Ollama (`qwen3.5:2b`)**, custom Ollama endpoint, OpenRouter, or fully deterministic AI-free operation with secret redaction.
  - **Settings** — Global rate/concurrency limits, WPScan API key vault, SMTP email delivery, `gcloud` sync, Burp Suite bridge, backups/restore, updater, and Pitch-Black / Light Mode toggle.

---

## Risk-Based Scanning (`LOW` / `MEDIUM` Default / `HIGH`)

Every assessment module (`Network`, `Web`, `API`, `Red Team`, `Cloud`, and scheduled scans) executes concrete runtime profiles defined in `backend/app/core/risk_profiles.py` — not cosmetic labels. **`MEDIUM` is the default** across backend schemas, database defaults, orchestrator APIs, and UI modules so standard authorized VAPT engagements get meaningful vulnerability coverage out of the box without destructive risk.

| Setting | `LOW` (Conservative) | `MEDIUM` (Comprehensive — **Default**) | `HIGH` (Intensive — Approval Gate) |
| --- | --- | --- | --- |
| **Operational Impact** | Very low passive-first checks | Standard authorized VAPT depth | Elevated concurrency & expanded checks |
| **Nmap Timing / Rate** | `-T2`, `10 pps` (top `1000` ports) | `-T3`, `25 pps` (top `1000` ports) | `-T3`, `50 pps` (top `5000` ports) |
| **Nmap NSE Scripts** | `default and safe and not (dos or exploit or brute)` | `default,safe,vuln and not (dos or exploit or brute)` | `default,discovery,safe,version,vuln and not (dos or exploit or brute)` |
| **Nuclei Mode** | `safe_tags` (`misconfig`, `exposure`, `ssl`, `tls`, `tech`) | `default_target_safe_filtered` (equivalent to `nuclei -u <target>`) | `intensive_non_dos` (all default non-DoS templates) |
| **Nuclei Excluded Tags** | `dos`, `fuzz`, `intrusive`, `exploit`, `bruteforce`, `brute-force`, `sqli`, `rce`, `xss` | `dos`, `exploit`, `bruteforce`, `brute-force`, `fuzz` | `dos`, `exploit`, `bruteforce`, `brute-force` |
| **Nuclei Rate / Conc.** | `1 req/s`, conc `2` | `3 req/s`, conc `4` | `6 req/s`, conc `6` |
| **Network Depth** | `passive_banner` | `standard_config` | `deep_enum` |
| **SQLi Non-Destructive** | Disabled | Enabled (when requested/applicable) | Enabled |
| **Kiterunner Discovery** | Disabled | Enabled | Enabled |
| **Target Concurrency** | `1` | `2` | `3` |
| **Explicit Approval Gate** | Not required | Not required | **Required** (`approve_high_risk_intrusive=true`) |

> **Always Forbidden at Every Risk Level:** Explicit Nuclei tag overrides block `dos`, `fuzz`, `intrusive`, `exploit`, `bruteforce`, and `brute-force` (`ALWAYS_FORBIDDEN_NUCLEI_TAGS`), while each level's default `-etags` list is shown in the table above. Nmap always excludes `brute`, `exploit`, `dos`, `intrusive`, and `fuzzer` categories on explicit script overrides (`--dump`, `--os-shell`, and automated password guessing remain disabled everywhere).

---

## Three Verified Installation Modes

### 1. Docker Compose (Recommended — 9 Containers + Pre-Pulled `qwen3.5:2b`)
```powershell
git clone https://github.com/VictorAzariah/FlawHawk.git flawhawk
cd flawhawk
docker compose up -d --build
# Open http://127.0.0.1:3000
```
Includes persistent containers: `postgres`, `redis`, `backend`, `frontend`, `worker-orchestrator`, `worker-network` (`CAP_NET_RAW`/`CAP_NET_ADMIN`), `worker-web`, `worker-cloud`, and `ollama` (`127.0.0.1:11435`), plus one-shot `ollama-init` to pre-pull `qwen3.5:2b` into `ollama_data`.

### 2. Direct Python Execution
```powershell
.\scripts\install_windows.ps1
.\.venv\Scripts\python.exe flawhawk.py --open-browser
# Or: .\.venv\Scripts\python.exe -m flawhawk --open-browser
# Open http://127.0.0.1:8742
```

### 3. `setup.py` / `pip` Package Install
```powershell
python -m pip install -r requirements.txt
python -m pip install . --no-build-isolation
flawhawk --doctor
flawhawk --start --open-browser
```

---

## Interface Preview

| Overview Dashboard (Pitch-Black Default) | High-Contrast Light Mode |
| --- | --- |
| ![Overview](docs/screenshots/overview.png) | ![Light Mode](docs/screenshots/light-mode.png) |

| Network Import (`-oN` / `.csv`) & Specific CVE | Web Assessment & Command Presets |
| --- | --- |
| ![Network Import](docs/screenshots/network-import.png) | ![Web Assessment](docs/screenshots/new-scan.png) |

| Dedicated API Security (`routes-small.kite` / Schemathesis / Pynt) | Reports & `gcloud` GCS Export |
| --- | --- |
| ![API Assessment](docs/screenshots/api-assessment.png) | ![Reports](docs/screenshots/reports.png) |

| Tool Manager (45 Tools) & Docker Cluster | AI Assistant (`qwen3.5:2b` Local Mode) |
| --- | --- |
| ![Tool Manager](docs/screenshots/tool-manager.png) | ![AI Assistant](docs/screenshots/ai-assistant.png) |

| Evidence & Artifacts | Settings, Backups & Updater |
| --- | --- |
| ![Evidence](docs/screenshots/evidence.png) | ![Settings](docs/screenshots/settings.png) |

---

## Quick Lifecycle, Update & Verification Commands

```powershell
flawhawk --version
flawhawk --doctor
flawhawk --check-tool-status
flawhawk --backup --label pre_upgrade
flawhawk --restore <archive.zip> --yes
flawhawk --update
flawhawk --update-tools
.\.venv\Scripts\python.exe scripts/run_tests.py all
```

---

## Documentation

- [Installation Guide](INSTALLATION.md) | [Changelog](CHANGELOG.md)
- [Docker Setup](DOCKER_SETUP.md) | [Direct Python](PYTHON_INSTALLATION.md) | [`setup.py` & `pip`](SETUP_PY_INSTALLATION.md) | [Kali WSL Setup](KALI_WSL_SETUP.md)
- [Architecture Overview](ARCHITECTURE.md) | [CLI Reference](CLI_REFERENCE.md) | [Update & Backup Guide](UPDATE_GUIDE.md)
- [Web Assessment](WEB_ASSESSMENT.md) | [API Assessment](API_ASSESSMENT.md) | [Network Assessment](NETWORK_ASSESSMENT.md)
- [Tool Inventory](TOOL_INVENTORY.md) | [Tool Integrations](TOOL_INTEGRATIONS.md) | [AI Privacy & Local Inference](AI_PRIVACY.md) | [Reporting Guide](REPORTING.md)
- [Testing Guide](TESTING.md) | [Test Matrix Report](TEST_REPORT.md) | [Troubleshooting](TROUBLESHOOTING.md) | [Security Policy](SECURITY.md) | [Third-Party Licenses](THIRD_PARTY_LICENSES.md)
