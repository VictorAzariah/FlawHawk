<div align="center">

```
███████╗███╗   ██╗██████╗ ██████╗  ██████╗ ██╗███╗   ██╗████████╗ ██████╗  █████╗ ██╗      █████╗ ██╗  ██╗██╗   ██╗
██╔════╝████╗  ██║██╔══██╗██╔══██╗██╔═══██╗██║████╗  ██║╚══██╔══╝██╔════╝ ██╔══██╗██║     ██╔══██╗╚██╗██╔╝╚██╗ ██╔╝
█████╗  ██╔██╗ ██║██║  ██║██████╔╝██║   ██║██║██╔██╗ ██║   ██║   ██║  ███╗███████║██║     ███████║ ╚███╔╝  ╚████╔╝
██╔══╝  ██║╚████║██║  ██║██╔═══╝ ██║   ██║██║██║╚████║   ██║   ██║   ██║██╔══██║██║     ██╔══██║ ██╔██╗   ╚██╔╝
███████╗██║ ╚███║██████╔╝██║      ╚██████╔╝██║██║ ╚███║   ██║   ╚██████╔╝██║  ██║███████╗██║  ██║██╔╝ ██╗   ██║
╚══════╝╚═╝  ╚══╝╚═════╝ ╚═╝       ╚═════╝ ╚═╝╚═╝  ╚══╝   ╚═╝    ╚═════╝ ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝   ╚═╝
```

**Cross-platform subdomain and endpoint discovery for authorized penetration testers and bug bounty hunters**

[![Python](https://img.shields.io/badge/Python-3.9%2B-blue?style=flat-square&logo=python)](https://python.org)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-purple?style=flat-square)](https://github.com/VictorAzariah/EndpointGalaxy)
[![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)](LICENSE)
[![Version](https://img.shields.io/badge/Version-4.12.0-orange?style=flat-square)](CHANGELOG.md)

</div>

---

## 1. Introduction

**EndpointGalaxy** (CLI: `endpointgalaxy` / `endpoint-galaxy` / `endpoint_galaxy.py`) is a cross-platform, multi-phase subdomain and endpoint discovery engine designed for authorized security assessments, penetration testing, and bug bounty reconnaissance.

It combines **15+ passive intelligence sources**, organization-name discovery, multi-resolver DNS verification, wildcard DNS detection, active DNS techniques, historical archive mining, and live HTTP probing into one resilient pipeline.

---

## 2. Features

### Subdomain Discovery & Validation Engine
| Phase | Technique | Sources & Capabilities |
|---|---|---|
| 1 | CLI tools | `amass` (passive/active), `subfinder`, `assetfinder`, `findomain`, `chaos`, `github-subdomains`, `gitlab-subdomains`, `sublist3r`, `tlsx`, `cero`, `uncover`, `dnsrecon` |
| 2 | Free passive APIs | `crt.sh`, `HackerTarget`, `CertSpotter`, `RapidDNS`, `BufferOver`, `ThreatMiner`, `ThreatCrowd`, `AlienVault OTX`, `LeakIX`, `Anubis-DB`, `URLScan/DNS`, `Wayback/DNS` |
| 3 | API-key sources | `Shodan`, `SecurityTrails`, `VirusTotal v3`, `FullHunt`, `BinaryEdge`, `Censys`, `Chaos`, `ZoomEye` |
| 4 | Company discovery | `crt.sh/org`, `ViewDNS Reverse WHOIS`, `Shodan org`, `Censys org`, `theHarvester` |
| 5 | Active techniques | Zone transfer (`AXFR`), multi-probe wildcard detection, DNS brute-force (`puredns`/`shuffledns`/`massdns`/Python fallback) |
| 6 | ASN enrichment | `ipinfo` lookup + `asnmap` CIDR mapping + `amass` ASN enumeration |
| 7 | Permutations | `dnsgen` / `altdns` / bounded Python permutation engine |
| 8 | Verification | Multi-resolver DNS (`A`/`AAAA`/`CNAME`, `SERVFAIL` fallback) + optional `dnsx` pass |

### Validation & Result Quality
- **Multi-stage validation**: syntax checks, trailing-dot normalization, IDNA punycode handling, Public Suffix List validation (`tldextract`), and strict label-boundary scope enforcement.
- **Noise rejection**: rejects URLs, paths, query strings, IPv4/IPv6 addresses, emails/userinfo, and malformed wildcards before results enter reports.
- **Wildcard DNS resilience**: probes random cryptographic labels across `A`, `AAAA`, and `CNAME` records (including sub-zones and rotating IPs).
- **Transparent categories**: cleanly separates valid DNS-resolved domains, unresolved valid domains, potential wildcards, and rejected candidates.
- **Machine-readable & colourful document output**: optional `--json` (`report.json`) plus segmented colourful CLI tables and `report.html`, `report.docx`, and `report.pdf` reports led by a prioritized **"0. Potentially Vulnerable or Interesting"** section (`Critical` → `Info`) aggregating takeovers, masked secrets, passive CVEs, risky open ports, sensitive URLs, posture risks, cloud buckets, leaked paths, and high-value hosts first

### Endpoint Collection, Takeover Checks & Probing
- **Wayback Machine** (`CDX` API with `resumeKey` pagination + `waybackurls`) in **both** individual domain mode and `--company` mode
- **CommonCrawl** (dynamic latest `cdx-api` indices via `collinfo.json`, pagination, and custom `--cc-index`)
- **AlienVault OTX** & **URLScan.io** (scope-prioritized)
- **Crawlers & multi-file secrets in all modes by default**: built-in PathPlunderer-style `LivePageCrawler` (right-page HTML/JS/CSS/sitemap/open-directory crawling with SPA deduplication & static-junk filtering) + external `gau`, `urlfinder`, `gospider`, `hakrawler`, `katana`, and multi-file secret/path extraction run across `subdomains`, `endpoints`, and `both` modes by default (unless disabled via `--no-crawl`, `--no-js-secrets`/`--no-file-secrets`, `--no-http-probe`, or `--offline`)
- **403 & error-host resilience**: passive/archive discovery continues cleanly even when live targets return `401`, `403`, `404`, `429`, `5xx`, timeouts, or TLS errors
- **Non-destructive subdomain takeover checks**: correlates dangling `CNAME` records and provider fingerprints (`potential` to `manually_verified`), suppressing generic 404/NXDOMAIN false positives
- **Context-aware sensitive URL classification**: structural scoring over path segments, extensions, filenames, and query parameter metadata instead of noisy substring matching
- **Multi-file secret, credential & file-path extraction (`--no-js-secrets` / `--no-file-secrets`, `--js-max-files` / `--max-secret-files`)**: scans ALL potential fetched text files (JS, HTML, JSON, `.env`, YAML, XML, `.map`, INI, properties, config, SQL, logs, txt — skipping binary/vendor assets and HTML error pages) to detect exposed cloud/API keys, DB credentials, tokens, OS file paths, source-map paths, config refs, and internal API routes with strict value masking
- **Full OSINT & Nmap Recon Suite (enabled automatically with `--company` or `--mode both`)**:
  - **WHOIS / RDAP Lookup & Risk Audit**: checks expiry window, registrar transfer lock (`clientTransferProhibited`), DNSSEC, risky EPP statuses, exposed contacts, and dangling NS hostnames
  - **DNS & MX Lookup Audit**: queries `A`, `AAAA`, `NS`, `MX`, `TXT`, `DMARC`, `CAA`, `SOA`, highlighting permissive SPF (`+all`), missing/weak DMARC, dangling MX targets, and missing CAA
  - **Reverse IP & Shodan / Censys Enumeration**: resolves PTR records, HackerTarget co-hosted domains, free Shodan InternetDB ports/CVEs, and optional Shodan/Censys API services
  - **Multi-source Surface-Web Email Scraping**: collects emails from live pages, WHOIS, `theHarvester`, Hunter.io, OpenPGP keyserver, and GitHub commits **with exact discovery source/URL attribution**
  - **GitHub Recon**: discovers company orgs & repositories and hunts secrets via `trufflehog`, `gitleaks`, `gitdorker` (`gitdocker` alias), and native GitHub API inspection
  - **Digital Media Senior Management Disclosures**: parses public corporate leadership/team pages, JSON-LD `Person` schemas, public Wikipedia entries, and GitHub org profiles
  - **Active Nmap Port Scanning**: runs `nmap -p- -sS -Pn -n --min-rate 140 <host> --open -sVC` across unique resolving IPs (with automatic `-sT` fallback if raw-socket/Npcap privileges are unavailable)
  - **Extended Passive Red-Team Checks (`endpointgalaxy/passive_redteam.py`, `--no-extended-passive`)**: TLS certificate & protocol posture (SANs, expiry, `< TLSv1.2`), HTTP security headers/CORS/cookies/WAF/tech-stack fingerprinting, extended email auth (MTA-STS, TLS-RPT, BIMI, 14 DKIM selectors, SPF lookup depth, DMARC `pct`/`rua`), SaaS & Entra ID/OIDC tenant + SRV fingerprinting, BGP/ASN/netblock summary, passive cloud storage bucket & external workspace references, npm/PyPI/Docker Hub/GitLab/SwaggerHub footprint, well-known files (`security.txt`, Android/iOS app links, `crossdomain.xml`, sensitive `robots.txt` rules, pure-Python Shodan `http.favicon.hash`), linked social profiles, high-value subdomain naming patterns, and tailored OSINT dork pivots
- **Curated 1,441-word active DNS brute-force wordlist**: enabled by default in `--mode both` and `--company` modes
- **API credential preflight & tool health**: `--preflight` safely validates configured keys before scanning; `--check-tools` audits 35 external binaries plus Common Crawl and Wayback APIs; scan startup flags missing external tools with grouped `[WARNING]` banners and warning badges in reports
- **Optional directory scanning (`--dir-scan {auto,pathplunderer,dirb}`)**: opt-in directory discovery on alive in-scope (`2xx`/`3xx`) endpoints (disabled by default; no 403/WAF bypass flags; masks any secrets reported by PathPlunderer JSONL; supports `--dir-wordlist`, `--dir-max-targets`, and `--dir-timeout`)

---

## 3. Requirements

- **Python**: 3.9 or higher (tested on 3.9–3.13)
- **Operating Systems**: Windows 10 / 11, Kali Linux, Ubuntu, Debian, and other standard Linux distributions
- **Python packages**: `httpx`, `tldextract`, `idna`, `colorama`, `dnspython`, `requests`
- **Optional external tools**: `subfinder`, `amass`, `assetfinder`, `findomain`, `chaos`, `github-subdomains`, `gitlab-subdomains`, `sublist3r`, `tlsx`, `cero`, `asnmap`, `uncover`, `dnsrecon`, `dnsx`, `puredns`, `shuffledns`, `massdns`, `waybackurls`, `gau`, `urlfinder`, `gospider`, `hakrawler`, `katana`, `pathplunderer`, `dirb`, `dnsgen`, `altdns`, `theHarvester`, `nmap`, `trufflehog`, `gitleaks`, `gitdorker`, `whois`, `dig`, `git` (core scans run without any external tools installed)

---

## 4. Windows Installation

### Method B: Install as a CLI command (recommended)

```powershell
git clone https://github.com/VictorAzariah/EndpointGalaxy.git
cd EndpointGalaxy
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install .
endpointgalaxy --help
```

> If the Python Launcher `py` is installed on your machine, `py -m pip install .` also works. The `endpointgalaxy` command is registered in your environment's `Scripts\` directory.

### Method A: Direct execution without global install

```powershell
git clone https://github.com/VictorAzariah/EndpointGalaxy.git
cd EndpointGalaxy
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python endpoint_galaxy.py --help
```

---

## 5. Linux / Kali Installation

### Method B: Install as a CLI command (recommended)

```bash
git clone https://github.com/VictorAzariah/EndpointGalaxy.git
cd EndpointGalaxy
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install .
endpointgalaxy --help
```

> Using a virtual environment avoids PEP 668 system Python restrictions without needing `--break-system-packages` or `sudo`.

### Optional Go/OSINT External Tools (Debian/Ubuntu/Kali)

```bash
sudo bash install_endpointgalaxy.sh
```

See [INSTALL.md](INSTALL.md) for full Windows and Linux manual setup instructions.

---

## 6. Direct Execution Instructions

Direct execution works directly from the repository without installing the package globally:

```bash
python endpoint_galaxy.py --help
python endpoint_galaxy.py example.com
python endpoint_galaxy.py example.com --mode both
```

---

## 7. `setup.py` / `pip` Installation

Once installed with `pip install .` (or legacy `python setup.py install`), run `endpointgalaxy` from **any directory**:

```bash
endpointgalaxy --help
endpointgalaxy example.com --mode both
```

---

## 8. Usage Examples

```bash
# Basic full scan (subdomains + endpoints)
endpointgalaxy example.com

# Full scan with company discovery and JSON report
endpointgalaxy example.com --company "Acme Corp" --mode both --json

# Subdomains only, fast passive pass (no brute-force or permutations)
endpointgalaxy example.com --mode subdomains --no-bruteforce --no-permutations

# Custom wordlist, custom resolvers, and external DNSX verification
endpointgalaxy example.com --wordlist subdomains.txt --resolvers resolvers.txt --dnsx-verify

# Probe all collected endpoints and save to custom directory
endpointgalaxy example.com --mode both --alive -o ./results/example

# Resume an interrupted scan safely from checkpoint
endpointgalaxy example.com --resume -o ./results/example

# With API keys
endpointgalaxy example.com --company "Acme Corp" \
    --shodan-key YOUR_KEY \
    --securitytrails-key YOUR_KEY \
    --virustotal-key YOUR_KEY \
    --chaos-key YOUR_KEY \
    --censys-token YOUR_PAT --censys-org-id YOUR_ORG_UUID
```

---

## 9. Complete CLI Options

### 1. General Options
| Option | Description |
|---|---|
| `domain` | Target root domain (e.g. `example.com`) |
| `-h, --help` | Show help message and exit |
| `--mode MODE` | Execution mode: `subdomains`, `endpoints`, or `both` (default: `both`) |
| `-q, --quiet` | Suppress banner and non-essential output |
| `--no-color` | Disable ANSI colors in terminal output |

### 2. Target and Scope
| Option | Description |
|---|---|
| `--strict-scope` | Exclude external company domains from final subdomain list |
| `--include-unresolved` | Include unresolved passive subdomains in `subdomains.txt` |

### 3. Subdomain Discovery
| Option | Description |
|---|---|
| `--no-external-tools` | Skip all external CLI reconnaissance tools |
| `--no-amass-passive` | Skip Amass passive enumeration |
| `--no-amass-active` | Skip Amass active enumeration |
| `--no-assetfinder` | Skip Assetfinder |
| `--no-subfinder` | Skip Subfinder |
| `--no-findomain` | Skip Findomain |
| `--no-passive-apis` | Skip free passive API sources |

### 4. Company and Organization Discovery
| Option | Description |
|---|---|
| `--company NAME` | Organization name for full OSINT recon, company assets, WHOIS/GitHub/email/port scan |
| `--no-recon` | Skip automatic extended OSINT/port-scan suite in `--company` / `--mode both` |
| `--no-whois` | Skip WHOIS / RDAP lookup and registrar vulnerability audit |
| `--no-dns-audit` | Skip DNS/MX/SPF/DMARC/CAA posture audit |
| `--no-reverse-ip` | Skip Reverse IP & Shodan/Censys service enumeration |
| `--no-emails` | Skip multi-source surface-web email scraping |
| `--no-github-recon` | Skip GitHub repo discovery and TruffleHog/GitLeaks secret recon |
| `--no-management` | Skip public digital media senior management scraping |
| `--no-extended-passive` | Skip extended passive red-team checks (TLS, headers, DKIM/MTA-STS, SaaS/IdP, ASN, buckets, registries, well-known) |
| `--no-port-scan` | Skip Nmap port scanning on resolving hosts |
| `--nmap-max-hosts N` | Max unique resolving IPs for Nmap port scan (default: `5`) |
| `--nmap-timeout SECS` | Per-host Nmap timeout in seconds (default: `0` = no timeout; stops only if unreachable) |

### 5. DNS Options
| Option | Description |
|---|---|
| `--no-zone-transfer` | Skip DNS zone transfer (AXFR) checks |
| `--no-bruteforce` | Skip DNS brute-force discovery |
| `--wordlist PATH` | Custom wordlist merged with built-in 1441-word list |
| `--no-permutations` | Skip subdomain permutation scanning |
| `--no-asn` | Skip ASN enrichment and Amass ASN enumeration |
| `--no-takeover` | Skip non-destructive subdomain takeover checks |
| `--dnsx-verify` | Run external DNSX verification pass |
| `--no-dns-verify` | Skip built-in multi-resolver DNS verification |
| `--resolvers PATH` | Custom DNS resolvers file (one IP per line) |

### 6. Endpoint Discovery
| Option | Description |
|---|---|
| `--otx-limit N` | Max URLs per target from AlienVault OTX (default: `200`) |
| `--urlscan-limit N` | Max URLs per target from URLScan.io (default: `200`) |
| `--cc-index ID` | Specific CommonCrawl index ID or CDX API URL |
| `--no-robots` | Skip `robots.txt` and `sitemap.xml` parsing |
| `--no-wayback` | Skip Wayback Machine CDX API collection |
| `--no-commoncrawl` | Skip CommonCrawl index collection |
| `--no-crawl` | Skip built-in PathPlunderer-style live page crawling |
| `--crawl-depth N` | Max recursive depth for live page crawling (default: `3`) |
| `--crawl-max-pages N` | Max pages crawled per live host (default: `120`) |
| `--no-js-secrets`, `--no-file-secrets` | Skip scanning potential files (JS/HTML/JSON/YAML/ENV/XML/config) for secrets & file paths |
| `--js-max-files N`, `--max-secret-files N` | Max potential files to scan for secrets & file paths (default: `150`) |

### 7. HTTP Probing
| Option | Description |
|---|---|
| `--alive` | Probe all in-scope endpoints for HTTP status codes |
| `--no-http-probe` | Skip HTTP probing of hosts and sensitive URLs |
| `--dir-scan TOOL` | Optional directory scan on alive endpoints: `auto`, `pathplunderer`, or `dirb` |
| `--dir-wordlist PATH` | Custom wordlist for `--dir-scan` (`pathplunderer -w` / `dirb` wordlist) |
| `--dir-max-targets N` | Max alive endpoints scanned by `--dir-scan` (default: `10`) |
| `--dir-timeout SECS` | Per-target timeout in seconds for `--dir-scan` (default: `180`) |

### 8. API Configuration
| Option | Environment Variable | Service |
|---|---|---|
| `--otx-key KEY` | `OTX_API_KEY` | AlienVault OTX |
| `--urlscan-key KEY` | `URLSCAN_API_KEY` | URLScan.io |
| `--shodan-key KEY` | `SHODAN_API_KEY` | Shodan |
| `--securitytrails-key KEY` | `SECURITYTRAILS_API_KEY` | SecurityTrails |
| `--virustotal-key KEY` | `VIRUSTOTAL_API_KEY` | VirusTotal v3 |
| `--fullhunt-key KEY` | `FULLHUNT_API_KEY` | FullHunt.io |
| `--binaryedge-key KEY` | `BINARYEDGE_API_KEY` | BinaryEdge |
| `--chaos-key KEY` | `CHAOS_API_KEY` | ProjectDiscovery Chaos |
| `--censys-token PAT` | `CENSYS_API_TOKEN` / `CENSYS_PAT` | Censys Platform v3 Personal Access Token |
| `--censys-org-id UUID` | `CENSYS_ORG_ID` | Optional Censys Organization ID (Starter/Enterprise credits) |
| `--censys-id ID` | `CENSYS_API_ID` | Legacy Censys v2 API ID (deprecated; prefer `--censys-token`) |
| `--censys-secret SECRET` | `CENSYS_API_SECRET` | Legacy Censys v2 API Secret (deprecated; prefer `--censys-token`) |
| `--zoomeye-key KEY` | `ZOOMEYE_API_KEY` | ZoomEye |
| `--leakix-key KEY` | `LEAKIX_API_KEY` | LeakIX |
| `--ipinfo-token TOKEN` | `IPINFO_TOKEN` | IPinfo ASN lookup |
| `--github-token TOKEN` | `GITHUB_TOKEN` | GitHub Personal Access Token |
| `--gitlab-token TOKEN` | `GITLAB_TOKEN` | GitLab Personal Access Token (`gitlab-subdomains`) |
| `--hunter-key KEY` | `HUNTER_API_KEY` | Hunter.io email discovery |

### 9. Performance and Timeouts
| Option | Description |
|---|---|
| `--threads N` | HTTP endpoint probe concurrency (default: `20`) |
| `--domain-concurrency N` | Host HTTP probe concurrency (default: `10`) |
| `--timeout SECS` | HTTP timeout in seconds (default: `12.0`) |
| `--dns-timeout SECS` | DNS query timeout in seconds (default: `3.0`) |
| `--retries N` | HTTP retry attempts on transient errors (default: `2`) |

### 10. Output and Reporting
| Option | Description |
|---|---|
| `-o, --output DIR` | Output directory (default: `./<domain>`) |
| `--json` | Also write structured JSON report (`report.json`) |
| `--resume` | Resume an interrupted scan from `scan_state.json` |

### 11. Update and Version
| Option | Description |
|---|---|
| `--version` | Show installed version and exit |
| `--check-update` | Check GitHub for newer stable releases |
| `--update` | Safely update EndpointGalaxy from GitHub |
| `--check-tools` | Verify external recon tools, versions, and archive APIs |
| `--update-tools` | Safely update optional tools into managed directory |
| `--preflight` | Validate configured API credentials safely and exit |
| `--skip-preflight` | Skip API credential validation before scanning |
| `--doctor` | Check dependencies, tools, API keys, and connectivity |

### 12. Debugging
| Option | Description |
|---|---|
| `-v, --verbose` | Enable verbose output |
| `--debug` | Enable debug diagnostics (redacts API secrets) |
| `--log-file PATH` | Write diagnostic logs to a file |
| `--offline` | Skip live network checks during `--doctor`/`--check-tools`/`--preflight` |

---

## 10. API Key Configuration

API keys are optional; free passive sources and built-in DNS/archive collection run without keys. Configure keys via environment variables or CLI flags (CLI flags take precedence):

**Linux / macOS:**
```bash
export SHODAN_API_KEY="your_key"
export SECURITYTRAILS_API_KEY="your_key"
export VIRUSTOTAL_API_KEY="your_key"
export CHAOS_API_KEY="your_key"
```

**Windows PowerShell:**
```powershell
$env:SHODAN_API_KEY = "your_key"
$env:SECURITYTRAILS_API_KEY = "your_key"
$env:VIRUSTOTAL_API_KEY = "your_key"
```

---

## 11. External Tool Installation

External tools are strictly optional. EndpointGalaxy detects available tools automatically and skips missing ones without errors. See [INSTALL.md](INSTALL.md) for Windows and Linux installation guides for ProjectDiscovery tools (`subfinder`, `dnsx`, `katana`), `amass`, `gau`, `waybackurls`, `findomain`, and wordlists.

---

## 12. Dependency Health, Tool Audit & API Preflight

Run `--check-tools`, `--preflight`, or `--doctor` to audit external reconnaissance binaries, archive APIs, API credentials (values are always masked), Python packages, and DNS/API connectivity:

```bash
endpoint-galaxy --check-tools
endpoint-galaxy --preflight
endpointgalaxy --doctor
endpointgalaxy --doctor --offline
endpointgalaxy --doctor --json
```

---

## 13. Updating the Tool

EndpointGalaxy safely updates from `https://github.com/VictorAzariah/EndpointGalaxy`:

```bash
# Check if a newer stable release is available
endpointgalaxy --check-update

# Update safely (supports Git checkouts and pip installations)
endpointgalaxy --update
```

- **Git checkout**: verifies remote URL and clean working tree, fast-forwards safely (`--ff-only`), never discards uncommitted changes, syncs requirements, and verifies the updated version.
- **pip installation**: queries the latest stable GitHub release and upgrades via the active Python interpreter (`sys.executable -m pip`), automatically adding `--break-system-packages` on non-virtualenv PEP 668 Linux system Python installations (`Kali`/`Debian`/`Ubuntu`) and verifying the resulting version. On Windows, if the running `endpointgalaxy.exe` wrapper is locked by the OS while an update is available, `--update` safely aborts before touching files and prints the exact `python -m endpointgalaxy --update` command.
- **Source archive (without `.git`)**: detects missing Git metadata and prints safe clone/pip recovery commands without overwriting files.

---

## 14. Troubleshooting

- **`ModuleNotFoundError` when running directly**: activate your virtual environment and run `python -m pip install -r requirements.txt` (or `python -m pip install .`).
- **Missing external binaries**: run `endpointgalaxy --doctor` to see which optional tools are missing from `PATH`.
- **DNS rate-limits or timeouts**: pass a custom resolvers file via `--resolvers resolvers.txt` and tune `--dns-timeout`.
- **Windows PATH does not recognize `endpointgalaxy`**: ensure your Python/venv `Scripts\` directory is active (`.\.venv\Scripts\Activate.ps1`) or invoke `python -m endpointgalaxy --help`.

---

## 15. Output Structure

All scan results are presented in segmented colourful CLI tables and written atomically inside `./<domain>/` (or the directory passed to `-o/--output`). Only `all_endpoints.txt` is generated as a `.txt` file; all categorized domains, host probes, takeovers, sensitive URLs, and endpoint classifications are included cleanly inside `report.html`, `report.docx`, and `report.pdf`:

```text
example.com/
├── all_endpoints.txt         # Deduplicated in-scope URLs (the sole .txt output, in endpoint modes)
├── report.html               # Colourful, segmented, searchable HTML5 dashboard
├── report.docx               # Colourful, segmented Word report (Landscape OOXML)
├── report.pdf                # Colourful, segmented multi-page PDF report
├── report.json               # Full structured JSON report (when --json is passed)
└── scan_state.json           # Phase checkpoint used by --resume
```

---

## 16. Legal Disclaimer

> **EndpointGalaxy is intended exclusively for authorized security testing, penetration testing, and defensive research.**
> Only scan domains and infrastructure you own or have explicit written authorization to test.
> Unauthorized reconnaissance or scanning may violate applicable laws.
> The authors and contributors assume no liability for misuse.

---

## License

MIT License — see [LICENSE](LICENSE).
