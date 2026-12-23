"""Dependency, external tool, API configuration, and environment health check (--doctor)."""

from __future__ import annotations

import importlib
import importlib.metadata
import json
import os
import platform
import socket
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .__version__ import __version__
from .config import API_KEY_DEFINITIONS, BUILTIN_WORDLIST, get_wordlist_search_paths
from .utils import COLORS, find_executable, run_subprocess_capture, safe_print

REQUIRED_PYTHON_DEPS: List[Tuple[str, str]] = [
    ("httpx", "httpx"),
    ("tldextract", "tldextract"),
    ("dnspython", "dns"),
    ("colorama", "colorama"),
    ("requests", "requests"),
    ("idna", "idna"),
]

OPTIONAL_PYTHON_DEPS: List[Tuple[str, str]] = [
    ("packaging", "packaging"),
]

EXTERNAL_TOOLS: List[Tuple[str, List[str], str]] = [
    ("subfinder", ["subfinder"], "Passive subdomain discovery"),
    ("assetfinder", ["assetfinder"], "Fast subdomain finder"),
    ("findomain", ["findomain", "findomain-linux", "findomain.exe"], "Multi-source subdomain finder"),
    ("amass", ["amass"], "Deep subdomain & ASN enumeration"),
    ("chaos", ["chaos", "chaos-client"], "ProjectDiscovery Chaos passive subdomains"),
    ("github-subdomains", ["github-subdomains"], "Passive subdomains from GitHub code search"),
    ("gitlab-subdomains", ["gitlab-subdomains"], "Passive subdomains from GitLab search"),
    ("sublist3r", ["sublist3r", "sublist3r.py"], "Classic OSINT passive subdomain enumerator"),
    ("tlsx", ["tlsx"], "TLS certificate SAN/CN hostname discovery"),
    ("cero", ["cero"], "Fast TLS certificate SAN scraper"),
    ("asnmap", ["asnmap"], "Passive ASN & CIDR netblock mapper"),
    ("uncover", ["uncover"], "Multi-engine passive asset discovery"),
    ("dnsrecon", ["dnsrecon", "dnsrecon.py"], "Standard DNS & SRV enumeration"),
    ("theHarvester", ["theHarvester", "theharvester"], "OSINT company/domain harvesting"),
    ("nmap", ["nmap"], "Port & service scanner (-p- -sS -sVC)"),
    ("trufflehog", ["trufflehog"], "Git repository secret scanner"),
    ("gitleaks", ["gitleaks"], "Git repository secret leak detector"),
    ("gitdorker", ["gitdorker", "gitdocker", "GitDorker.py"], "GitHub dork automation"),
    ("whois", ["whois"], "WHOIS utility (built-in RDAP/port-43 always active)"),
    ("dnsx", ["dnsx"], "Fast DNS resolution verifier"),
    ("puredns", ["puredns"], "DNS bruteforce & wildcard resolver"),
    ("shuffledns", ["shuffledns"], "Mass DNS wrapper"),
    ("massdns", ["massdns"], "High-speed DNS stub resolver"),
    ("dnsgen", ["dnsgen"], "Subdomain permutation generator"),
    ("altdns", ["altdns"], "Subdomain permutation generator"),
    ("waybackurls", ["waybackurls"], "Wayback Machine URL fetcher"),
    ("gau", ["gau", "getallurls"], "Multi-source URL fetcher"),
    ("urlfinder", ["urlfinder"], "Passive archive URL discovery"),
    ("gospider", ["gospider"], "Web crawler"),
    ("hakrawler", ["hakrawler"], "Fast Go web crawler"),
    ("katana", ["katana"], "Next-gen web crawler"),
    ("pathplunderer", ["pathplunderer", "PathPlunderer"], "Directory scanner (optional --dir-scan)"),
    ("dirb", ["dirb"], "HTTP directory scanner (optional --dir-scan)"),
    ("dig", ["dig"], "DNS lookup / AXFR fallback"),
    ("git", ["git"], "Git client for repo self-updates"),
]


def _check_python_dep(dist_name: str, import_name: str) -> Dict[str, Any]:
    try:
        mod = importlib.import_module(import_name)
        ver = None
        try:
            ver = importlib.metadata.version(dist_name)
        except Exception:
            ver = getattr(mod, "__version__", "installed")
        return {"name": dist_name, "installed": True, "version": str(ver)}
    except ImportError:
        return {"name": dist_name, "installed": False, "version": None}


def _check_writable_dir(target_dir: Path) -> Dict[str, Any]:
    try:
        target_dir.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".eg_doctor_", dir=str(target_dir))
        os.close(fd)
        os.unlink(tmp)
        return {"path": str(target_dir), "writable": True, "error": ""}
    except Exception as exc:
        return {"path": str(target_dir), "writable": False, "error": str(exc)}


def _check_dns_health() -> Dict[str, Any]:
    try:
        ip = socket.gethostbyname("github.com")
        return {"ok": True, "detail": f"resolved github.com -> {ip}"}
    except Exception as exc:
        return {"ok": False, "detail": str(exc)}


def _check_api_connectivity(endpoints: Optional[List[Tuple[str, str]]] = None) -> List[Dict[str, Any]]:
    targets = endpoints or [
        ("GitHub API", "https://api.github.com"),
        ("crt.sh", "https://crt.sh/"),
        ("AlienVault OTX", "https://otx.alienvault.com"),
        ("URLScan.io", "https://urlscan.io"),
    ]
    results: List[Dict[str, Any]] = []
    for label, url in targets:
        req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "EndpointGalaxy-Doctor/4.1"})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                results.append({"name": label, "reachable": True, "status": resp.status, "error": ""})
        except urllib.error.HTTPError as exc:
            # 403/405 still proves endpoint is reachable over HTTPS
            results.append({"name": label, "reachable": True, "status": exc.code, "error": ""})
        except Exception as exc:
            results.append({"name": label, "reachable": False, "status": None, "error": str(exc)})
    return results


def run_doctor(
    *,
    output_dir: Optional[str] = None,
    offline: bool = False,
    json_output: bool = False,
) -> Tuple[int, Dict[str, Any]]:
    """Collect and display comprehensive environment health diagnostics."""
    py_ver = platform.python_version()
    py_ok = sys.version_info >= (3, 9)

    req_deps = [_check_python_dep(dist, imp) for dist, imp in REQUIRED_PYTHON_DEPS]
    opt_deps = [_check_python_dep(dist, imp) for dist, imp in OPTIONAL_PYTHON_DEPS]

    go_bin = find_executable(["go"])
    go_version = run_subprocess_capture([go_bin, "version"], timeout=5, suppress_stderr=True).strip() if go_bin else ""

    tools_status: List[Dict[str, Any]] = []
    for label, names, desc in EXTERNAL_TOOLS:
        found_path = find_executable(names)
        tools_status.append({
            "name": label,
            "installed": bool(found_path),
            "path": found_path or "",
            "description": desc,
        })

    api_status: List[Dict[str, Any]] = []
    for key_name, (flag, env_name, label) in API_KEY_DEFINITIONS.items():
        val = os.getenv(env_name, "")
        api_status.append({
            "key": key_name,
            "label": label,
            "env_var": env_name,
            "flag": flag,
            "configured": bool(val and val.strip()),
        })

    wordlists_found: List[Dict[str, Any]] = [{"name": "built-in", "count": len(BUILTIN_WORDLIST), "path": "embedded"}]
    for base in get_wordlist_search_paths():
        if base.is_dir():
            for child in sorted(base.iterdir()):
                if child.is_file() and child.suffix.lower() == ".txt":
                    wordlists_found.append({"name": child.name, "path": str(child)})

    out_check = _check_writable_dir(Path(output_dir).expanduser().resolve() if output_dir else Path.cwd())
    dns_check = {"ok": None, "detail": "skipped (--offline)"} if offline else _check_dns_health()
    net_checks = [] if offline else _check_api_connectivity()

    report: Dict[str, Any] = {
        "tool": "EndpointGalaxy",
        "version": __version__,
        "platform": platform.platform(),
        "python": {"version": py_ver, "executable": sys.executable, "ok": py_ok},
        "required_python_packages": req_deps,
        "optional_python_packages": opt_deps,
        "go": {"installed": bool(go_bin), "path": go_bin or "", "version": go_version},
        "external_tools": tools_status,
        "api_keys": api_status,
        "wordlists": wordlists_found,
        "output_directory": out_check,
        "dns_resolution": dns_check,
        "network_connectivity": net_checks,
    }

    missing_required = [d["name"] for d in req_deps if not d["installed"]]
    exit_code = 0 if (py_ok and not missing_required and out_check["writable"]) else 1

    if json_output:
        safe_print(json.dumps(report, indent=2))
        return exit_code, report

    c_hdr = COLORS.Style.BRIGHT + COLORS.Fore.MAGENTA
    c_ok = COLORS.Fore.GREEN
    c_warn = COLORS.Fore.YELLOW
    c_err = COLORS.Fore.RED
    c_rst = COLORS.Style.RESET_ALL

    safe_print(f"{c_hdr}EndpointGalaxy v{__version__} - Environment Diagnostics (--doctor){c_rst}\n")
    safe_print(f"Platform : {report['platform']}")
    safe_print(f"Python   : {py_ver} ({sys.executable}) [{'OK' if py_ok else 'REQUIRES 3.9+'}]")

    safe_print(f"\n{c_hdr}[Required Python Packages]{c_rst}")
    for d in req_deps:
        badge = f"{c_ok}[OK]{c_rst}" if d["installed"] else f"{c_err}[MISSING]{c_rst}"
        ver = d["version"] or "not installed"
        safe_print(f"  {badge} {d['name']:<16} {ver}")

    safe_print(f"\n{c_hdr}[Optional Python Packages]{c_rst}")
    for d in opt_deps:
        badge = f"{c_ok}[OK]{c_rst}" if d["installed"] else f"{c_warn}[--]{c_rst}"
        ver = d["version"] or "not installed (optional)"
        safe_print(f"  {badge} {d['name']:<16} {ver}")

    safe_print(f"\n{c_hdr}[Go Toolchain]{c_rst}")
    if go_bin:
        safe_print(f"  {c_ok}[OK]{c_rst} go               {go_version} ({go_bin})")
    else:
        safe_print(f"  {c_warn}[--]{c_rst} go               not installed (only needed to compile Go tools)")

    safe_print(f"\n{c_hdr}[Optional External Tools]{c_rst}")
    for t in tools_status:
        badge = f"{c_ok}[OK]{c_rst}" if t["installed"] else f"{c_warn}[--]{c_rst}"
        loc = t["path"] if t["installed"] else "not in PATH (optional)"
        safe_print(f"  {badge} {t['name']:<16} {loc}")

    safe_print(f"\n{c_hdr}[API Key Configuration (values never displayed)]{c_rst}")
    for a in api_status:
        badge = f"{c_ok}[SET]{c_rst}" if a["configured"] else f"{c_warn}[--]{c_rst}"
        safe_print(f"  {badge} {a['env_var']:<24} ({a['label']})")

    safe_print(f"\n{c_hdr}[Wordlists & Output Directory]{c_rst}")
    safe_print(f"  {c_ok}[OK]{c_rst} Built-in wordlist: {len(BUILTIN_WORDLIST)} subdomains")
    for w in wordlists_found[1:]:
        safe_print(f"  {c_ok}[OK]{c_rst} External wordlist: {w['path']}")
    w_badge = f"{c_ok}[OK]{c_rst}" if out_check["writable"] else f"{c_err}[ERR]{c_rst}"
    safe_print(f"  {w_badge} Output dir       : {out_check['path']} ({'writable' if out_check['writable'] else out_check['error']})")

    safe_print(f"\n{c_hdr}[DNS & Network Reachability]{c_rst}")
    if offline:
        safe_print(f"  {c_warn}[--]{c_rst} Network checks skipped (--offline)")
    else:
        d_badge = f"{c_ok}[OK]{c_rst}" if dns_check["ok"] else f"{c_err}[FAIL]{c_rst}"
        safe_print(f"  {d_badge} System DNS       : {dns_check['detail']}")
        for nc in net_checks:
            n_badge = f"{c_ok}[OK]{c_rst}" if nc["reachable"] else f"{c_warn}[FAIL]{c_rst}"
            detail = f"HTTP {nc['status']}" if nc["reachable"] else nc["error"]
            safe_print(f"  {n_badge} {nc['name']:<16} : {detail}")

    if missing_required:
        safe_print(f"\n{c_err}[!] Missing required Python packages: {', '.join(missing_required)}{c_rst}")
        safe_print(f"    Install with: {sys.executable} -m pip install -r requirements.txt")
    else:
        safe_print(f"\n{c_ok}[+] Core environment is healthy.{c_rst}")

    return exit_code, report
