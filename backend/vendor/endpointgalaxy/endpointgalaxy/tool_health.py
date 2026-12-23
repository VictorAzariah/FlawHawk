"""External reconnaissance tool health checker (--check-tools) and safe updater."""

from __future__ import annotations

import json
import os
import re
import ssl
import stat
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .config import get_managed_tools_dir
from .models import ToolHealthResult
from .updater import parse_version_tuple
from .utils import COLORS, find_executable, run_subprocess_detailed, safe_print

_VERSION_RE = re.compile(r"v?(\d+\.\d+(?:\.\d+)?(?:[-+.\w]*)?)")


@dataclass(frozen=True)
class ToolSpec:
    name: str
    executables: Tuple[str, ...]
    version_args: Tuple[str, ...]
    help_args: Tuple[str, ...]
    required_help_tokens: Tuple[str, ...]
    github_repo: Optional[str] = None
    go_module: Optional[str] = None
    pip_package: Optional[str] = None
    description: str = ""


TOOL_SPECS: Tuple[ToolSpec, ...] = (
    ToolSpec("gau", ("gau", "getallurls"), ("--version",), ("--help",), ("subs",), "lc/gau", "github.com/lc/gau/v2/cmd/gau@latest", description="Multi-source archive URL fetcher"),
    ToolSpec("urlfinder", ("urlfinder",), ("-version",), ("-h",), ("-d", "-silent"), "projectdiscovery/urlfinder", "github.com/projectdiscovery/urlfinder/cmd/urlfinder@latest", description="Passive archive URL discovery"),
    ToolSpec("waybackurls", ("waybackurls",), ("-h",), ("-h",), ("dates", "no-subs"), "tomnomnom/waybackurls", "github.com/tomnomnom/waybackurls@latest", description="Wayback Machine URL fetcher"),
    ToolSpec("hakrawler", ("hakrawler",), ("-h",), ("-h",), ("-d", "-subs"), "hakluke/hakrawler", "github.com/hakluke/hakrawler@latest", description="Fast Go web crawler"),
    ToolSpec("gospider", ("gospider",), ("--version",), ("-h",), ("-s", "-o"), "jaeles-project/gospider", "github.com/jaeles-project/gospider@latest", description="Web spider"),
    ToolSpec("katana", ("katana",), ("-version",), ("-h",), ("-u", "-silent"), "projectdiscovery/katana", "github.com/projectdiscovery/katana/cmd/katana@latest", description="Next-gen crawler"),
    ToolSpec("subfinder", ("subfinder",), ("-version",), ("-h",), ("-d", "-silent"), "projectdiscovery/subfinder", "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest", description="Passive subdomain enumerator"),
    ToolSpec("assetfinder", ("assetfinder",), ("-h",), ("-h",), ("subs-only",), "tomnomnom/assetfinder", "github.com/tomnomnom/assetfinder@latest", description="Fast subdomain finder"),
    ToolSpec("findomain", ("findomain", "findomain-linux", "findomain.exe"), ("--version",), ("--help",), ("-t", "--quiet"), "Findomain/Findomain", description="Multi-source subdomain enumerator"),
    ToolSpec("amass", ("amass",), ("-version",), ("enum", "-h"), ("-d",), "owasp-amass/amass", "github.com/owasp-amass/amass/v4/...@master", description="Deep subdomain & ASN enumerator"),
    ToolSpec("chaos", ("chaos", "chaos-client"), ("-version",), ("-h",), ("-d", "-silent"), "projectdiscovery/chaos-client", "github.com/projectdiscovery/chaos-client/cmd/chaos@latest", description="ProjectDiscovery Chaos passive subdomains"),
    ToolSpec("github-subdomains", ("github-subdomains",), ("-h",), ("-h",), ("-d", "-t"), "gwen001/github-subdomains", "github.com/gwen001/github-subdomains@latest", description="Passive subdomains from GitHub code search"),
    ToolSpec("gitlab-subdomains", ("gitlab-subdomains",), ("-h",), ("-h",), ("-d", "-t"), "gwen001/gitlab-subdomains", "github.com/gwen001/gitlab-subdomains@latest", description="Passive subdomains from GitLab search"),
    ToolSpec("sublist3r", ("sublist3r", "sublist3r.py"), ("-h",), ("-h",), ("-d",), "aboul3la/Sublist3r", pip_package="sublist3r", description="Classic OSINT passive subdomain enumerator"),
    ToolSpec("tlsx", ("tlsx",), ("-version",), ("-h",), ("-san", "-cn"), "projectdiscovery/tlsx", "github.com/projectdiscovery/tlsx/cmd/tlsx@latest", description="TLS certificate SAN/CN passive hostname finder"),
    ToolSpec("cero", ("cero",), ("-h",), ("-h",), ("-c", "-d"), "glebarez/cero", "github.com/glebarez/cero@latest", description="Fast TLS certificate SAN scraper"),
    ToolSpec("asnmap", ("asnmap",), ("-version",), ("-h",), ("-d", "-org"), "projectdiscovery/asnmap", "github.com/projectdiscovery/asnmap/cmd/asnmap@latest", description="Passive ASN & CIDR netblock mapper"),
    ToolSpec("uncover", ("uncover",), ("-version",), ("-h",), ("-q", "-silent"), "projectdiscovery/uncover", "github.com/projectdiscovery/uncover/cmd/uncover@latest", description="Multi-engine passive asset discovery (Shodan/Censys/FOFA)"),
    ToolSpec("dnsrecon", ("dnsrecon", "dnsrecon.py"), ("-h",), ("-h",), ("-d", "-t"), "darkoperator/dnsrecon", pip_package="dnsrecon", description="Standard DNS & SRV enumeration tool"),
    ToolSpec("dnsx", ("dnsx",), ("-version",), ("-h",), ("-l", "-silent"), "projectdiscovery/dnsx", "github.com/projectdiscovery/dnsx/cmd/dnsx@latest", description="Fast DNS resolver & verifier"),
    ToolSpec("puredns", ("puredns",), ("version",), ("--help",), ("bruteforce",), "d3mondev/puredns", "github.com/d3mondev/puredns/v2@latest", description="DNS bruteforce & wildcard filter"),
    ToolSpec("shuffledns", ("shuffledns",), ("-version",), ("-h",), ("-d", "-w"), "projectdiscovery/shuffledns", "github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest", description="MassDNS wrapper"),
    ToolSpec("massdns", ("massdns",), ("--help",), ("--help",), ("-r", "-t"), "blechschmidt/massdns", description="High-performance DNS resolver"),
    ToolSpec("dnsgen", ("dnsgen",), ("--help",), ("--help",), ("dnsgen",), pip_package="dnsgen", description="Subdomain permutation generator"),
    ToolSpec("altdns", ("altdns",), ("--help",), ("--help",), ("-i", "-w"), pip_package="py-altdns", description="Subdomain permutation generator"),
    ToolSpec("theHarvester", ("theHarvester", "theharvester"), ("--help",), ("--help",), ("-d", "-b"), "laramies/theHarvester", description="OSINT harvester"),
    ToolSpec("nmap", ("nmap",), ("--version",), ("--help",), ("-sS", "-sV"), description="Port & service scanner (-p- -sS -Pn -n --min-rate 140 --open -sVC)"),
    ToolSpec("trufflehog", ("trufflehog",), ("--version",), ("--help",), ("git", "github"), "trufflesecurity/trufflehog", "github.com/trufflesecurity/trufflehog/v3@latest", description="Git repository & secret scanner"),
    ToolSpec("gitleaks", ("gitleaks",), ("version",), ("--help",), ("detect", "git"), "gitleaks/gitleaks", "github.com/gitleaks/gitleaks/v8@latest", description="Fast secret detection in Git repos"),
    ToolSpec("gitdorker", ("gitdorker", "gitdocker", "GitDorker.py"), ("-h",), ("-h",), ("-q",), "obheda12/GitDorker", description="GitHub dork reconnaissance tool"),
    ToolSpec("pathplunderer", ("pathplunderer", "PathPlunderer"), ("--version",), ("-m", "dir", "-h"), ("-u", "-w"), description="Directory discovery scanner (optional --dir-scan)"),
    ToolSpec("dirb", ("dirb",), ("-h",), ("-h",), ("dirb",), description="HTTP directory scanner (optional --dir-scan)"),
    ToolSpec("whois", ("whois",), ("--version",), ("--help",), ("whois",), description="WHOIS lookup utility (built-in RDAP/port-43 always available)"),
    ToolSpec("dig", ("dig",), ("-v",), ("-h",), ("dig",), description="DNS lookup / AXFR utility"),
    ToolSpec("git", ("git",), ("--version",), ("--help",), ("clone",), description="Git version control"),
)


def _extract_version_from_text(text: str) -> str:
    for line in (text or "").splitlines():
        m = _VERSION_RE.search(line)
        if m:
            ver = m.group(1).strip()
            # Filter out bare years/dates or bogus single numbers
            if not ver.startswith("20") or ver.count(".") >= 2:
                return ver
    return ""


def _get_ssl_context() -> Optional[ssl.SSLContext]:
    """Use certifi CA bundle when installed so Windows Python trusts Let's Encrypt / Internet Archive roots."""
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except Exception:
        return None


def fetch_upstream_github_version(repo_slug: str, timeout: float = 5.0) -> str:
    """Safely query GitHub Releases/Tags API for a tool's latest stable version."""
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "EndpointGalaxy-ToolCheck/4.2"}
    ctx = _get_ssl_context()
    for ep in (
        f"https://api.github.com/repos/{repo_slug}/releases/latest",
        f"https://api.github.com/repos/{repo_slug}/tags?per_page=5",
    ):
        req = urllib.request.Request(ep, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
                if isinstance(data, dict) and data.get("tag_name") and not data.get("prerelease"):
                    return str(data["tag_name"]).lstrip("vV")
                if isinstance(data, list):
                    for item in data:
                        tag = str((item or {}).get("name") or "").strip()
                        if tag and not re.search(r"(alpha|beta|rc)", tag, re.I):
                            return tag.lstrip("vV")
        except Exception:
            continue
    return ""


def _check_archive_api(name: str, url: str, expected_json_list: bool = False, timeout: float = 8.0) -> ToolHealthResult:
    req = urllib.request.Request(url, headers={"User-Agent": "EndpointGalaxy-ToolCheck/4.2"})
    ctx = _get_ssl_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            if resp.status != 200:
                return ToolHealthResult(name=name, installed="API unavailable", status="Not responding", detail=f"HTTP {resp.status}")
            if expected_json_list:
                body = json.loads(resp.read().decode("utf-8", errors="replace"))
                if not isinstance(body, list) or not body:
                    return ToolHealthResult(name=name, installed="API unavailable", status="Incompatible", detail="unexpected collinfo payload")
                latest_id = str((body[0] or {}).get("id") or "N/A")
                return ToolHealthResult(name=name, installed="API available", version=latest_id, latest_version=latest_id, status="Working", detail="collinfo index API reachable")
            return ToolHealthResult(name=name, installed="API available", status="Working", detail="CDX API reachable")
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            return ToolHealthResult(name=name, installed="API available", status="Authentication required", detail=f"HTTP {exc.code}")
        return ToolHealthResult(name=name, installed="API unavailable", status="Not responding", detail=f"HTTP {exc.code}")
    except Exception as exc:
        return ToolHealthResult(name=name, installed="API unavailable", status="Not responding", detail=str(exc))


def check_single_tool(
    spec: ToolSpec,
    *,
    offline: bool = False,
    upstream_lookup_fn: Optional[Callable[[str], str]] = None,
) -> ToolHealthResult:
    """Verify binary location, execution, version, CLI flag compatibility, and upstream currency."""
    exe = find_executable(spec.executables)
    if not exe:
        latest = ""
        if not offline and spec.github_repo:
            lookup = upstream_lookup_fn or fetch_upstream_github_version
            latest = lookup(spec.github_repo)
        return ToolHealthResult(
            name=spec.name,
            installed="No",
            version="N/A",
            latest_version=latest or "N/A",
            status="Missing",
            detail=f"{spec.description} (not in PATH or managed tools dir)",
        )

    # 1. Actually execute binary to confirm OS compatibility and responsiveness
    ver_out = run_subprocess_detailed([exe, *spec.version_args], timeout=6)
    if ver_out.timed_out:
        return ToolHealthResult(
            name=spec.name,
            installed="Yes",
            version="N/A",
            status="Not responding",
            executable_path=exe,
            detail="version probe timed out",
        )
    if ver_out.error and ("not found" in ver_out.error.lower() or "exec format" in ver_out.error.lower() or "193" in ver_out.error):
        return ToolHealthResult(
            name=spec.name,
            installed="Yes",
            version="N/A",
            status="Incompatible",
            executable_path=exe,
            detail=ver_out.error,
        )

    combined_ver = f"{ver_out.stdout}\n{ver_out.stderr}"
    installed_ver = _extract_version_from_text(combined_ver) or "Detected"

    # 2. Check actual CLI flags via --help / -h
    if spec.help_args == spec.version_args:
        help_out = ver_out
    else:
        help_out = run_subprocess_detailed([exe, *spec.help_args], timeout=6)

    if help_out.timed_out:
        return ToolHealthResult(
            name=spec.name,
            installed="Yes",
            version=installed_ver,
            status="Not responding",
            executable_path=exe,
            detail="help probe timed out",
        )

    combined_help = f"{help_out.stdout}\n{help_out.stderr}".lower()
    cli_ok = True
    missing_tokens: List[str] = []
    if spec.required_help_tokens and combined_help.strip():
        # Must match at least one required flag/command token
        for tok in spec.required_help_tokens:
            if tok.lower() not in combined_help:
                missing_tokens.append(tok)
        if len(missing_tokens) == len(spec.required_help_tokens):
            cli_ok = False
    elif not combined_help.strip() and help_out.returncode not in (0, 1, 2):
        cli_ok = False

    if not cli_ok:
        return ToolHealthResult(
            name=spec.name,
            installed="Yes",
            version=installed_ver,
            status="Incompatible",
            executable_path=exe,
            cli_compatible=False,
            detail=f"CLI help output did not match expected flags ({', '.join(missing_tokens)})",
        )

    # 3. Upstream comparison (never mark Outdated unless verified against upstream!)
    latest_ver = ""
    if not offline and spec.github_repo:
        lookup = upstream_lookup_fn or fetch_upstream_github_version
        latest_ver = lookup(spec.github_repo)

    status = "Working"
    detail = "CLI verified"
    if latest_ver and installed_ver not in ("N/A", "Detected"):
        if parse_version_tuple(latest_ver) > parse_version_tuple(installed_ver):
            status = "Outdated"
            detail = f"installed {installed_ver} < latest {latest_ver}"
    elif installed_ver == "Detected":
        detail = "executable & CLI flags verified (tool does not print semver)"

    return ToolHealthResult(
        name=spec.name,
        installed="Yes",
        version=installed_ver,
        latest_version=latest_ver or "N/A",
        status=status,
        executable_path=exe,
        cli_compatible=True,
        detail=detail,
    )


def run_tool_health_check(
    *,
    offline: bool = False,
    json_output: bool = False,
    upstream_lookup_fn: Optional[Callable[[str], str]] = None,
) -> Tuple[int, List[ToolHealthResult]]:
    """Run health verification for all external tools and archive API integrations."""
    results: List[ToolHealthResult] = [
        check_single_tool(spec, offline=offline, upstream_lookup_fn=upstream_lookup_fn)
        for spec in TOOL_SPECS
    ]

    if offline:
        results.append(ToolHealthResult(name="Common Crawl", installed="API available", status="Not verified", detail="skipped (--offline)"))
        results.append(ToolHealthResult(name="Wayback Machine", installed="API available", status="Not verified", detail="skipped (--offline)"))
    else:
        results.append(_check_archive_api("Common Crawl", "https://index.commoncrawl.org/collinfo.json", expected_json_list=True))
        results.append(_check_archive_api("Wayback Machine", "https://web.archive.org/cdx/search/cdx?url=example.com&limit=1&output=json"))

    if json_output:
        safe_print(json.dumps([r.to_dict() for r in results], indent=2))
        return 0, results

    c_hdr = COLORS.Style.BRIGHT + COLORS.Fore.CYAN
    c_ok = COLORS.Fore.GREEN
    c_warn = COLORS.Fore.YELLOW
    c_err = COLORS.Fore.RED
    c_rst = COLORS.Style.RESET_ALL

    safe_print(f"{c_hdr}EndpointGalaxy External Tool & Source Health Check{c_rst}")
    safe_print(f"Managed tools dir: {get_managed_tools_dir()}\n")

    header = f"| {'Tool':<16} | {'Installed':<15} | {'Version':<18} | {'Latest version':<16} | {'Status':<22} |"
    sep = f"|{'-' * 18}|{'-' * 17}|{'-' * 20}|{'-' * 18}|{'-' * 24}|"
    safe_print(header)
    safe_print(sep)
    for r in results:
        if r.status == "Working":
            color = c_ok
        elif r.status in ("Missing", "Outdated", "Not verified", "Authentication required"):
            color = c_warn
        else:
            color = c_err
        row = (
            f"| {r.name:<16} | {r.installed:<15} | {r.version[:18]:<18} | "
            f"{r.latest_version[:16]:<16} | {color}{r.status:<22}{c_rst} |"
        )
        safe_print(row)

    issues = [r for r in results if r.status in ("Incompatible", "Not responding", "Configuration error", "Outdated")]
    if issues:
        safe_print(f"\n{c_warn}[Details]{c_rst}")
        for r in issues:
            safe_print(f"  - {r.name}: {r.status} ({r.detail})")

    return 0, results


def update_external_tools(tool_names: Optional[Sequence[str]] = None) -> int:
    """
    Safely install/update supported Go or Python external tools into the
    application-managed tools directory without modifying system binaries or
    requiring administrator privileges.
    """
    managed_dir = get_managed_tools_dir()
    try:
        managed_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        safe_print(COLORS.Fore.RED + f"[!] Cannot create managed tools directory {managed_dir}: {exc}")
        safe_print("    If a system path requires administrator permissions, choose a user-writable ENDPOINTGALAXY_TOOLS_DIR.")
        return 1

    requested = {t.lower() for t in tool_names} if tool_names else None
    go_bin = find_executable(["go"])
    specs = [s for s in TOOL_SPECS if requested is None or s.name.lower() in requested]
    if not specs:
        safe_print(COLORS.Fore.RED + "[!] No matching tools specified.")
        return 1

    updated = 0
    failed = 0
    for spec in specs:
        existing = find_executable(spec.executables)
        if existing and not str(Path(existing).resolve()).startswith(str(managed_dir.resolve())):
            safe_print(
                COLORS.Fore.YELLOW
                + f"[~] {spec.name}: system binary found at {existing}; installing managed copy in {managed_dir} without overwriting system file"
            )

        if spec.go_module:
            if not go_bin:
                safe_print(COLORS.Fore.YELLOW + f"[!] {spec.name}: Go toolchain missing; cannot install {spec.go_module}")
                failed += 1
                continue
            env = dict(os.environ)
            env["GOBIN"] = str(managed_dir)
            safe_print(COLORS.Fore.CYAN + f"[*] Updating {spec.name} into {managed_dir} ...")
            import subprocess
            try:
                proc = subprocess.run(
                    [go_bin, "install", spec.go_module],
                    env=env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=180,
                    shell=False,
                )
                if proc.returncode == 0:
                    safe_print(COLORS.Fore.GREEN + f"[+] {spec.name} updated in {managed_dir}")
                    updated += 1
                else:
                    safe_print(COLORS.Fore.RED + f"[x] {spec.name} failed: {proc.stderr.strip()[:200]}")
                    failed += 1
            except Exception as exc:
                safe_print(COLORS.Fore.RED + f"[x] {spec.name} error: {exc}")
                failed += 1
        elif spec.pip_package:
            safe_print(COLORS.Fore.CYAN + f"[*] Updating Python tool {spec.name} ({spec.pip_package}) ...")
            res = run_subprocess_detailed([sys.executable, "-m", "pip", "install", "--upgrade", spec.pip_package], timeout=120)
            if res.returncode == 0:
                safe_print(COLORS.Fore.GREEN + f"[+] {spec.name} updated")
                updated += 1
            else:
                safe_print(COLORS.Fore.RED + f"[x] {spec.name} pip error: {(res.stderr or res.error).strip()[:200]}")
                failed += 1

    safe_print(f"\n[*] Tool update summary: {updated} succeeded, {failed} skipped/failed. Managed dir: {managed_dir}")
    # Ensure POSIX execute bits if any scripts were created
    if os.name != "nt":
        for child in managed_dir.iterdir():
            if child.is_file():
                try:
                    child.chmod(child.stat().st_mode | stat.S_IXUSR)
                except OSError:
                    pass
    return 0 if failed == 0 or updated > 0 else 1
