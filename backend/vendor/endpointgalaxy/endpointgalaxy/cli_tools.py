"""External CLI tool wrappers (with detailed diagnostics) and ASN enrichment."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import socket
import tempfile
from typing import Dict, List, Optional, Sequence, Set
from urllib.parse import urljoin, urlparse

from .models import SourceFetchResult
from .utils import (
    COLORS,
    DiagnosticLogger,
    find_executable,
    http_request_with_retry,
    run_subprocess_detailed,
    try_cli,
)
from .validation import extract_host, is_in_scope, normalize_url, validate_and_normalize_domain

ASN_RE = re.compile(r"AS(\d+)", re.I)
_URL_IN_TEXT_RE = re.compile(r"https?://[^\s'\"<>\\]+", re.I)
_TAGGED_LINE_RE = re.compile(r"^\[([a-zA-Z0-9_\-]+)\]\s+(.+)$")


def _extract_and_validate_urls(
    lines: Sequence[str],
    *,
    base_url: Optional[str] = None,
    scope_domain: Optional[str] = None,
) -> List[str]:
    """
    Parse plain or tagged URL/path lines (e.g. hakrawler '[script] /app.js'),
    normalize, validate hosts centrally, optionally enforce scope, and deduplicate.
    """
    seen: Set[str] = set()
    urls: List[str] = []
    for raw_line in lines:
        s = (raw_line or "").strip()
        if not s:
            continue
        m = _TAGGED_LINE_RE.match(s)
        if m:
            s = m.group(2).strip()
        # Extract embedded URL if line has extra tokens
        if not s.startswith(("http://", "https://")):
            if base_url and s.startswith("/") and " " not in s:
                s = urljoin(base_url, s)
            else:
                url_match = _URL_IN_TEXT_RE.search(s)
                if not url_match:
                    continue
                s = url_match.group(0)

        cleaned = s.rstrip(").,;]}")
        norm = normalize_url(cleaned)
        if not norm:
            continue
        host = extract_host(norm)
        if not host or not validate_and_normalize_domain(host).is_valid:
            continue
        if scope_domain and not is_in_scope(host, scope_domain):
            continue
        if norm not in seen:
            seen.add(norm)
            urls.append(norm)
    return urls


def _filter_url_lines(lines: Sequence[str]) -> List[str]:
    """Strip non-URL noise and normalize/deduplicate URLs."""
    return _extract_and_validate_urls(lines)


def _parse_host_lines(
    out: str,
    domain: str,
    *,
    allow_amass_graph: bool = False,
    allow_wildcard_strip: bool = False,
) -> List[str]:
    hosts: Set[str] = set()
    for line in (out or "").splitlines():
        raw = line.strip()
        if not raw:
            continue
        token = raw.split()[0] if (allow_amass_graph and " " in raw) else raw
        outcome = validate_and_normalize_domain(token, allow_leading_wildcard_strip=allow_wildcard_strip)
        if outcome.is_valid and is_in_scope(outcome.normalized, domain):
            hosts.add(outcome.normalized)
    return sorted(hosts)


def fetch_amass_passive(domain: str, logger: Optional[DiagnosticLogger] = None) -> List[str]:
    binary = find_executable(["amass"])
    if not binary:
        return []
    out = try_cli(
        [binary, "enum", "-passive", "-norecursive", "-timeout", "120", "-silent", "-d", domain],
        retries=2,
        delay=1.0,
        timeout=130,
        suppress_stderr=True,
        logger=logger,
    )
    return _parse_host_lines(out, domain, allow_amass_graph=True)


def fetch_amass_active(domain: str, logger: Optional[DiagnosticLogger] = None) -> List[str]:
    binary = find_executable(["amass"])
    if not binary:
        return []
    out = try_cli(
        [binary, "enum", "-active", "-timeout", "120", "-max-dns-queries", "500", "-silent", "-d", domain],
        retries=1,
        delay=1.0,
        timeout=130,
        suppress_stderr=True,
        logger=logger,
    )
    return _parse_host_lines(out, domain, allow_amass_graph=True)


def fetch_assetfinder(domain: str, logger: Optional[DiagnosticLogger] = None) -> List[str]:
    binary = find_executable(["assetfinder"])
    if not binary:
        return []
    out = try_cli([binary, domain], timeout=60, logger=logger)
    return _parse_host_lines(out, domain)


def fetch_subfinder(domain: str, logger: Optional[DiagnosticLogger] = None) -> List[str]:
    binary = find_executable(["subfinder"])
    if not binary:
        return []
    out = try_cli([binary, "-d", domain, "-silent"], timeout=90, logger=logger)
    return _parse_host_lines(out, domain)


def fetch_findomain(domain: str, logger: Optional[DiagnosticLogger] = None) -> List[str]:
    binary = find_executable(["findomain", "findomain-linux", "findomain.exe"])
    if not binary:
        return []
    out = try_cli([binary, "-t", domain, "--quiet"], timeout=90, logger=logger)
    hosts = _parse_host_lines(out, domain)
    print(COLORS.Fore.CYAN + f"    [findomain] {len(hosts)} subdomains")
    return hosts


def fetch_chaos_cli(
    domain: str,
    api_key: str = "",
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """Run ProjectDiscovery chaos-client passively using PDCP_API_KEY env."""
    binary = find_executable(["chaos", "chaos-client"])
    if not binary:
        return []
    token = (api_key or os.getenv("CHAOS_API_KEY", "") or os.getenv("PDCP_API_KEY", "")).strip()
    if not token:
        return []
    sub_env = dict(os.environ)
    sub_env["PDCP_API_KEY"] = token
    res = run_subprocess_detailed([binary, "-d", domain, "-silent"], timeout=60, logger=logger, env=sub_env)
    return _parse_host_lines(res.stdout, domain)


def fetch_github_subdomains(
    domain: str,
    github_token: str = "",
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """Run gwen001/github-subdomains passively using GITHUB_TOKEN env (no secret in argv)."""
    binary = find_executable(["github-subdomains"])
    if not binary:
        return []
    token = (github_token or os.getenv("GITHUB_TOKEN", "")).strip()
    if not token:
        return []
    sub_env = dict(os.environ)
    sub_env["GITHUB_TOKEN"] = token
    with tempfile.TemporaryDirectory(prefix="eg_ghsubs_") as tmpdir:
        out_file = os.path.join(tmpdir, "gh_subs.txt")
        res = run_subprocess_detailed(
            [binary, "-d", domain, "-raw", "-k", "-o", out_file],
            timeout=90,
            logger=logger,
            env=sub_env,
        )
        raw = res.stdout or ""
        if os.path.isfile(out_file):
            try:
                with open(out_file, "r", encoding="utf-8", errors="ignore") as fh:
                    raw = fh.read() + "\n" + raw
            except Exception:
                pass
    return _parse_host_lines(raw, domain)


def fetch_gitlab_subdomains(
    domain: str,
    gitlab_token: str = "",
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """Run gwen001/gitlab-subdomains passively (requires GITLAB_TOKEN)."""
    binary = find_executable(["gitlab-subdomains"])
    if not binary:
        return []
    token = (gitlab_token or os.getenv("GITLAB_TOKEN", "")).strip()
    if not token:
        return []
    res = run_subprocess_detailed([binary, "-d", domain, "-t", token], timeout=90, logger=logger)
    return _parse_host_lines(res.stdout, domain)


def fetch_sublist3r(domain: str, logger: Optional[DiagnosticLogger] = None) -> List[str]:
    """Run Sublist3r passive OSINT subdomain discovery."""
    binary = find_executable(["sublist3r", "sublist3r.py"])
    if not binary:
        return []
    with tempfile.TemporaryDirectory(prefix="eg_subl3r_") as tmpdir:
        out_file = os.path.join(tmpdir, "sublist3r.txt")
        res = run_subprocess_detailed([binary, "-d", domain, "-o", out_file], timeout=90, logger=logger)
        raw = res.stdout or ""
        if os.path.isfile(out_file):
            try:
                with open(out_file, "r", encoding="utf-8", errors="ignore") as fh:
                    raw = fh.read() + "\n" + raw
            except Exception:
                pass
    return _parse_host_lines(raw, domain)


def fetch_tlsx_san(domain: str, logger: Optional[DiagnosticLogger] = None) -> List[str]:
    """Run ProjectDiscovery tlsx to collect SAN and CN hostnames from TLS certificates."""
    binary = find_executable(["tlsx"])
    if not binary:
        return []
    res = run_subprocess_detailed([binary, "-u", domain, "-san", "-cn", "-silent"], timeout=45, logger=logger)
    return _parse_host_lines(res.stdout, domain, allow_wildcard_strip=True)


def fetch_cero(domain: str, logger: Optional[DiagnosticLogger] = None) -> List[str]:
    """Run glebarez/cero to scrape domain names from TLS certificates."""
    binary = find_executable(["cero"])
    if not binary:
        return []
    res = run_subprocess_detailed([binary, "-d", domain], timeout=45, logger=logger)
    return _parse_host_lines(res.stdout, domain, allow_wildcard_strip=True)


def fetch_uncover(domain: str, logger: Optional[DiagnosticLogger] = None) -> List[str]:
    """Run ProjectDiscovery uncover for passive multi-engine host discovery."""
    binary = find_executable(["uncover"])
    if not binary:
        return []
    res = run_subprocess_detailed([binary, "-q", domain, "-silent"], timeout=60, logger=logger)
    candidates: List[str] = []
    for line in (res.stdout or "").splitlines():
        token = line.strip().split(":", 1)[0]
        if token:
            candidates.append(token)
    return _parse_host_lines("\n".join(candidates), domain)


def fetch_dnsrecon(domain: str, logger: Optional[DiagnosticLogger] = None) -> List[str]:
    """Run DNSRecon standard enumeration and parse JSON records into in-scope hostnames."""
    binary = find_executable(["dnsrecon", "dnsrecon.py"])
    if not binary:
        return []
    candidates: List[str] = []
    with tempfile.TemporaryDirectory(prefix="eg_dnsrecon_") as tmpdir:
        out_file = os.path.join(tmpdir, "dnsrecon.json")
        res = run_subprocess_detailed([binary, "-d", domain, "-t", "std", "-j", out_file], timeout=90, logger=logger)
        if os.path.isfile(out_file):
            try:
                data = json.loads(open(out_file, "r", encoding="utf-8", errors="ignore").read())
                if isinstance(data, list):
                    for item in data:
                        if not isinstance(item, dict):
                            continue
                        for key in ("name", "target", "exchange", "mname"):
                            val = str(item.get(key) or "").strip()
                            if val:
                                candidates.append(val)
            except Exception:
                pass
        if not candidates and res.stdout:
            candidates.extend(res.stdout.splitlines())
    return _parse_host_lines("\n".join(candidates), domain)


def fetch_asnmap_cidrs(
    domain: str,
    *,
    company: str = "",
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """Run ProjectDiscovery asnmap to passively map domain/org to CIDR ranges."""
    binary = find_executable(["asnmap"])
    if not binary:
        return []
    cmd = [binary, "-org", company, "-silent"] if company else [binary, "-d", domain, "-silent"]
    res = run_subprocess_detailed(cmd, timeout=45, logger=logger)
    cidrs: Set[str] = set()
    for line in (res.stdout or "").splitlines():
        s = line.strip()
        if not s:
            continue
        try:
            net = ipaddress.ip_network(s, strict=False)
            cidrs.add(str(net))
        except ValueError:
            continue
    return sorted(cidrs)


def fetch_urlfinder_detailed(
    domain: str,
    *,
    timeout: int = 90,
    logger: Optional[DiagnosticLogger] = None,
) -> SourceFetchResult:
    """Run ProjectDiscovery urlfinder for passive archive URL discovery."""
    binary = find_executable(["urlfinder"])
    if not binary:
        return SourceFetchResult("urlfinder", False, items=[], error="urlfinder not installed", missing_tool=True)
    res = run_subprocess_detailed([binary, "-d", domain, "-silent"], timeout=timeout, logger=logger)
    if res.timed_out:
        return SourceFetchResult("urlfinder", False, items=[], error=res.error or f"urlfinder timed out after {timeout}s", timed_out=True)
    urls = _extract_and_validate_urls(res.stdout.splitlines(), scope_domain=domain)
    if res.returncode != 0 and not urls:
        err = (res.stderr or res.error or f"exit {res.returncode}").strip()[:180]
        return SourceFetchResult("urlfinder", False, items=[], error=err)
    return SourceFetchResult("urlfinder", True, items=urls)


def fetch_waybackurls_detailed(
    domain: str,
    *,
    no_subs: bool = False,
    timeout: int = 120,
    logger: Optional[DiagnosticLogger] = None,
) -> SourceFetchResult:
    """Run waybackurls with explicit exit-code, timeout, validation, and deduplication handling."""
    binary = find_executable(["waybackurls"])
    if not binary:
        return SourceFetchResult(source="waybackurls", ok=False, error="waybackurls binary not installed")

    outcome = validate_and_normalize_domain(domain)
    if not outcome.is_valid:
        return SourceFetchResult(source="waybackurls", ok=False, error=f"invalid domain: {domain!r}")
    norm_domain = outcome.normalized

    cmd = [binary]
    if no_subs:
        help_res = run_subprocess_detailed([binary, "-h"], timeout=5)
        if "-no-subs" in (help_res.stdout + help_res.stderr):
            cmd.append("-no-subs")

    res = run_subprocess_detailed(cmd, input_text=norm_domain + "\n", timeout=timeout, logger=logger)
    urls = _extract_and_validate_urls(res.stdout.splitlines())
    if res.timed_out:
        msg = f"waybackurls timed out after {timeout}s (collected {len(urls)} partial URLs)"
        print(COLORS.Fore.YELLOW + f"    [waybackurls] {msg}")
        return SourceFetchResult(source="waybackurls", ok=bool(urls), items=urls, error=msg, timed_out=True)
    if res.returncode != 0 and not urls:
        err_msg = (res.stderr or res.error or f"exit code {res.returncode}").strip()[:240]
        print(COLORS.Fore.RED + f"    [waybackurls] error: {err_msg}")
        return SourceFetchResult(source="waybackurls", ok=False, error=err_msg)

    print(COLORS.Fore.CYAN + f"    [waybackurls] {len(urls)} URLs")
    return SourceFetchResult(source="waybackurls", ok=True, items=urls)


def fetch_waybackurls(domain: str, logger: Optional[DiagnosticLogger] = None) -> List[str]:
    return fetch_waybackurls_detailed(domain, logger=logger).items


def fetch_gau_detailed(
    domain: str,
    *,
    include_subs: bool = True,
    timeout: int = 90,
    logger: Optional[DiagnosticLogger] = None,
) -> SourceFetchResult:
    """Run gau/getallurls safely with CLI flag probing, stdin fallback, validation, and error reporting."""
    binary = find_executable(["gau", "getallurls"])
    if not binary:
        return SourceFetchResult(source="gau", ok=False, error="gau/getallurls binary not installed")

    outcome = validate_and_normalize_domain(domain)
    if not outcome.is_valid:
        return SourceFetchResult(source="gau", ok=False, error=f"invalid domain: {domain!r}")
    norm_domain = outcome.normalized

    help_res = run_subprocess_detailed([binary, "--help"], timeout=5)
    help_text = (help_res.stdout + "\n" + help_res.stderr).lower()

    cmd: List[str] = [binary]
    if include_subs:
        if "--subs" in help_text:
            cmd.append("--subs")
        elif "-subs" in help_text:
            cmd.append("-subs")
        elif "getallurls" in os.path.basename(binary).lower():
            cmd.append("-subs")
        else:
            cmd.append("--subs")
    cmd.append(norm_domain)

    res = run_subprocess_detailed(cmd, timeout=timeout, logger=logger)
    # Fallback to stdin invocation if flag/positional failed on older gau builds
    if res.returncode != 0 and not res.stdout.strip() and not res.timed_out:
        fallback_cmd = [binary, "--subs"] if (include_subs and "--subs" in help_text) else [binary]
        res = run_subprocess_detailed(fallback_cmd, input_text=norm_domain + "\n", timeout=timeout, logger=logger)

    urls = _extract_and_validate_urls(res.stdout.splitlines())
    if res.timed_out:
        msg = f"gau timed out after {timeout}s (collected {len(urls)} partial URLs)"
        print(COLORS.Fore.YELLOW + f"    [gau] {msg}")
        return SourceFetchResult(source="gau", ok=bool(urls), items=urls, error=msg, timed_out=True)
    if res.returncode != 0 and not urls:
        err_msg = (res.stderr or res.error or f"exit code {res.returncode}").strip()[:240]
        print(COLORS.Fore.RED + f"    [gau] error: {err_msg}")
        return SourceFetchResult(source="gau", ok=False, error=err_msg)

    print(COLORS.Fore.CYAN + f"    [gau] {len(urls)} URLs")
    return SourceFetchResult(source="gau", ok=True, items=urls)


def fetch_gau(domain: str, logger: Optional[DiagnosticLogger] = None) -> List[str]:
    return fetch_gau_detailed(domain, logger=logger).items


def fetch_gospider(domain_or_url: str, logger: Optional[DiagnosticLogger] = None) -> List[str]:
    binary = find_executable(["gospider"])
    if not binary:
        return []
    results: Set[str] = set()
    for scheme in ("https://", "http://"):
        target = domain_or_url if domain_or_url.startswith(("http://", "https://")) else (scheme + domain_or_url)
        if not target.endswith("/"):
            target += "/"
        outdir = tempfile.mkdtemp(prefix="gospider_")
        try:
            cmd = [
                binary,
                "-s", target,
                "-o", outdir,
                "-c", "10",
                "-d", "1",
                "--other-source",
                "--include-subs",
            ]
            run_subprocess_detailed(cmd, timeout=60, logger=logger)
            for root_dir, _, files in os.walk(outdir):
                for fname in files:
                    try:
                        with open(os.path.join(root_dir, fname), "r", encoding="utf-8", errors="ignore") as fh:
                            for u in _extract_and_validate_urls(fh.read().splitlines(), base_url=target):
                                results.add(u)
                    except OSError:
                        pass
        finally:
            shutil.rmtree(outdir, ignore_errors=True)
    return sorted(results)


def fetch_hakrawler_detailed(
    domain: str,
    *,
    depth: int = 2,
    include_subs: bool = True,
    timeout: int = 60,
    logger: Optional[DiagnosticLogger] = None,
) -> SourceFetchResult:
    """Run hakrawler with flag probing, relative JS/HTML link resolution, and error reporting."""
    binary = find_executable(["hakrawler"])
    if not binary:
        return SourceFetchResult(source="hakrawler", ok=False, error="hakrawler binary not installed")

    host = domain.strip()
    if host.startswith(("http://", "https://")):
        host = urlparse(host).hostname or ""
    outcome = validate_and_normalize_domain(host)
    if not outcome.is_valid:
        msg = f"invalid host: {domain!r}"
        print(COLORS.Fore.YELLOW + f"    [hakrawler] {msg}")
        return SourceFetchResult(source="hakrawler", ok=False, error=msg)
    norm_host = outcome.normalized

    help_res = run_subprocess_detailed([binary, "-h"], timeout=5)
    help_text = (help_res.stdout + "\n" + help_res.stderr).lower()

    cmd = [binary]
    if include_subs and "-subs" in help_text:
        cmd.append("-subs")
    elif include_subs and "-subs" not in help_text and "-h" not in help_text:
        cmd.append("-subs")
    if "-d" in help_text or not help_text.strip():
        cmd.extend(["-d", str(max(1, depth))])
    if "-insecure" in help_text or not help_text.strip():
        cmd.append("-insecure")
    if "-u" in help_text:
        cmd.append("-u")

    all_urls: List[str] = []
    seen: Set[str] = set()
    last_err = ""
    any_timed_out = False

    for scheme in ("https", "http"):
        base_url = f"{scheme}://{norm_host}"
        res = run_subprocess_detailed(cmd, input_text=f"{base_url}\n", timeout=timeout, logger=logger)
        if res.timed_out:
            any_timed_out = True
            last_err = res.error
        elif res.returncode != 0 and res.stderr:
            last_err = res.stderr.strip()[:240]

        parsed = _extract_and_validate_urls(
            res.stdout.splitlines(),
            base_url=base_url + "/",
            scope_domain=norm_host if not include_subs else None,
        )
        for u in parsed:
            if u not in seen:
                seen.add(u)
                all_urls.append(u)
        if all_urls:
            break

    if not all_urls and (any_timed_out or last_err):
        msg = last_err or "hakrawler returned no URLs"
        print(COLORS.Fore.YELLOW + f"    [hakrawler] error on {norm_host}: {msg}")
        return SourceFetchResult(source="hakrawler", ok=False, error=msg, timed_out=any_timed_out)

    print(COLORS.Fore.CYAN + f"    [hakrawler] {len(all_urls)} URLs")
    return SourceFetchResult(source="hakrawler", ok=True, items=all_urls)


def fetch_hakrawler(domain: str, logger: Optional[DiagnosticLogger] = None) -> List[str]:
    return fetch_hakrawler_detailed(domain, logger=logger).items


def fetch_katana(domain_or_url: str, logger: Optional[DiagnosticLogger] = None) -> List[str]:
    binary = find_executable(["katana"])
    if not binary:
        return []
    target = domain_or_url if domain_or_url.startswith(("http://", "https://")) else f"https://{domain_or_url}"
    out = try_cli([binary, "-u", target, "-d", "2", "-silent"], timeout=60, logger=logger)
    return _extract_and_validate_urls(out.splitlines(), base_url=target)


def resolve_host_to_ips(host: str) -> List[str]:
    ips: Set[str] = set()
    try:
        for res in socket.getaddrinfo(host, None, socket.AF_INET):
            ip = res[4][0]
            if ":" not in ip:
                ips.add(ip)
    except Exception:
        pass
    return sorted(ips)


def get_asns_from_ips(
    ips: Sequence[str],
    *,
    ipinfo_token: str = "",
    timeout: float = 8.0,
    logger: Optional[DiagnosticLogger] = None,
) -> Set[str]:
    asns: Set[str] = set()
    token = (ipinfo_token or os.getenv("IPINFO_TOKEN", "")).strip()
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    for ip in ips:
        try:
            r = http_request_with_retry(
                "GET",
                f"https://ipinfo.io/{ip}/json",
                headers=headers,
                timeout=timeout,
                retries=1,
                logger=logger,
                source_name="ipinfo",
            )
            if not r or r.status_code != 200:
                continue
            org = (r.json() or {}).get("org") or ""
            m = ASN_RE.search(org)
            if m:
                asns.add("AS" + m.group(1))
        except Exception:
            continue
    return asns


def amass_enum_for_asn(
    asn: str,
    domain: str,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    binary = find_executable(["amass"])
    if not binary:
        return []
    found: Set[str] = set()
    for cmd in (
        [binary, "enum", "-passive", "-norecursive", "-silent", "-asn", asn, "-d", domain],
        [binary, "intel", "-asn", asn],
    ):
        out = try_cli(cmd, retries=1, delay=0.5, timeout=90, suppress_stderr=True, logger=logger)
        for line in out.splitlines():
            token = line.strip().split()[0] if line.strip() else ""
            outcome = validate_and_normalize_domain(token)
            if outcome.is_valid and is_in_scope(outcome.normalized, domain):
                found.add(outcome.normalized)
    return sorted(found)
