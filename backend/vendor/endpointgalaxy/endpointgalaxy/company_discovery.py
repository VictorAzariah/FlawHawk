"""Company and organization-name based asset discovery sources."""

from __future__ import annotations

import json
import os
import re
import tempfile
from typing import Dict, List, Optional, Set
from urllib.parse import quote as url_quote

from .utils import COLORS, DiagnosticLogger, find_executable, http_request_with_retry, run_subprocess_capture
from .validation import is_in_scope, looks_like_filename_noise, validate_and_normalize_domain


def fetch_crtsh_org(
    company: str,
    *,
    timeout: float = 25.0,
    retries: int = 2,
    logger: Optional[DiagnosticLogger] = None,
    first_seen_out: Optional[Dict[str, str]] = None,
) -> List[str]:
    """Certificate Transparency via crt.sh — search by organization name."""
    if not company:
        return []
    try:
        r = http_request_with_retry(
            "GET",
            f"https://crt.sh/?O={url_quote(company)}&output=json",
            timeout=timeout,
            retries=retries,
            logger=logger,
            source_name="crt.sh/org",
        )
        if not r or r.status_code != 200:
            return []
        data = r.json()
        if not isinstance(data, list):
            return []
        domains_found: Set[str] = set()
        for entry in data:
            if not isinstance(entry, dict):
                continue
            ts = entry.get("not_before") or entry.get("entry_timestamp")
            for n in (entry.get("name_value") or "").splitlines():
                outcome = validate_and_normalize_domain(n, allow_leading_wildcard_strip=True)
                if outcome.is_valid and not looks_like_filename_noise(outcome.normalized):
                    domains_found.add(outcome.normalized)
                    if first_seen_out is not None and ts:
                        prev = first_seen_out.get(outcome.normalized)
                        if not prev or str(ts) < prev:
                            first_seen_out[outcome.normalized] = str(ts)
        print(COLORS.Fore.CYAN + f"    [crt.sh/org] {len(domains_found)} names for '{company}'")
        return sorted(domains_found)
    except Exception as exc:
        if logger:
            logger.debug(f"[crt.sh/org] error: {exc}")
        return []


def fetch_reversewhois_viewdns(
    company: str,
    *,
    timeout: float = 20.0,
    retries: int = 2,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """ViewDNS Reverse WHOIS — find domains registered by a company."""
    if not company:
        return []
    domains_found: Set[str] = set()
    try:
        r = http_request_with_retry(
            "GET",
            f"https://viewdns.info/reversewhois/?q={url_quote(company)}",
            headers={"User-Agent": "Mozilla/5.0 (compatible; EndpointGalaxy/4.1)"},
            timeout=timeout,
            retries=retries,
            logger=logger,
            source_name="ViewDNS",
        )
        if not r or r.status_code != 200:
            return []
        td_rx = re.compile(r"<td>\s*([^<\s]+)\s*</td>", re.I)
        for m in td_rx.finditer(r.text):
            outcome = validate_and_normalize_domain(m.group(1))
            if (
                outcome.is_valid
                and outcome.normalized != "viewdns.info"
                and not looks_like_filename_noise(outcome.normalized)
            ):
                domains_found.add(outcome.normalized)
        print(COLORS.Fore.CYAN + f"    [ViewDNS/reversewhois] {len(domains_found)} domains for '{company}'")
    except Exception as exc:
        print(COLORS.Fore.YELLOW + f"    [ViewDNS] error: {exc}")
    return sorted(domains_found)


def fetch_shodan_org(
    company: str,
    api_key: str,
    *,
    timeout: float = 25.0,
    retries: int = 2,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """Shodan host search by organization name."""
    if not company or not api_key:
        return []
    hosts: Set[str] = set()
    try:
        r = http_request_with_retry(
            "GET",
            "https://api.shodan.io/shodan/host/search",
            params={"key": api_key, "query": f'org:"{company}"', "facets": "domain:100"},
            timeout=timeout,
            retries=retries,
            logger=logger,
            source_name="Shodan/org",
        )
        if not r or r.status_code != 200:
            if r is not None:
                print(COLORS.Fore.YELLOW + f"    [Shodan/org] HTTP {r.status_code}")
            return []
        data = r.json()
        if isinstance(data, dict):
            for facet in (data.get("facets", {}) or {}).get("domain") or []:
                outcome = validate_and_normalize_domain((facet or {}).get("value", ""))
                if outcome.is_valid:
                    hosts.add(outcome.normalized)
            for match in data.get("matches") or []:
                for hostname in (match or {}).get("hostnames") or []:
                    outcome = validate_and_normalize_domain(hostname)
                    if outcome.is_valid:
                        hosts.add(outcome.normalized)
        print(COLORS.Fore.CYAN + f"    [Shodan/org='{company}'] {len(hosts)} entries")
    except Exception as exc:
        print(COLORS.Fore.YELLOW + f"    [Shodan/org] error: {exc}")
    return sorted(hosts)


def fetch_censys_org(
    company: str,
    censys_id: str = "",
    censys_secret: str = "",
    *,
    api_token: str = "",
    org_id: str = "",
    timeout: float = 25.0,
    retries: int = 2,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """Censys Platform v3 organization search (PAT preferred) with legacy v2 fallback."""
    pat = (api_token or "").strip()
    oid = (org_id or "").strip()
    if not company or (not pat and (not censys_id or not censys_secret)):
        return []
    domains_found: Set[str] = set()
    try:
        if pat:
            from .passive_sources import _extract_censys_v3_hostnames

            headers = {
                "Authorization": f"Bearer {pat}",
                "Accept": "application/json",
            }
            params: Dict[str, str] = {}
            if oid:
                headers["X-Organization-ID"] = oid
                params["organization_id"] = oid
            r = http_request_with_retry(
                "POST",
                "https://api.platform.censys.io/v3/global/search/query",
                headers=headers,
                params=params or None,
                json_body={"query": f'web.cert.parsed.subject.organization: "{company}"', "page_size": 100},
                timeout=timeout,
                retries=retries,
                logger=logger,
                source_name="Censys/v3-org",
            )
            if not r or r.status_code != 200:
                if r is not None:
                    print(COLORS.Fore.YELLOW + f"    [Censys/v3-org] HTTP {r.status_code}")
                return []
            data = r.json()
            if isinstance(data, dict):
                for hit in (data.get("result") or {}).get("hits") or []:
                    for name in _extract_censys_v3_hostnames(hit):
                        outcome = validate_and_normalize_domain(name, allow_leading_wildcard_strip=True)
                        if outcome.is_valid and not looks_like_filename_noise(outcome.normalized):
                            domains_found.add(outcome.normalized)
            print(COLORS.Fore.CYAN + f"    [Censys/v3-org='{company}'] {len(domains_found)} entries")
            return sorted(domains_found)

        r = http_request_with_retry(
            "POST",
            "https://search.censys.io/api/v2/certificates/search",
            auth=(censys_id, censys_secret),
            json_body={"q": f'parsed.subject.organization: "{company}"', "per_page": 100},
            timeout=timeout,
            retries=retries,
            logger=logger,
            source_name="Censys/org",
        )
        if not r or r.status_code != 200:
            return []
        data = r.json()
        if isinstance(data, dict):
            for hit in (data.get("result") or {}).get("hits") or []:
                for name in (hit or {}).get("names") or []:
                    outcome = validate_and_normalize_domain(name, allow_leading_wildcard_strip=True)
                    if outcome.is_valid and not looks_like_filename_noise(outcome.normalized):
                        domains_found.add(outcome.normalized)
        print(COLORS.Fore.CYAN + f"    [Censys/org='{company}'] {len(domains_found)} entries")
    except Exception as exc:
        print(COLORS.Fore.YELLOW + f"    [Censys/org] error: {exc}")
    return sorted(domains_found)


def fetch_theharvester(
    domain: str,
    company: str = "",
    *,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """Run theHarvester if installed and extract validated hostnames."""
    binary = find_executable(["theHarvester", "theharvester"])
    if not binary:
        return []
    query = company if company else domain
    hosts: Set[str] = set()

    with tempfile.TemporaryDirectory(prefix="eg_harvester_") as tmpdir:
        out_prefix = os.path.join(tmpdir, "harvest_out")
        json_path = out_prefix + ".json"
        try:
            cmd = [binary, "-d", query, "-b", "all", "-f", out_prefix]
            run_subprocess_capture(cmd, timeout=180, logger=logger)
            if os.path.isfile(json_path):
                with open(json_path, "r", encoding="utf-8", errors="ignore") as fh:
                    data = json.load(fh)
                if isinstance(data, dict):
                    for raw_h in data.get("hosts") or []:
                        # theHarvester often formats as 'host:ip'
                        candidate = str(raw_h).strip().split(":", 1)[0]
                        outcome = validate_and_normalize_domain(candidate)
                        if not outcome.is_valid:
                            continue
                        if not company and not is_in_scope(outcome.normalized, domain):
                            continue
                        if not looks_like_filename_noise(outcome.normalized):
                            hosts.add(outcome.normalized)
        except Exception as exc:
            print(COLORS.Fore.YELLOW + f"    [theHarvester] error: {exc}")

    print(COLORS.Fore.CYAN + f"    [theHarvester] {len(hosts)} subdomains")
    return sorted(hosts)
