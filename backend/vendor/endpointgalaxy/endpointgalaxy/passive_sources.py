"""Passive API subdomain discovery sources (free and API-key based)."""

from __future__ import annotations

import base64
import re
from typing import Dict, List, Optional, Set
from urllib.parse import quote as url_quote

from .utils import COLORS, DiagnosticLogger, http_request_with_retry
from .validation import extract_host, is_in_scope, validate_and_normalize_domain


def _record_first_seen(meta: Optional[Dict[str, str]], domain: str, ts: Optional[str]) -> None:
    if meta is None or not ts:
        return
    ts_clean = str(ts).strip()
    if not ts_clean:
        return
    prev = meta.get(domain)
    if not prev or ts_clean < prev:
        meta[domain] = ts_clean


def _format_api_error(resp, hint: str = "") -> str:
    """Return a concise, sanitized API error detail alongside the HTTP status code."""
    status = getattr(resp, "status_code", "?")
    detail = ""
    try:
        payload = resp.json()
        if isinstance(payload, dict):
            for key in ("error", "message", "detail", "reason"):
                val = payload.get(key)
                if isinstance(val, str) and val.strip():
                    detail = val.strip()[:120]
                    break
                if isinstance(val, dict) and isinstance(val.get("message"), str):
                    detail = val["message"].strip()[:120]
                    break
    except Exception:
        detail = ""
    parts = [p for p in (detail, hint) if p]
    return f"HTTP {status} ({'; '.join(parts)})" if parts else f"HTTP {status}"


def _safe_json(resp, source: str, logger: Optional[DiagnosticLogger]) -> Optional[object]:
    if resp is None:
        return None
    try:
        return resp.json()
    except Exception as exc:
        if logger:
            logger.debug(f"[{source}] invalid JSON response: {exc}")
        return None


def _parse_ct_names(
    names: List[str],
    domain: str,
    *,
    enforce_scope: bool = True,
) -> List[str]:
    found: Set[str] = set()
    for raw in names:
        for part in str(raw or "").splitlines():
            outcome = validate_and_normalize_domain(part, allow_leading_wildcard_strip=True)
            if not outcome.is_valid:
                continue
            if enforce_scope and not is_in_scope(outcome.normalized, domain):
                continue
            found.add(outcome.normalized)
    return sorted(found)


def fetch_crtsh(
    domain: str,
    *,
    timeout: float = 20.0,
    retries: int = 2,
    logger: Optional[DiagnosticLogger] = None,
    first_seen_out: Optional[Dict[str, str]] = None,
) -> List[str]:
    """Certificate Transparency via crt.sh (wildcard domain search)."""
    try:
        r = http_request_with_retry(
            "GET",
            f"https://crt.sh/?q=%25.{url_quote(domain)}&output=json",
            timeout=timeout,
            retries=retries,
            logger=logger,
            source_name="crt.sh",
        )
        if not r or r.status_code != 200:
            if logger and r:
                logger.debug(f"[crt.sh] HTTP {r.status_code}")
            return []
        data = _safe_json(r, "crt.sh", logger)
        if not isinstance(data, list):
            return []
        hosts: Set[str] = set()
        for entry in data:
            if not isinstance(entry, dict):
                continue
            ts = entry.get("not_before") or entry.get("entry_timestamp")
            parsed = _parse_ct_names([entry.get("name_value") or ""], domain, enforce_scope=True)
            for h in parsed:
                hosts.add(h)
                _record_first_seen(first_seen_out, h, ts)
        print(COLORS.Fore.CYAN + f"    [crt.sh] {len(hosts)} entries")
        return sorted(hosts)
    except Exception as exc:
        if logger:
            logger.debug(f"[crt.sh] error: {exc}")
        return []


def fetch_hackertarget(
    domain: str,
    *,
    timeout: float = 20.0,
    retries: int = 2,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """HackerTarget hostsearch API."""
    try:
        r = http_request_with_retry(
            "GET",
            "https://api.hackertarget.com/hostsearch/",
            params={"q": domain},
            timeout=timeout,
            retries=retries,
            logger=logger,
            source_name="HackerTarget",
        )
        if not r or r.status_code != 200:
            return []
        body_lower = r.text.lower()
        if "error check your search" in body_lower or "api count exceeded" in body_lower:
            if logger:
                logger.debug(f"[HackerTarget] API notice: {r.text.strip()[:120]}")
            return []
        hosts: Set[str] = set()
        for line in r.text.splitlines():
            parts = line.split(",")
            if not parts:
                continue
            outcome = validate_and_normalize_domain(parts[0])
            if outcome.is_valid and is_in_scope(outcome.normalized, domain):
                hosts.add(outcome.normalized)
        print(COLORS.Fore.CYAN + f"    [HackerTarget] {len(hosts)} subdomains")
        return sorted(hosts)
    except Exception as exc:
        if logger:
            logger.debug(f"[HackerTarget] error: {exc}")
        return []


def fetch_rapiddns(
    domain: str,
    *,
    timeout: float = 20.0,
    retries: int = 2,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """RapidDNS subdomain listing scraper."""
    hosts: Set[str] = set()
    try:
        r = http_request_with_retry(
            "GET",
            f"https://rapiddns.io/subdomain/{url_quote(domain)}?full=1",
            headers={"User-Agent": "Mozilla/5.0"},
            timeout=timeout,
            retries=retries,
            logger=logger,
            source_name="RapidDNS",
        )
        if not r or r.status_code != 200:
            return []
        pattern = re.compile(r"<td>\s*([^<\s]+)\s*</td>", re.I)
        for m in pattern.finditer(r.text):
            outcome = validate_and_normalize_domain(m.group(1))
            if outcome.is_valid and is_in_scope(outcome.normalized, domain):
                hosts.add(outcome.normalized)
        print(COLORS.Fore.CYAN + f"    [RapidDNS] {len(hosts)} subdomains")
    except Exception as exc:
        if logger:
            logger.debug(f"[RapidDNS] error: {exc}")
    return sorted(hosts)


def fetch_certspotter(
    domain: str,
    *,
    timeout: float = 20.0,
    retries: int = 2,
    logger: Optional[DiagnosticLogger] = None,
    first_seen_out: Optional[Dict[str, str]] = None,
) -> List[str]:
    """CertSpotter by SSLMate CT log search."""
    try:
        r = http_request_with_retry(
            "GET",
            "https://api.certspotter.com/v1/issuances",
            params={"domain": domain, "include_subdomains": "true", "expand": "dns_names"},
            timeout=timeout,
            retries=retries,
            logger=logger,
            source_name="CertSpotter",
        )
        if not r or r.status_code != 200:
            return []
        data = _safe_json(r, "CertSpotter", logger)
        if not isinstance(data, list):
            return []
        hosts: Set[str] = set()
        for entry in data:
            if not isinstance(entry, dict):
                continue
            ts = entry.get("not_before")
            for h in _parse_ct_names(entry.get("dns_names") or [], domain, enforce_scope=True):
                hosts.add(h)
                _record_first_seen(first_seen_out, h, ts)
        print(COLORS.Fore.CYAN + f"    [CertSpotter] {len(hosts)} subdomains")
        return sorted(hosts)
    except Exception as exc:
        if logger:
            logger.debug(f"[CertSpotter] error: {exc}")
        return []


def fetch_bufferover(
    domain: str,
    *,
    timeout: float = 15.0,
    retries: int = 1,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """BufferOver.run DNS dataset."""
    try:
        r = http_request_with_retry(
            "GET",
            f"https://dns.bufferover.run/dns?q=.{url_quote(domain)}",
            timeout=timeout,
            retries=retries,
            logger=logger,
            source_name="BufferOver",
        )
        if not r or r.status_code != 200:
            return []
        data = _safe_json(r, "BufferOver", logger)
        if not isinstance(data, dict):
            return []
        hosts: Set[str] = set()
        for record in (data.get("FDNS_A") or []) + (data.get("RDNS") or []):
            for part in str(record).split(","):
                outcome = validate_and_normalize_domain(part)
                if outcome.is_valid and is_in_scope(outcome.normalized, domain):
                    hosts.add(outcome.normalized)
        print(COLORS.Fore.CYAN + f"    [BufferOver] {len(hosts)} subdomains")
        return sorted(hosts)
    except Exception as exc:
        if logger:
            logger.debug(f"[BufferOver] error: {exc}")
        return []


def fetch_threatminer(
    domain: str,
    *,
    timeout: float = 20.0,
    retries: int = 1,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """ThreatMiner passive DNS."""
    try:
        r = http_request_with_retry(
            "GET",
            "https://api.threatminer.org/v2/domain.php",
            params={"q": domain, "rt": "5"},
            timeout=timeout,
            retries=retries,
            logger=logger,
            source_name="ThreatMiner",
        )
        if not r or r.status_code != 200:
            return []
        data = _safe_json(r, "ThreatMiner", logger)
        if not isinstance(data, dict):
            return []
        hosts: Set[str] = set()
        for h in data.get("results") or []:
            outcome = validate_and_normalize_domain(h)
            if outcome.is_valid and is_in_scope(outcome.normalized, domain):
                hosts.add(outcome.normalized)
        print(COLORS.Fore.CYAN + f"    [ThreatMiner] {len(hosts)} subdomains")
        return sorted(hosts)
    except Exception as exc:
        if logger:
            logger.debug(f"[ThreatMiner] error: {exc}")
        return []


def fetch_threatcrowd(
    domain: str,
    *,
    timeout: float = 15.0,
    retries: int = 1,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """ThreatCrowd community passive DNS."""
    try:
        r = http_request_with_retry(
            "GET",
            "https://www.threatcrowd.org/searchApi/v2/domain/report/",
            params={"domain": domain},
            timeout=timeout,
            retries=retries,
            logger=logger,
            source_name="ThreatCrowd",
        )
        if not r or r.status_code != 200:
            return []
        data = _safe_json(r, "ThreatCrowd", logger)
        if not isinstance(data, dict):
            return []
        hosts: Set[str] = set()
        for h in data.get("subdomains") or []:
            outcome = validate_and_normalize_domain(h)
            if outcome.is_valid and is_in_scope(outcome.normalized, domain):
                hosts.add(outcome.normalized)
        print(COLORS.Fore.CYAN + f"    [ThreatCrowd] {len(hosts)} subdomains")
        return sorted(hosts)
    except Exception as exc:
        if logger:
            logger.debug(f"[ThreatCrowd] error: {exc}")
        return []


def fetch_alienvault_subdomains(
    domain: str,
    api_key: Optional[str] = None,
    *,
    timeout: float = 20.0,
    retries: int = 2,
    logger: Optional[DiagnosticLogger] = None,
    first_seen_out: Optional[Dict[str, str]] = None,
) -> List[str]:
    """AlienVault OTX passive DNS subdomain endpoint."""
    headers = {"X-OTX-API-KEY": api_key} if api_key else {}
    try:
        r = http_request_with_retry(
            "GET",
            f"https://otx.alienvault.com/api/v1/indicators/domain/{url_quote(domain)}/passive_dns",
            headers=headers,
            timeout=timeout,
            retries=retries,
            logger=logger,
            source_name="AlienVault/DNS",
        )
        if not r or r.status_code != 200:
            return []
        data = _safe_json(r, "AlienVault/DNS", logger)
        if not isinstance(data, dict):
            return []
        hosts: Set[str] = set()
        for record in data.get("passive_dns") or []:
            if not isinstance(record, dict):
                continue
            outcome = validate_and_normalize_domain(record.get("hostname") or "")
            if outcome.is_valid and is_in_scope(outcome.normalized, domain):
                hosts.add(outcome.normalized)
                _record_first_seen(first_seen_out, outcome.normalized, record.get("first"))
        print(COLORS.Fore.CYAN + f"    [AlienVault/DNS] {len(hosts)} subdomains")
        return sorted(hosts)
    except Exception as exc:
        if logger:
            logger.debug(f"[AlienVault/DNS] error: {exc}")
        return []


def fetch_leakix(
    domain: str,
    api_key: Optional[str] = None,
    *,
    timeout: float = 20.0,
    retries: int = 2,
    logger: Optional[DiagnosticLogger] = None,
    first_seen_out: Optional[Dict[str, str]] = None,
) -> List[str]:
    """LeakIX subdomain index."""
    headers = {"Accept": "application/json"}
    if api_key:
        headers["api-key"] = api_key
    try:
        r = http_request_with_retry(
            "GET",
            f"https://leakix.net/domain/{url_quote(domain)}",
            headers=headers,
            timeout=timeout,
            retries=retries,
            logger=logger,
            source_name="LeakIX",
        )
        if not r or r.status_code != 200:
            return []
        data = _safe_json(r, "LeakIX", logger)
        entries = []
        if isinstance(data, dict):
            entries = data.get("subdomains") or []
        elif isinstance(data, list):
            entries = data
        hosts: Set[str] = set()
        for entry in entries:
            if isinstance(entry, dict):
                raw_h = entry.get("subdomain") or entry.get("host") or ""
                ts = entry.get("last_seen") or entry.get("distinct_since")
            else:
                raw_h = str(entry)
                ts = None
            outcome = validate_and_normalize_domain(raw_h)
            if outcome.is_valid and is_in_scope(outcome.normalized, domain):
                hosts.add(outcome.normalized)
                _record_first_seen(first_seen_out, outcome.normalized, ts)
        print(COLORS.Fore.CYAN + f"    [LeakIX] {len(hosts)} subdomains")
        return sorted(hosts)
    except Exception as exc:
        if logger:
            logger.debug(f"[LeakIX] error: {exc}")
        return []


def _join_subdomain_prefix(sub: str, domain: str) -> str:
    s = (sub or "").strip().rstrip(".").lower()
    if not s or s == "@":
        return domain
    if is_in_scope(s, domain):
        return s
    return f"{s}.{domain}"


def fetch_shodan_subdomains(
    domain: str,
    api_key: str,
    *,
    timeout: float = 20.0,
    retries: int = 2,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """Shodan DNS API subdomains."""
    if not api_key:
        return []
    try:
        r = http_request_with_retry(
            "GET",
            f"https://api.shodan.io/dns/domain/{url_quote(domain)}",
            params={"key": api_key},
            timeout=timeout,
            retries=retries,
            logger=logger,
            source_name="Shodan",
        )
        if not r or r.status_code != 200:
            if r is not None:
                hint = (
                    "Shodan free tier supports InternetDB host lookup, not /dns/domain"
                    if r.status_code == 403 else ""
                )
                print(COLORS.Fore.YELLOW + f"    [Shodan] {_format_api_error(r, hint)}")
            return []
        data = _safe_json(r, "Shodan", logger)
        if not isinstance(data, dict):
            return []
        hosts: Set[str] = set()
        for sub in data.get("subdomains") or []:
            cand = _join_subdomain_prefix(str(sub), domain)
            outcome = validate_and_normalize_domain(cand)
            if outcome.is_valid and is_in_scope(outcome.normalized, domain):
                hosts.add(outcome.normalized)
        print(COLORS.Fore.CYAN + f"    [Shodan/DNS] {len(hosts)} subdomains")
        return sorted(hosts)
    except Exception as exc:
        print(COLORS.Fore.YELLOW + f"    [Shodan] error: {exc}")
        return []


def fetch_securitytrails(
    domain: str,
    api_key: str,
    *,
    timeout: float = 20.0,
    retries: int = 2,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """SecurityTrails subdomain database."""
    if not api_key:
        return []
    hosts: Set[str] = set()
    try:
        r = http_request_with_retry(
            "GET",
            f"https://api.securitytrails.com/v1/domain/{url_quote(domain)}/subdomains",
            headers={"APIKEY": api_key},
            timeout=timeout,
            retries=retries,
            logger=logger,
            source_name="SecurityTrails",
        )
        if not r or r.status_code != 200:
            if r is not None:
                print(COLORS.Fore.YELLOW + f"    [SecurityTrails] HTTP {r.status_code}")
            return []
        data = _safe_json(r, "SecurityTrails", logger)
        if isinstance(data, dict):
            for sub in data.get("subdomains") or []:
                cand = _join_subdomain_prefix(str(sub), domain)
                outcome = validate_and_normalize_domain(cand)
                if outcome.is_valid and is_in_scope(outcome.normalized, domain):
                    hosts.add(outcome.normalized)
        print(COLORS.Fore.CYAN + f"    [SecurityTrails] {len(hosts)} subdomains")
    except Exception as exc:
        print(COLORS.Fore.YELLOW + f"    [SecurityTrails] error: {exc}")
    return sorted(hosts)


def fetch_virustotal(
    domain: str,
    api_key: str,
    *,
    timeout: float = 20.0,
    retries: int = 2,
    max_pages: int = 3,
    logger: Optional[DiagnosticLogger] = None,
    first_seen_out: Optional[Dict[str, str]] = None,
) -> List[str]:
    """VirusTotal passive DNS subdomains (v3 API with bounded pagination)."""
    if not api_key:
        return []
    hosts: Set[str] = set()
    url: Optional[str] = f"https://www.virustotal.com/api/v3/domains/{url_quote(domain)}/subdomains"
    params: Optional[Dict[str, str]] = {"limit": "40"}
    try:
        for _ in range(max_pages):
            if not url:
                break
            r = http_request_with_retry(
                "GET",
                url,
                headers={"x-apikey": api_key},
                params=params,
                timeout=timeout,
                retries=retries,
                logger=logger,
                source_name="VirusTotal",
            )
            params = None  # next URL already contains cursor query params
            if not r or r.status_code != 200:
                if r is not None:
                    print(COLORS.Fore.YELLOW + f"    [VirusTotal] HTTP {r.status_code}")
                break
            data = _safe_json(r, "VirusTotal", logger)
            if not isinstance(data, dict):
                break
            for item in data.get("data") or []:
                if not isinstance(item, dict):
                    continue
                outcome = validate_and_normalize_domain(item.get("id") or "")
                if outcome.is_valid and is_in_scope(outcome.normalized, domain):
                    hosts.add(outcome.normalized)
                    attrs = item.get("attributes") or {}
                    if isinstance(attrs, dict) and attrs.get("creation_date"):
                        _record_first_seen(first_seen_out, outcome.normalized, str(attrs["creation_date"]))
            links = data.get("links") or {}
            url = links.get("next") if isinstance(links, dict) else None
        print(COLORS.Fore.CYAN + f"    [VirusTotal] {len(hosts)} subdomains")
    except Exception as exc:
        print(COLORS.Fore.YELLOW + f"    [VirusTotal] error: {exc}")
    return sorted(hosts)


def fetch_fullhunt(
    domain: str,
    api_key: str,
    *,
    timeout: float = 20.0,
    retries: int = 2,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """FullHunt.io attack surface API."""
    if not api_key:
        return []
    hosts: Set[str] = set()
    try:
        r = http_request_with_retry(
            "GET",
            f"https://fullhunt.io/api/v1/domain/{url_quote(domain)}/subdomains",
            headers={"X-API-KEY": api_key},
            timeout=timeout,
            retries=retries,
            logger=logger,
            source_name="FullHunt",
        )
        if not r or r.status_code != 200:
            if r is not None:
                print(COLORS.Fore.YELLOW + f"    [FullHunt] HTTP {r.status_code}")
            return []
        data = _safe_json(r, "FullHunt", logger)
        if isinstance(data, dict):
            for h in data.get("hosts") or []:
                outcome = validate_and_normalize_domain(h)
                if outcome.is_valid and is_in_scope(outcome.normalized, domain):
                    hosts.add(outcome.normalized)
        print(COLORS.Fore.CYAN + f"    [FullHunt] {len(hosts)} subdomains")
    except Exception as exc:
        print(COLORS.Fore.YELLOW + f"    [FullHunt] error: {exc}")
    return sorted(hosts)


def fetch_binaryedge(
    domain: str,
    api_key: str,
    *,
    timeout: float = 20.0,
    retries: int = 2,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """BinaryEdge subdomain API."""
    if not api_key:
        return []
    hosts: Set[str] = set()
    try:
        r = http_request_with_retry(
            "GET",
            f"https://api.binaryedge.io/v2/query/domains/subdomain/{url_quote(domain)}",
            headers={"X-Key": api_key},
            timeout=timeout,
            retries=retries,
            logger=logger,
            source_name="BinaryEdge",
        )
        if not r or r.status_code != 200:
            if r is not None:
                print(COLORS.Fore.YELLOW + f"    [BinaryEdge] HTTP {r.status_code}")
            return []
        data = _safe_json(r, "BinaryEdge", logger)
        if isinstance(data, dict):
            for h in data.get("events") or []:
                outcome = validate_and_normalize_domain(h)
                if outcome.is_valid and is_in_scope(outcome.normalized, domain):
                    hosts.add(outcome.normalized)
        print(COLORS.Fore.CYAN + f"    [BinaryEdge] {len(hosts)} subdomains")
    except Exception as exc:
        print(COLORS.Fore.YELLOW + f"    [BinaryEdge] error: {exc}")
    return sorted(hosts)


def _extract_censys_v3_hostnames(hit: object) -> List[str]:
    """Extract candidate domain names/SANs/hostnames from a Censys Platform v3 search hit."""
    if not isinstance(hit, dict):
        return []
    found: List[str] = []
    # Unwrap possible v3 resource wrappers cleanly
    containers: List[dict] = [hit]
    for wrap_key in ("webproperty_v1", "certificate_v1", "host_v1", "web_property", "certificate", "host", "resource"):
        sub = hit.get(wrap_key)
        if isinstance(sub, dict):
            containers.append(sub)
            inner = sub.get("resource")
            if isinstance(inner, dict):
                containers.append(inner)
    for obj in containers:
        if isinstance(obj.get("names"), list):
            found.extend(str(x) for x in obj["names"] if x)
        for field in ("hostname", "host_id"):
            val = obj.get(field)
            if isinstance(val, str) and val.strip():
                found.append(val.strip())
        wp_id = obj.get("webproperty_id")
        if isinstance(wp_id, str) and wp_id.strip():
            found.append(wp_id.split(":", 1)[0].strip())
        dns_obj = obj.get("dns")
        if isinstance(dns_obj, dict):
            for k in ("names", "reverse_dns"):
                v = dns_obj.get(k)
                if isinstance(v, list):
                    found.extend(str(x) for x in v if x)
                elif isinstance(v, dict) and isinstance(v.get("names"), list):
                    found.extend(str(x) for x in v["names"] if x)
        cert_obj = obj.get("cert")
        if isinstance(cert_obj, dict) and isinstance(cert_obj.get("names"), list):
            found.extend(str(x) for x in cert_obj["names"] if x)
    return found


def fetch_censys_subdomains(
    domain: str,
    censys_id: str = "",
    censys_secret: str = "",
    *,
    api_token: str = "",
    org_id: str = "",
    timeout: float = 25.0,
    retries: int = 2,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """Censys Platform v3 PAT search (preferred) with legacy v2 ID/Secret fallback."""
    pat = (api_token or "").strip()
    oid = (org_id or "").strip()
    if not pat and (not censys_id or not censys_secret):
        return []
    hosts: Set[str] = set()
    try:
        if pat:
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
                json_body={"query": f'web.cert.names: "{domain}" or web.hostname: "{domain}"', "page_size": 100},
                timeout=timeout,
                retries=retries,
                logger=logger,
                source_name="Censys/v3",
            )
            if not r or r.status_code != 200:
                if r is not None:
                    hint = (
                        "Censys Free tier blocks /v3/global/search/query; host lookup /v3/global/asset/host/{ip} or Starter+ with --censys-org-id required"
                        if r.status_code == 403 else ""
                    )
                    print(COLORS.Fore.YELLOW + f"    [Censys/v3] {_format_api_error(r, hint)}")
                return []
            data = _safe_json(r, "Censys/v3", logger)
            if isinstance(data, dict):
                hits = (data.get("result") or {}).get("hits") or []
                for hit in hits:
                    for h in _parse_ct_names(_extract_censys_v3_hostnames(hit), domain, enforce_scope=True):
                        hosts.add(h)
            print(COLORS.Fore.CYAN + f"    [Censys/v3] {len(hosts)} subdomains")
            return sorted(hosts)

        r = http_request_with_retry(
            "POST",
            "https://search.censys.io/api/v2/certificates/search",
            auth=(censys_id, censys_secret),
            json_body={"q": f"names: {domain}", "per_page": 100},
            timeout=timeout,
            retries=retries,
            logger=logger,
            source_name="Censys",
        )
        if not r or r.status_code != 200:
            if r is not None:
                print(COLORS.Fore.YELLOW + f"    [Censys] HTTP {r.status_code}")
            return []
        data = _safe_json(r, "Censys", logger)
        if isinstance(data, dict):
            hits = (data.get("result") or {}).get("hits") or []
            for hit in hits:
                if not isinstance(hit, dict):
                    continue
                for h in _parse_ct_names(hit.get("names") or [], domain, enforce_scope=True):
                    hosts.add(h)
        print(COLORS.Fore.CYAN + f"    [Censys] {len(hosts)} subdomains")
    except Exception as exc:
        print(COLORS.Fore.YELLOW + f"    [Censys] error: {exc}")
    return sorted(hosts)


def fetch_chaos(
    domain: str,
    api_key: str,
    *,
    timeout: float = 20.0,
    retries: int = 2,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """ProjectDiscovery Chaos dataset."""
    if not api_key:
        return []
    hosts: Set[str] = set()
    try:
        r = http_request_with_retry(
            "GET",
            f"https://dns.projectdiscovery.io/dns/{url_quote(domain)}/subdomains",
            headers={"Authorization": api_key},
            timeout=timeout,
            retries=retries,
            logger=logger,
            source_name="Chaos",
        )
        if not r or r.status_code != 200:
            if r is not None:
                hint = (
                    "invalid or expired PDCP API key (check cloud.projectdiscovery.io)"
                    if r.status_code == 401 else ""
                )
                print(COLORS.Fore.YELLOW + f"    [Chaos] {_format_api_error(r, hint)}")
            return []
        data = _safe_json(r, "Chaos", logger)
        if isinstance(data, dict):
            for sub in data.get("subdomains") or []:
                cand = _join_subdomain_prefix(str(sub), domain)
                outcome = validate_and_normalize_domain(cand)
                if outcome.is_valid and is_in_scope(outcome.normalized, domain):
                    hosts.add(outcome.normalized)
        print(COLORS.Fore.CYAN + f"    [Chaos] {len(hosts)} subdomains")
    except Exception as exc:
        print(COLORS.Fore.YELLOW + f"    [Chaos] error: {exc}")
    return sorted(hosts)


def fetch_zoomeye(
    domain: str,
    api_key: str,
    *,
    timeout: float = 20.0,
    retries: int = 2,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """ZoomEye API v2 domain search (`api.zoomeye.ai/v2/search` with base64 query)."""
    if not api_key:
        return []
    hosts: Set[str] = set()
    try:
        q_b64 = base64.b64encode(f'domain="{domain}"'.encode("utf-8")).decode("ascii")
        r = http_request_with_retry(
            "POST",
            "https://api.zoomeye.ai/v2/search",
            headers={"API-KEY": api_key, "Accept": "application/json"},
            json_body={"qbase64": q_b64, "page": 1, "pagesize": 100},
            timeout=timeout,
            retries=retries,
            logger=logger,
            source_name="ZoomEye/v2",
        )
        if not r or r.status_code != 200:
            if r is not None:
                hint = "verify ZoomEye v2 API key from zoomeye.ai/profile" if r.status_code in (401, 403) else ""
                print(COLORS.Fore.YELLOW + f"    [ZoomEye/v2] {_format_api_error(r, hint)}")
            return []
        data = _safe_json(r, "ZoomEye/v2", logger)
        if isinstance(data, dict):
            zcode = data.get("code")
            if zcode is not None and zcode != 60000:
                print(COLORS.Fore.YELLOW + f"    [ZoomEye/v2] API error {zcode}: {str(data.get('message') or '')[:120]}")
                return []
            for item in data.get("data") or []:
                if not isinstance(item, dict):
                    continue
                candidates: List[str] = []
                dom_val = item.get("domain")
                if isinstance(dom_val, str):
                    candidates.append(dom_val)
                elif isinstance(dom_val, list):
                    candidates.extend(str(x) for x in dom_val if x)
                if item.get("name"):
                    candidates.append(str(item["name"]))
                ssl_obj = item.get("ssl")
                if isinstance(ssl_obj, dict):
                    cn = ((ssl_obj.get("cert") or {}).get("subject") or {}).get("cn")
                    if isinstance(cn, str) and cn:
                        candidates.append(cn)
                for cand in candidates:
                    outcome = validate_and_normalize_domain(cand, allow_leading_wildcard_strip=True)
                    if outcome.is_valid and is_in_scope(outcome.normalized, domain):
                        hosts.add(outcome.normalized)
        print(COLORS.Fore.CYAN + f"    [ZoomEye/v2] {len(hosts)} subdomains")
    except Exception as exc:
        print(COLORS.Fore.YELLOW + f"    [ZoomEye/v2] error: {exc}")
    return sorted(hosts)


def fetch_anubis_db(
    domain: str,
    *,
    timeout: float = 15.0,
    retries: int = 1,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """Free unauthenticated Anubis-DB passive subdomain source (jldc.me)."""
    try:
        r = http_request_with_retry(
            "GET",
            f"https://jldc.me/anubis/subdomains/{url_quote(domain)}",
            timeout=timeout,
            retries=retries,
            logger=logger,
            source_name="Anubis-DB",
        )
        if not r or r.status_code != 200:
            return []
        data = _safe_json(r, "Anubis-DB", logger)
        if not isinstance(data, list):
            return []
        hosts: Set[str] = set()
        for entry in data:
            outcome = validate_and_normalize_domain(str(entry or ""), allow_leading_wildcard_strip=True)
            if outcome.is_valid and is_in_scope(outcome.normalized, domain):
                hosts.add(outcome.normalized)
        print(COLORS.Fore.CYAN + f"    [Anubis-DB] {len(hosts)} subdomains")
        return sorted(hosts)
    except Exception as exc:
        if logger:
            logger.debug(f"[Anubis-DB] error: {exc}")
        return []


def fetch_urlscan_subdomains(
    domain: str,
    api_key: Optional[str] = None,
    *,
    timeout: float = 20.0,
    retries: int = 1,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """URLScan.io passive search subdomain discovery (works free without key)."""
    headers = {"API-Key": api_key} if api_key else {}
    try:
        r = http_request_with_retry(
            "GET",
            "https://urlscan.io/api/v1/search/",
            params={"q": f"domain:{domain}", "size": "100"},
            headers=headers,
            timeout=timeout,
            retries=retries,
            logger=logger,
            source_name="URLScan/DNS",
        )
        if not r or r.status_code != 200:
            return []
        data = _safe_json(r, "URLScan/DNS", logger)
        if not isinstance(data, dict):
            return []
        hosts: Set[str] = set()
        for item in data.get("results") or []:
            if not isinstance(item, dict):
                continue
            for section in ("page", "task"):
                sub_obj = item.get(section)
                if not isinstance(sub_obj, dict):
                    continue
                cand = str(sub_obj.get("domain") or "").strip()
                if not cand:
                    continue
                outcome = validate_and_normalize_domain(cand)
                if outcome.is_valid and is_in_scope(outcome.normalized, domain):
                    hosts.add(outcome.normalized)
        print(COLORS.Fore.CYAN + f"    [URLScan/DNS] {len(hosts)} subdomains")
        return sorted(hosts)
    except Exception as exc:
        if logger:
            logger.debug(f"[URLScan/DNS] error: {exc}")
        return []


def fetch_wayback_subdomains(
    domain: str,
    *,
    timeout: float = 20.0,
    retries: int = 1,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """Extract unique in-scope subdomains passively from Wayback Machine CDX records."""
    try:
        r = http_request_with_retry(
            "GET",
            "https://web.archive.org/cdx/search/cdx",
            params={
                "url": f"*.{domain}/*",
                "output": "json",
                "fl": "original",
                "collapse": "urlkey",
                "limit": "1000",
            },
            timeout=timeout,
            retries=retries,
            logger=logger,
            source_name="Wayback/DNS",
        )
        if not r or r.status_code != 200:
            return []
        data = _safe_json(r, "Wayback/DNS", logger)
        if not isinstance(data, list) or len(data) < 2:
            return []
        hosts: Set[str] = set()
        for row in data[1:]:
            if not isinstance(row, list) or not row:
                continue
            h = extract_host(str(row[0] or ""))
            if not h:
                continue
            outcome = validate_and_normalize_domain(h)
            if outcome.is_valid and is_in_scope(outcome.normalized, domain):
                hosts.add(outcome.normalized)
        print(COLORS.Fore.CYAN + f"    [Wayback/DNS] {len(hosts)} subdomains")
        return sorted(hosts)
    except Exception as exc:
        if logger:
            logger.debug(f"[Wayback/DNS] error: {exc}")
        return []
