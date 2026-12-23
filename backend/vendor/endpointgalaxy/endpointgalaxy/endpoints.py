"""Endpoint collection (Wayback CDX, CommonCrawl, OTX, URLScan, robots/sitemaps), aggregation, and HTTP probing."""

from __future__ import annotations

import asyncio
import concurrent.futures
import json
import os
import threading
import time
import xml.etree.ElementTree as ET
from collections import defaultdict
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import parse_qs, quote as url_quote, urljoin, urlparse

from .cli_tools import (
    fetch_gau_detailed,
    fetch_gospider,
    fetch_hakrawler_detailed,
    fetch_katana,
    fetch_urlfinder_detailed,
    fetch_waybackurls_detailed,
)
from .config import (
    COMMONCRAWL_FALLBACK_INDICES,
    HEAD_RETRY_TO_GET,
    IMAGE_VIDEO_EXTS,
)
from .models import EndpointRecord, SensitiveFinding, SourceFetchResult
from .sensitive import analyze_sensitive_url, looks_sensitive
from .utils import COLORS, DiagnosticLogger, http_request_with_retry
from .validation import extract_host, is_in_scope, normalize_url, validate_and_normalize_domain

_COMMONCRAWL_CACHE: Optional[List[str]] = None
_JS_EXTS = (".js", ".mjs", ".cjs")


def has_media_extension(url: str) -> bool:
    try:
        path = (urlparse(url).path or "").lower()
        return any(path.endswith(e) for e in IMAGE_VIDEO_EXTS)
    except Exception:
        return False


def is_javascript_url(url: str) -> bool:
    try:
        path = (urlparse(url).path or "").lower()
        return path.endswith(_JS_EXTS)
    except Exception:
        return False


def scan_json_for_urls(obj, out: Set[str]) -> None:
    if isinstance(obj, str):
        if obj.startswith(("http://", "https://")):
            out.add(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            scan_json_for_urls(v, out)
    elif isinstance(obj, list):
        for e in obj:
            scan_json_for_urls(e, out)


def _format_wayback_ts(raw_ts: str) -> str:
    ts = (raw_ts or "").strip()
    if len(ts) >= 14 and ts[:14].isdigit():
        return f"{ts[0:4]}-{ts[4:6]}-{ts[6:8]}T{ts[8:10]}:{ts[10:12]}:{ts[12:14]}Z"
    return ts


def fetch_wayback_cdx_detailed(
    domain: str,
    *,
    include_subdomains: bool = True,
    max_pages: int = 3,
    page_limit: int = 2000,
    timeout: float = 25.0,
    retries: int = 2,
    logger: Optional[DiagnosticLogger] = None,
) -> SourceFetchResult:
    """
    Query Wayback Machine CDX API with pagination (`resumeKey`), metadata capture,
    and explicit failure reporting so failed archive requests never appear successful.
    """
    seen: Set[str] = set()
    urls: List[str] = []
    first_seen_map: Dict[str, str] = {}
    resume_key: Optional[str] = None
    query_pattern = f"*.{domain}/*" if include_subdomains else f"{domain}/*"

    for page in range(max(1, max_pages)):
        params: Dict[str, Any] = {
            "url": query_pattern,
            "output": "json",
            "fl": "original,timestamp,statuscode,mimetype",
            "collapse": "urlkey",
            "showResumeKey": "true",
            "limit": str(page_limit),
        }
        if resume_key:
            params["resumeKey"] = resume_key

        try:
            r = http_request_with_retry(
                "GET",
                "https://web.archive.org/cdx/search/cdx",
                params=params,
                timeout=timeout,
                retries=retries,
                logger=logger,
                source_name="wayback_cdx",
            )
        except Exception as exc:
            err_msg = f"Wayback Machine request failed: {exc}"
            print(COLORS.Fore.YELLOW + f"    [Wayback] {err_msg}")
            return SourceFetchResult(
                source="wayback_cdx",
                ok=bool(urls),
                items=urls,
                error=err_msg,
                timed_out="timeout" in str(exc).lower(),
                metadata={"first_seen": first_seen_map},
            )

        if r is None:
            return SourceFetchResult(source="wayback_cdx", ok=bool(urls), items=urls, error="no response from Wayback Machine")
        if r.status_code != 200:
            err_msg = f"Wayback Machine returned HTTP {r.status_code}"
            print(COLORS.Fore.YELLOW + f"    [Wayback] {err_msg}")
            return SourceFetchResult(
                source="wayback_cdx",
                ok=bool(urls),
                items=urls,
                error=err_msg,
                status_code=r.status_code,
                metadata={"first_seen": first_seen_map},
            )

        try:
            data = r.json()
        except Exception as exc:
            err_msg = f"invalid JSON from Wayback Machine: {exc}"
            return SourceFetchResult(source="wayback_cdx", ok=bool(urls), items=urls, error=err_msg, status_code=200)

        if not isinstance(data, list) or not data:
            break

        next_resume_key: Optional[str] = None
        saw_empty_row = False
        for idx, item in enumerate(data):
            if isinstance(item, list):
                if not item:
                    saw_empty_row = True
                    continue
                # Wayback appends empty row [] followed by [resumeKey] at end when more pages exist
                if len(item) == 1 and item[0] != "original":
                    candidate = str(item[0]).strip()
                    if saw_empty_row or (idx >= len(data) - 2 and not candidate.startswith(("http://", "https://"))):
                        next_resume_key = candidate
                        continue
                raw_url = str(item[0]).strip()
                raw_ts = str(item[1]).strip() if len(item) > 1 else ""
            elif isinstance(item, str):
                raw_url = item.strip()
                raw_ts = ""
            else:
                continue

            if idx == 0 and raw_url == "original":
                continue
            norm = normalize_url(raw_url)
            if not norm:
                continue
            host = extract_host(norm)
            if not host or not validate_and_normalize_domain(host).is_valid:
                continue
            if norm not in seen:
                seen.add(norm)
                urls.append(norm)
            if raw_ts:
                ts_iso = _format_wayback_ts(raw_ts)
                prev = first_seen_map.get(norm)
                if not prev or ts_iso < prev:
                    first_seen_map[norm] = ts_iso

        if not next_resume_key or next_resume_key == resume_key:
            break
        resume_key = next_resume_key

    print(COLORS.Fore.CYAN + f"    [Wayback] {len(urls)} historical URLs for {domain}")
    return SourceFetchResult(
        source="wayback_cdx",
        ok=True,
        items=urls,
        status_code=200,
        metadata={"first_seen": first_seen_map},
    )


def fetch_wayback_cdx(domain: str, *, timeout: float = 25.0, retries: int = 2, logger: Optional[DiagnosticLogger] = None) -> List[str]:
    return fetch_wayback_cdx_detailed(domain, timeout=timeout, retries=retries, logger=logger).items


def _normalize_cc_endpoint(idx_or_url: str) -> str:
    val = (idx_or_url or "").strip()
    if val.startswith(("http://", "https://")):
        return val
    if not val.endswith("-index"):
        val = val + "-index"
    return f"https://index.commoncrawl.org/{val}"


def get_commoncrawl_indices(
    *,
    timeout: float = 10.0,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """
    Discover latest CommonCrawl CDX API endpoints from collinfo.json.
    Uses `cdx-api` directly (fixes missing `-index` suffix on `id`).
    """
    global _COMMONCRAWL_CACHE
    if _COMMONCRAWL_CACHE is not None:
        return _COMMONCRAWL_CACHE
    try:
        r = http_request_with_retry(
            "GET",
            "https://index.commoncrawl.org/collinfo.json",
            timeout=timeout,
            retries=1,
            logger=logger,
            source_name="CommonCrawl/collinfo",
        )
        if r and r.status_code == 200:
            data = r.json()
            if isinstance(data, list):
                endpoints: List[str] = []
                for entry in data:
                    if not isinstance(entry, dict):
                        continue
                    cdx_api = (entry.get("cdx-api") or "").strip()
                    idx_id = (entry.get("id") or "").strip()
                    if cdx_api:
                        endpoints.append(cdx_api)
                    elif idx_id:
                        endpoints.append(_normalize_cc_endpoint(idx_id))
                if endpoints:
                    _COMMONCRAWL_CACHE = endpoints[:5]
                    return _COMMONCRAWL_CACHE
    except Exception as exc:
        if logger:
            logger.debug(f"[CommonCrawl] collinfo lookup failed: {exc}")
    # Return fallbacks without permanently caching failures in _COMMONCRAWL_CACHE
    return [_normalize_cc_endpoint(i) for i in COMMONCRAWL_FALLBACK_INDICES]


def _is_connection_refused_msg(text: str) -> bool:
    low = (text or "").lower()
    return (
        "connection refused" in low
        or "errno 111" in low
        or "winerror 10061" in low
        or "econnrefused" in low
    )


def _format_cc_unavailable_hint(err_msg: str) -> str:
    if not _is_connection_refused_msg(err_msg):
        return err_msg
    proxy_vars = [
        k for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")
        if os.environ.get(k, "").strip()
    ]
    if proxy_vars:
        return f"{err_msg} (check active proxy env {', '.join(proxy_vars)} or network access to index.commoncrawl.org)"
    return f"{err_msg} (index.commoncrawl.org refused TCP connection — upstream rate limit, firewall/VPN block, or temporary outage)"


def fetch_commoncrawl_detailed(
    domain: str,
    *,
    indices: Optional[Sequence[str]] = None,
    max_pages: int = 2,
    timeout: float = 25.0,
    retries: int = 2,
    logger: Optional[DiagnosticLogger] = None,
) -> SourceFetchResult:
    """
    Fetch archived URLs from CommonCrawl CDX API endpoints with compact fields,
    pagination, validation, deduplication, and circuit breaking on connection refusal.
    """
    seen: Set[str] = set()
    urls: List[str] = []
    explicit_indices = indices is not None
    idx_list = [_normalize_cc_endpoint(i) for i in indices] if indices is not None else get_commoncrawl_indices(logger=logger)
    successful_queries = 0
    errors: List[str] = []
    consecutive_refusals = 0
    target_healthy_indices = len(idx_list) if explicit_indices else min(2, len(idx_list))

    for idx_pos, endpoint in enumerate(idx_list):
        if successful_queries >= target_healthy_indices and not explicit_indices:
            break
        if consecutive_refusals >= 2:
            break

        for page in range(max(1, max_pages)):
            if idx_pos > 0 or page > 0:
                time.sleep(0.25)
            params: Dict[str, Any] = {
                "url": f"*.{domain}/*",
                "output": "json",
                "fl": "url",
                "limit": "1000",
            }
            if page > 0:
                params["page"] = str(page)
            try:
                r = http_request_with_retry(
                    "GET",
                    endpoint,
                    params=params,
                    timeout=timeout,
                    retries=max(1, int(retries)),
                    logger=logger,
                    source_name="CommonCrawl",
                )
            except Exception as exc:
                msg = f"{endpoint}: {exc}"
                errors.append(msg)
                if _is_connection_refused_msg(str(exc)):
                    consecutive_refusals += 1
                else:
                    consecutive_refusals = 0
                break

            if r is None:
                errors.append(f"{endpoint}: no response")
                break
            consecutive_refusals = 0
            if r.status_code == 404:
                # 404 on CommonCrawl CDX API simply means no records for that domain in this index
                successful_queries += 1
                break
            if r.status_code != 200:
                errors.append(f"{endpoint}: HTTP {r.status_code}")
                break

            successful_queries += 1
            page_hits = 0
            for line in r.text.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    j = json.loads(line)
                except Exception:
                    continue
                orig = j.get("url") or j.get("original")
                if not orig:
                    continue
                norm = normalize_url(orig)
                if not norm:
                    continue
                host = extract_host(norm)
                if not host or not validate_and_normalize_domain(host).is_valid:
                    continue
                page_hits += 1
                if norm not in seen:
                    seen.add(norm)
                    urls.append(norm)
            if page_hits == 0:
                break

    if successful_queries == 0 and errors:
        err_msg = _format_cc_unavailable_hint("; ".join(errors[:2]))
        print(COLORS.Fore.YELLOW + f"    [CommonCrawl] unavailable: {err_msg}")
        return SourceFetchResult(source="CommonCrawl", ok=False, items=urls, error=err_msg)

    if urls:
        print(COLORS.Fore.CYAN + f"    [CommonCrawl] {len(urls)} URLs")
    elif logger:
        logger.detail("    [CommonCrawl] 0 records across queried indices", COLORS.Fore.YELLOW)
    return SourceFetchResult(
        source="CommonCrawl",
        ok=True,
        items=urls,
        metadata={"connection_refused": False, "url_count": len(urls)},
    )


def fetch_commoncrawl(
    domain: str,
    *,
    indices: Optional[Sequence[str]] = None,
    timeout: float = 25.0,
    retries: int = 1,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    return fetch_commoncrawl_detailed(
        domain,
        indices=indices,
        timeout=timeout,
        retries=retries,
        logger=logger,
    ).items


def fetch_otx_full(
    domain: str,
    api_key: Optional[str],
    limit: int = 200,
    *,
    scope_root: Optional[str] = None,
    timeout: float = 20.0,
    retries: int = 2,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """Fetch URLs from AlienVault OTX, prioritizing target-scope URLs before limiting."""
    raw_urls: Set[str] = set()
    headers = {"X-OTX-API-KEY": api_key} if api_key else {}
    target_scope = (scope_root or domain).lower()

    for ep in (
        f"https://otx.alienvault.com/api/v1/indicators/domain/{url_quote(domain)}/url_list",
        f"https://otx.alienvault.com/api/v1/indicators/domain/{url_quote(domain)}/general",
    ):
        try:
            r = http_request_with_retry(
                "GET",
                ep,
                headers=headers,
                timeout=timeout,
                retries=retries,
                logger=logger,
                source_name="OTX",
            )
            if not r or r.status_code != 200:
                continue
            scan_json_for_urls(r.json(), raw_urls)
            time.sleep(0.15)
        except Exception as exc:
            if logger:
                logger.debug(f"[OTX] error on {ep}: {exc}")

    scoped: List[str] = []
    other: List[str] = []
    for u in sorted(raw_urls):
        norm = normalize_url(u)
        if not norm:
            continue
        if is_in_scope(extract_host(norm), target_scope):
            scoped.append(norm)
        else:
            other.append(norm)
    return (scoped + other)[: max(0, limit)]


def fetch_urlscan(
    domain: str,
    api_key: Optional[str],
    limit: int = 200,
    *,
    scope_root: Optional[str] = None,
    timeout: float = 25.0,
    retries: int = 2,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """Fetch URLs from URLScan.io while avoiding urlscan.io internal link pollution."""
    raw_urls: Set[str] = set()
    headers = {"API-Key": api_key} if api_key else {}
    target_scope = (scope_root or domain).lower()
    try:
        r = http_request_with_retry(
            "GET",
            "https://urlscan.io/api/v1/search/",
            headers=headers,
            params={"q": f"domain:{domain}"},
            timeout=timeout,
            retries=retries,
            logger=logger,
            source_name="URLScan",
        )
        if not r:
            return []
        if r.status_code == 401:
            print(COLORS.Fore.YELLOW + "    [urlscan] 401 — set URLSCAN_API_KEY")
            return []
        if r.status_code != 200:
            return []
        data = r.json()
        for item in (data or {}).get("results") or []:
            if not isinstance(item, dict):
                continue
            for u in ((item.get("page") or {}).get("url"), (item.get("task") or {}).get("url")):
                if u:
                    raw_urls.add(u)
    except Exception as exc:
        if logger:
            logger.debug(f"[URLScan] error: {exc}")

    scoped: List[str] = []
    other: List[str] = []
    for u in sorted(raw_urls):
        norm = normalize_url(u)
        if not norm:
            continue
        if is_in_scope(extract_host(norm), target_scope):
            scoped.append(norm)
        else:
            other.append(norm)
    return (scoped + other)[: max(0, limit)]


def fetch_sitemap(
    sitemap_url: str,
    *,
    timeout: float = 12.0,
    max_depth: int = 2,
    _visited: Optional[Set[str]] = None,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """Parse sitemap XML, supporting recursive <sitemapindex> up to max_depth."""
    visited = _visited if _visited is not None else set()
    if sitemap_url in visited or max_depth < 0 or len(visited) >= 25:
        return []
    visited.add(sitemap_url)

    try:
        r = http_request_with_retry(
            "GET",
            sitemap_url,
            timeout=timeout,
            retries=1,
            logger=logger,
            source_name="sitemap",
        )
        if not r or r.status_code != 200:
            return []
        root = ET.fromstring(r.content)
        urls: List[str] = []
        tag_name = root.tag.lower()
        is_index = tag_name.endswith("sitemapindex")
        for child in root.iter():
            if child.tag.lower().endswith("loc") and child.text:
                loc = child.text.strip()
                if not loc:
                    continue
                if is_index and max_depth > 0:
                    urls.extend(
                        fetch_sitemap(
                            loc,
                            timeout=timeout,
                            max_depth=max_depth - 1,
                            _visited=visited,
                            logger=logger,
                        )
                    )
                else:
                    norm = normalize_url(loc)
                    if norm:
                        urls.append(norm)
        return urls
    except Exception:
        return []


def fetch_robots_and_sitemaps(
    hosts: Iterable[str],
    *,
    scope_root: Optional[str] = None,
    timeout: float = 10.0,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """Fetch robots.txt and referenced sitemaps strictly for valid, in-scope hosts."""
    found: List[str] = []
    visited_sitemaps: Set[str] = set()

    for raw_host in hosts:
        host = extract_host(raw_host)
        if not host or not validate_and_normalize_domain(host).is_valid:
            continue
        if scope_root and not is_in_scope(host, scope_root):
            continue

        for scheme in ("https", "http"):
            robots_url = f"{scheme}://{host}/robots.txt"
            try:
                r = http_request_with_retry(
                    "GET",
                    robots_url,
                    timeout=timeout,
                    retries=0,
                    logger=logger,
                    source_name="robots.txt",
                )
                if not r or r.status_code != 200:
                    continue
                for line in r.text.splitlines():
                    clean = line.split("#", 1)[0].strip()
                    if not clean:
                        continue
                    low = clean.lower()
                    if low.startswith("sitemap:"):
                        sm = clean.split(":", 1)[1].strip()
                        if sm and sm not in visited_sitemaps:
                            sm_host = extract_host(sm)
                            if not scope_root or is_in_scope(sm_host, scope_root):
                                found.extend(
                                    fetch_sitemap(
                                        sm,
                                        timeout=timeout,
                                        _visited=visited_sitemaps,
                                        logger=logger,
                                    )
                                )
                    elif low.startswith("disallow:"):
                        path = clean.split(":", 1)[1].strip()
                        if path and "*" not in path:
                            norm = normalize_url(urljoin(f"{scheme}://{host}", path))
                            if norm:
                                found.append(norm)
                found.append(robots_url)
                break
            except Exception:
                continue
    return found


class EndpointAggregator:
    """
    Centralized endpoint collection, normalization, scope classification,
    source attribution, and summary statistics engine.
    """

    def __init__(
        self,
        target_domain: str,
        *,
        company_domains: Optional[Sequence[str]] = None,
        strict_scope: bool = False,
    ):
        self.target_domain = target_domain.lower().rstrip(".")
        self.company_domains: Set[str] = {
            d.lower().rstrip(".") for d in (company_domains or ()) if d
        }
        self.strict_scope = strict_scope
        self.records: Dict[str, EndpointRecord] = {}
        self.out_of_scope: Set[str] = set()
        self.invalid_removed: int = 0
        self.source_counts: Dict[str, int] = defaultdict(int)
        self.source_errors: Dict[str, str] = {}
        self.cc_queried_domains: Dict[str, int] = {}
        self.cc_unavailable_error: str = ""

    def classify_url_scope(self, url: str) -> str:
        host = extract_host(url)
        if not host or not validate_and_normalize_domain(host).is_valid:
            return "invalid"
        if is_in_scope(host, self.target_domain):
            return "in_scope"
        if not self.strict_scope and any(is_in_scope(host, cd) for cd in self.company_domains):
            return "company_candidate"
        return "out_of_scope"

    def add_urls(
        self,
        source_name: str,
        raw_urls: Iterable[str],
        *,
        first_seen_map: Optional[Dict[str, str]] = None,
    ) -> int:
        added_from_source = 0
        for raw in raw_urls:
            norm = normalize_url(str(raw or ""))
            if not norm:
                self.invalid_removed += 1
                continue
            scope_class = self.classify_url_scope(norm)
            if scope_class == "invalid":
                self.invalid_removed += 1
                continue
            if scope_class == "out_of_scope":
                self.out_of_scope.add(norm)
                continue

            added_from_source += 1
            rec = self.records.get(norm)
            if rec is None:
                parsed = urlparse(norm)
                rec = EndpointRecord(
                    url=norm,
                    host=extract_host(norm),
                    path=parsed.path or "/",
                    query_params=sorted(parse_qs(parsed.query or "", keep_blank_values=True).keys()),
                    scope_class=scope_class,
                    is_js=is_javascript_url(norm),
                )
                self.records[norm] = rec
            rec.sources.add(source_name)
            if first_seen_map and norm in first_seen_map:
                ts = first_seen_map[norm]
                if ts and (not rec.first_seen or ts < rec.first_seen):
                    rec.first_seen = ts

        self.source_counts[source_name] += added_from_source
        return added_from_source

    def record_source_result(self, res: SourceFetchResult) -> int:
        first_seen_map = res.metadata.get("first_seen") if isinstance(res.metadata, dict) else None
        count = self.add_urls(res.source, res.items, first_seen_map=first_seen_map)
        if not res.ok and res.error:
            self.source_errors[res.source] = res.error
        return count

    def in_scope_urls(self) -> List[str]:
        return sorted(u for u, r in self.records.items() if r.scope_class == "in_scope")

    def company_candidate_urls(self) -> List[str]:
        return sorted(u for u, r in self.records.items() if r.scope_class == "company_candidate")

    def all_eligible_urls(self) -> List[str]:
        return sorted(self.records.keys())

    def analyze_sensitive(self, min_score: int = 16) -> List[SensitiveFinding]:
        findings: List[SensitiveFinding] = []
        for u in self.all_eligible_urls():
            rec = self.records[u]
            finding = analyze_sensitive_url(
                u,
                sources=rec.sources,
                http_status=rec.http_status,
                min_score=min_score,
            )
            if finding is not None:
                findings.append(finding)
        findings.sort(key=lambda f: (-f.score, f.url))
        return findings

    def build_summary_stats(self, sensitive_findings: Optional[Sequence[SensitiveFinding]] = None) -> Dict[str, int]:
        historical_sources = {"wayback_cdx", "waybackurls", "gau", "urlfinder", "CommonCrawl"}
        all_recs = list(self.records.values())
        live_ok = sum(1 for r in all_recs if r.http_status is not None and 200 <= r.http_status < 400)
        resp_403 = sum(1 for r in all_recs if r.http_status == 403)
        other_errors = sum(
            1 for r in all_recs
            if (r.http_status is not None and r.http_status >= 400 and r.http_status != 403)
            or r.probe_status in ("timeout", "tls_error", "connection_error")
        )
        historical = sum(1 for r in all_recs if r.sources & historical_sources)
        js_count = sum(1 for r in all_recs if r.is_js)
        sens_count = len(sensitive_findings) if sensitive_findings is not None else len(self.analyze_sensitive())

        return {
            "total_urls_discovered": sum(self.source_counts.values()) + len(self.out_of_scope),
            "unique_urls": len(all_recs),
            "in_scope_urls": sum(1 for r in all_recs if r.scope_class == "in_scope"),
            "company_candidate_urls": sum(1 for r in all_recs if r.scope_class == "company_candidate"),
            "historical_urls": historical,
            "live_responsive_urls": live_ok,
            "http_403_responses": resp_403,
            "other_http_error_responses": other_errors,
            "javascript_files": js_count,
            "potentially_sensitive_endpoints": sens_count,
            "invalid_urls_removed": self.invalid_removed,
            "out_of_scope_excluded": len(self.out_of_scope),
        }


def collect_for_subdomain(
    sub: str,
    args,
    otx_key: Optional[str],
    urlscan_key: Optional[str],
    *,
    scope_root: Optional[str] = None,
    is_live_dns: bool = True,
    host_http_status: Optional[int] = None,
    host_probe_status: str = "not_tested",
    aggregator: Optional[EndpointAggregator] = None,
    logger: Optional[DiagnosticLogger] = None,
) -> Tuple[Set[str], List[Tuple[str, str]], Dict[str, int]]:
    """
    Collect URLs for a single subdomain across external tools, Wayback Machine,
    CommonCrawl, OTX, URLScan, and robots/sitemaps.
    Even when a host returns HTTP 403/401/404/429/500/502/503 or network/TLS errors,
    passive & archive sources continue collecting endpoints cleanly.
    """
    collected: Set[str] = set()
    tool_counts: Dict[str, int] = defaultdict(int)
    root = (scope_root or sub).lower()
    timeout = float(getattr(args, "timeout", 12.0) or 12.0)
    retries = int(getattr(args, "retries", 2) or 2)
    cc_indices = [getattr(args, "cc_index")] if getattr(args, "cc_index", "") else None

    # Determine whether active crawling makes sense (skip if DNS unresolved or host failed network/TLS/429/503)
    allow_active_crawl = bool(is_live_dns) and host_probe_status not in ("timeout", "tls_error", "connection_error") and host_http_status not in (429, 502, 503)

    if host_http_status in (401, 403, 404, 429, 500, 502, 503) or host_probe_status in ("timeout", "tls_error", "connection_error"):
        msg = (
            f"HTTP {host_http_status}"
            if host_http_status is not None
            else f"{host_probe_status}"
        )
        print(COLORS.Fore.YELLOW + f"    [!] Host root returned {msg}; continuing passive & archive discovery for {sub}")

    def _record_list(src: str, urls: Sequence[str], first_seen_map: Optional[Dict[str, str]] = None):
        for u in urls:
            norm = normalize_url(u)
            if norm:
                collected.add(norm)
        tool_counts[src] += len(urls)
        if aggregator is not None:
            aggregator.add_urls(src, urls, first_seen_map=first_seen_map)

    if not getattr(args, "no_external_tools", False):
        for fn in (
            lambda: fetch_waybackurls_detailed(sub, logger=logger),
            lambda: fetch_gau_detailed(sub, logger=logger),
            lambda: fetch_urlfinder_detailed(sub, logger=logger),
        ):
            try:
                res = fn()
                if aggregator is not None:
                    aggregator.record_source_result(res)
                _record_list(res.source, res.items)
            except Exception:
                pass

        if allow_active_crawl:
            try:
                hak_res = fetch_hakrawler_detailed(sub, logger=logger)
                if aggregator is not None:
                    aggregator.record_source_result(hak_res)
                _record_list("hakrawler", hak_res.items)
            except Exception:
                pass
            for name, fn in (
                ("gospider", lambda: fetch_gospider(sub, logger=logger)),
                ("katana", lambda: fetch_katana(sub, logger=logger)),
            ):
                try:
                    urls = fn()
                    _record_list(name, urls)
                except Exception:
                    pass

    # Passive archive APIs (always attempted regardless of live HTTP errors / 403)
    for name, fn in (
        ("OTX", lambda: fetch_otx_full(sub, otx_key, getattr(args, "otx_limit", 200), scope_root=root, timeout=max(timeout, 15.0), retries=retries, logger=logger)),
        ("URLScan", lambda: fetch_urlscan(sub, urlscan_key, getattr(args, "urlscan_limit", 200), scope_root=root, timeout=max(timeout, 15.0), retries=retries, logger=logger)),
    ):
        try:
            _record_list(name, fn())
        except Exception:
            pass

    if not getattr(args, "no_wayback", False):
        try:
            wb_res = fetch_wayback_cdx_detailed(sub, timeout=max(timeout, 20.0), retries=retries, logger=logger)
            if aggregator is not None:
                aggregator.record_source_result(wb_res)
            fs = wb_res.metadata.get("first_seen") if isinstance(wb_res.metadata, dict) else None
            _record_list("wayback_cdx", wb_res.items, first_seen_map=fs)
        except Exception:
            pass

    if not getattr(args, "no_commoncrawl", False):
        skip_cc = False
        if aggregator is not None:
            if aggregator.cc_unavailable_error:
                skip_cc = True
            elif sub != root and is_in_scope(sub, root) and root in aggregator.cc_queried_domains and aggregator.cc_queried_domains[root] < 1000:
                # Wildcard query *.<root>/* already returned the full non-truncated CommonCrawl set
                skip_cc = True

        if not skip_cc:
            try:
                cc_res = fetch_commoncrawl_detailed(
                    sub,
                    indices=cc_indices,
                    timeout=max(timeout, 20.0),
                    retries=max(1, retries),
                    logger=logger,
                )
                if aggregator is not None:
                    aggregator.record_source_result(cc_res)
                    if cc_res.ok:
                        aggregator.cc_queried_domains[sub] = len(cc_res.items)
                    elif _is_connection_refused_msg(cc_res.error):
                        aggregator.cc_unavailable_error = cc_res.error
                _record_list("CommonCrawl", cc_res.items)
            except Exception:
                pass

    if not getattr(args, "no_robots", False) and allow_active_crawl:
        try:
            candidate_hosts = {extract_host(u) for u in collected if u and is_in_scope(extract_host(u), root)}
            candidate_hosts.add(sub)
            rb = fetch_robots_and_sitemaps(candidate_hosts, scope_root=root, timeout=min(timeout, 10.0), logger=logger)
            _record_list("robots_sitemaps", rb)
        except Exception:
            pass

    collected.discard("")
    sensitive: List[Tuple[str, str]] = []
    for u in sorted(collected):
        ok, why = looks_sensitive(u)
        if ok:
            sensitive.append((u, why))
    return collected, sensitive, dict(tool_counts)


def _classify_transport_error(exc: Exception) -> str:
    msg = f"{type(exc).__name__}: {exc}".lower()
    if "timeout" in msg or "timed out" in msg:
        return "timeout"
    if "ssl" in msg or "tls" in msg or "certificate" in msg:
        return "tls_error"
    return "connection_error"


async def _alive_single_detailed(url: str, client, sem: asyncio.Semaphore, timeout: float) -> Tuple[str, Optional[int], str, str]:
    async with sem:
        try:
            r = None
            last_err: Optional[Exception] = None
            try:
                r = await client.head(url, follow_redirects=True, timeout=timeout)
            except Exception as exc:
                last_err = exc
                r = None
            if (r is None or r.status_code in (405, 501)) and HEAD_RETRY_TO_GET:
                try:
                    r = await client.get(url, follow_redirects=True, timeout=timeout)
                except Exception as exc:
                    last_err = exc
                    r = None
            if r is not None:
                return url, r.status_code, "tested", ""
            err_kind = _classify_transport_error(last_err) if last_err else "connection_error"
            return url, None, err_kind, str(last_err or "")
        except Exception as exc:
            return url, None, _classify_transport_error(exc), str(exc)


async def gather_alive_detailed(urls: Sequence[str], concurrency: int, timeout: float) -> List[Tuple[str, Optional[int], str, str]]:
    import httpx

    sem = asyncio.Semaphore(max(1, concurrency))
    limits = httpx.Limits(max_keepalive_connections=max(1, concurrency), max_connections=max(2, concurrency * 2))
    out: List[Tuple[str, Optional[int], str, str]] = []
    async with httpx.AsyncClient(verify=False, limits=limits) as client:
        tasks = [_alive_single_detailed(u, client, sem, timeout) for u in urls]
        for fut in asyncio.as_completed(tasks):
            try:
                out.append(await fut)
            except Exception:
                continue
    return out


async def gather_alive(urls: Sequence[str], concurrency: int, timeout: float) -> List[Tuple[str, Optional[int]]]:
    rows = await gather_alive_detailed(urls, concurrency, timeout)
    return [(u, code) for u, code, _, _ in rows]


async def check_domain_light_detailed(domain: str, client, sem: asyncio.Semaphore, timeout: float) -> Tuple[str, Optional[int], str, str]:
    async with sem:
        last_kind = "connection_error"
        last_err = ""
        for scheme in ("https://", "http://"):
            url = f"{scheme}{domain}/"
            try:
                r = None
                try:
                    r = await client.head(url, follow_redirects=True, timeout=timeout)
                except Exception as exc:
                    last_kind = _classify_transport_error(exc)
                    last_err = str(exc)
                    r = None
                if (r is None or r.status_code in (405, 501)) and HEAD_RETRY_TO_GET:
                    try:
                        r = await client.get(url, follow_redirects=True, timeout=timeout)
                    except Exception as exc:
                        last_kind = _classify_transport_error(exc)
                        last_err = str(exc)
                        r = None
                if r is not None:
                    return domain, r.status_code, "tested", ""
            except Exception as exc:
                last_kind = _classify_transport_error(exc)
                last_err = str(exc)
                continue
        return domain, None, last_kind, last_err


async def gather_domains_detailed(domains: Sequence[str], concurrency: int, timeout: float) -> List[Tuple[str, Optional[int], str, str]]:
    import httpx

    sem = asyncio.Semaphore(max(1, concurrency))
    limits = httpx.Limits(max_keepalive_connections=max(1, concurrency), max_connections=max(2, concurrency * 2))
    results: List[Tuple[str, Optional[int], str, str]] = []
    async with httpx.AsyncClient(verify=False, limits=limits) as client:
        tasks = [check_domain_light_detailed(d, client, sem, timeout) for d in domains]
        for fut in asyncio.as_completed(tasks):
            try:
                results.append(await fut)
            except Exception:
                continue
    return results


async def gather_domains(domains: Sequence[str], concurrency: int, timeout: float) -> List[Tuple[str, Optional[int]]]:
    rows = await gather_domains_detailed(domains, concurrency, timeout)
    return [(d, code) for d, code, _, _ in rows]


def probe_sensitive_urls(
    to_probe: Sequence[Tuple[str, str]],
    *,
    threads: int = 10,
    timeout: float = 8.0,
    quiet: bool = False,
) -> Dict[str, Optional[int]]:
    """Probe sensitive endpoint URLs concurrently without downloading full body contents."""
    import httpx

    if not to_probe:
        return {}

    max_workers = min(10, max(2, threads))
    probed: Dict[str, Optional[int]] = {}
    lock = threading.Lock()
    done = [0]
    total = len(to_probe)
    thread_local = threading.local()
    clients: List[httpx.Client] = []
    clients_lock = threading.Lock()

    def _get_client() -> httpx.Client:
        c = getattr(thread_local, "client", None)
        if c is None:
            c = httpx.Client(verify=False, timeout=timeout, follow_redirects=True)
            thread_local.client = c
            with clients_lock:
                clients.append(c)
        return c

    def _probe_one(u: str) -> Optional[int]:
        client = _get_client()
        try:
            r = None
            try:
                r = client.head(u)
            except Exception:
                r = None
            if r is None or r.status_code in (405, 501):
                try:
                    # Stream headers only so sensitive file contents are never downloaded or exposed
                    with client.stream("GET", u) as resp:
                        return resp.status_code
                except Exception:
                    r = None
            return r.status_code if r is not None else None
        except Exception:
            return None

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
            fmap = {pool.submit(_probe_one, u): u for u, _ in to_probe}
            for fut in concurrent.futures.as_completed(fmap):
                u = fmap[fut]
                try:
                    probed[u] = fut.result()
                except Exception:
                    probed[u] = None
                with lock:
                    done[0] += 1
                    if not quiet:
                        print(f"\r    [{done[0]}/{total}]", end="", flush=True)
            if not quiet:
                print("")
    finally:
        for c in clients:
            try:
                c.close()
            except Exception:
                pass
    return probed
