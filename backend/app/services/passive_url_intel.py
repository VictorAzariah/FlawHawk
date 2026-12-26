"""
Passive Public-Website Endpoint Discovery (`urlscan.io` & Wayback Machine CDX)
plus bounded, rate-limited, strictly in-scope HTTP liveness checking.
Never queries external archive APIs for loopback, RFC1918 private IPs, or `.local`/`.internal` hosts.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
from typing import Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urlparse

import httpx

_PRIVATE_SUFFIXES = (".local", ".internal", ".localhost", ".lan", ".home", ".test", ".invalid", ".example")
_SKIP_EXT_RE = re.compile(
    r"\.(?:jpg|jpeg|png|gif|webp|svg|ico|woff|woff2|ttf|eot|otf|mp4|webm|mp3|wav|avi|css|map)(?:\?|$)",
    re.IGNORECASE,
)


def is_public_domain(host: str) -> bool:
    """Return True only for routable public DNS hostnames (excludes IPs, localhost, and private suffixes)."""
    h = (host or "").strip().lower().rstrip(".")
    if not h or "." not in h:
        return False
    if h == "localhost" or h.endswith(_PRIVATE_SUFFIXES):
        return False
    try:
        ipaddress.ip_address(h)
        return False
    except ValueError:
        pass
    if not re.match(r"^[a-z0-9.-]+$", h):
        return False
    return True


_NOISY_FUZZ_RE = re.compile(r"(.{6,20}?)\1{3,}|union\s+all\s+select|createelement\(|onfocus=|eval\(atob", re.IGNORECASE)


def _is_noisy_archive_url(url: str) -> bool:
    if len(url) > 220:
        return True
    if _NOISY_FUZZ_RE.search(url):
        return True
    return False


def _endpoint_dedup_key(url: str) -> str:
    try:
        p = urlparse(url)
        host = (p.hostname or "").lower()
        params = ",".join(sorted({k.lower() for k, _ in parse_qsl(p.query, keep_blank_values=True)}))
        return f"{p.scheme.lower()}://{host}{p.path.lower()}?{params}"
    except Exception:
        return url.lower()
def _belongs_to_domain(url: str, domain: str) -> bool:
    try:
        parsed = urlparse(url)
        if parsed.scheme.lower() not in ("http", "https"):
            return False
        h = (parsed.hostname or "").lower().rstrip(".")
        d = domain.lower().rstrip(".")
        return h == d or h.endswith(f".{d}")
    except Exception:
        return False


async def fetch_urlscan_endpoints(domain: str, *, limit: int = 150, timeout_sec: float = 15.0) -> List[str]:
    """Query public urlscan.io Search API passively for URLs observed under `domain`."""
    if not is_public_domain(domain):
        return []
    out: List[str] = []
    seen: set[str] = set()
    try:
        async with httpx.AsyncClient(timeout=timeout_sec, follow_redirects=False) as client:
            resp = await client.get(
                "https://urlscan.io/api/v1/search/",
                params={"q": f"domain:{domain}", "size": min(max(limit, 10), 100)},
                headers={"User-Agent": "FlawHawk-Security-Assessment/2.2"},
            )
            if resp.status_code != 200:
                return []
            data = resp.json()
            for item in (data.get("results") or []):
                page_url = str(((item or {}).get("page") or {}).get("url") or "").strip()
                task_url = str(((item or {}).get("task") or {}).get("url") or "").strip()
                for cand in (page_url, task_url):
                    dk = _endpoint_dedup_key(cand)
                    if cand and dk not in seen and _belongs_to_domain(cand, domain) and not _SKIP_EXT_RE.search(cand) and not _is_noisy_archive_url(cand):
                        seen.add(dk)
                        out.append(cand)
                        if len(out) >= limit:
                            return out
    except Exception:
        return out
    return out


async def fetch_wayback_cdx_endpoints(domain: str, *, limit: int = 400, timeout_sec: float = 20.0) -> List[str]:
    """Query Wayback Machine CDX API passively for deduplicated archived URLs under `domain`."""
    if not is_public_domain(domain):
        return []
    out: List[str] = []
    seen: set[str] = set()
    try:
        async with httpx.AsyncClient(timeout=timeout_sec, follow_redirects=False) as client:
            resp = await client.get(
                "https://web.archive.org/cdx/search/cdx",
                params={
                    "url": f"{domain}/*",
                    "output": "json",
                    "fl": "original",
                    "collapse": "urlkey",
                    "filter": "!statuscode:404",
                    "limit": min(max(limit, 20), 1000),
                },
                headers={"User-Agent": "FlawHawk-Security-Assessment/2.2"},
            )
            if resp.status_code != 200:
                return []
            rows = resp.json()
            if not isinstance(rows, list):
                return []
            for idx, row in enumerate(rows):
                if idx == 0 and row == ["original"]:
                    continue
                if not isinstance(row, list) or not row:
                    continue
                cand = str(row[0] or "").strip()
                dk = _endpoint_dedup_key(cand)
                if cand and dk not in seen and _belongs_to_domain(cand, domain) and not _SKIP_EXT_RE.search(cand) and not _is_noisy_archive_url(cand):
                    seen.add(dk)
                    out.append(cand)
                    if len(out) >= limit:
                        return out
    except Exception:
        return out
    return out


async def check_urls_liveness(
    urls: List[str],
    *,
    scope_engine: object,
    project_id: str,
    max_check: int = 120,
    concurrency: int = 4,
    timeout_sec: float = 5.0,
    proxy_url: str = "",
) -> Dict[str, Optional[int]]:
    """
    Probe discovered URLs with bounded concurrency using HEAD (fallback GET on 405/501)
    to mark working vs unreachable endpoints without following cross-domain redirects.
    """
    uniq_urls = [u for u in dict.fromkeys(urls) if u.startswith(("http://", "https://"))][:max_check]
    results: Dict[str, Optional[int]] = {}
    if not uniq_urls:
        return results

    sem = asyncio.Semaphore(max(1, min(concurrency, 8)))
    client_kwargs: Dict[str, object] = {"timeout": timeout_sec, "follow_redirects": False, "verify": False}
    if proxy_url:
        client_kwargs["proxy"] = proxy_url

    async with httpx.AsyncClient(**client_kwargs) as client:  # type: ignore[arg-type]
        async def _probe(u: str) -> Tuple[str, Optional[int]]:
            chk = scope_engine.check_target(project_id, u, "web_assessment")  # type: ignore[attr-defined]
            if not chk.allowed:
                return u, None
            async with sem:
                try:
                    resp = await client.head(u)
                    if resp.status_code in (405, 501):
                        resp = await client.get(u)
                    return u, int(resp.status_code)
                except Exception:
                    return u, None

        for u, code in await asyncio.gather(*(_probe(x) for x in uniq_urls)):
            results[u] = code
    return results
