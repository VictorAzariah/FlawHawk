"""
ProjectDiscovery Katana Web & JavaScript Crawler Adapter + Scope-Locked Python Crawler Fallback:
- Extracts URLs, query parameters, forms, JavaScript endpoints, OpenAPI/Swagger, robots.txt, sitemap.xml, and ws:// endpoints
- Strictly locks crawl boundaries (`-fs fqdn`) so external third-party domains are never crawled
"""

from __future__ import annotations

import json
import platform
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
from urllib.parse import parse_qs, urljoin, urlparse

import httpx

from app.adapters.base import ExecutionResult, probe_version, run_managed_subprocess
from app.config import find_executable
from app.core.rate_limiter import HostRateGovernor
from app.core.task_engine import TaskContext

_LINK_RE = re.compile(r"""(?:href|src|action)\s*=\s*['"]([^'"\s>#]+)['"]""", re.IGNORECASE)
_JS_ROUTE_RE = re.compile(r"""['"](/(?:api|v\d+|graphql|auth|admin|swagger|openapi)[a-zA-Z0-9_./{}-]*)['"]""")
_WS_RE = re.compile(r"""(wss?://[a-zA-Z0-9._:-]+(?:/[^\s'"`<>]*)?)""", re.IGNORECASE)
_FORM_RE = re.compile(r"""<form[^>]*action\s*=\s*['"]([^'"]*)['"]""", re.IGNORECASE)


def find_katana(custom_path: Optional[str] = None) -> Optional[str]:
    extras = [Path(custom_path)] if custom_path else []
    extras.extend([
        Path.home() / "go" / "bin" / ("katana.exe" if platform.system() == "Windows" else "katana"),
        Path("/usr/bin/katana"),
        Path("/usr/local/bin/katana"),
    ])
    return find_executable(["katana", "katana.exe"], extras)


def build_safe_katana_command(
    katana_bin: str,
    target_url: str,
    *,
    depth: int = 2,
    rate_limit_rps: float = 2.0,
    concurrency: int = 2,
    js_crawl: bool = True,
    proxy_url: str = "",
    extra_args: Optional[List[str]] = None,
) -> List[str]:
    safe_depth = max(1, min(int(depth), 4))
    safe_rps = max(1, min(int(round(rate_limit_rps)), 15))
    safe_conc = max(1, min(int(concurrency), 5))

    args = [
        katana_bin,
        "-u",
        target_url,
        "-d",
        str(safe_depth),
        "-rl",
        str(safe_rps),
        "-c",
        str(safe_conc),
        "-fs",
        "fqdn",
        "-timeout",
        "10",
        "-jsonl",
        "-silent",
        "-nc",
    ]
    if js_crawl:
        args.append("-jc")
    if proxy_url:
        args.extend(["-proxy", proxy_url])
    if extra_args:
        from app.adapters.base import sanitize_extra_cli_args
        args.extend(sanitize_extra_cli_args(extra_args))
    return args


def _normalized_origin(parsed) -> str:
    scheme = (parsed.scheme or "http").lower()
    host = (parsed.hostname or "").lower()
    default_port = 443 if scheme in ("https", "wss") else 80
    port = parsed.port or default_port
    return f"{host}:{port}"


def parse_katana_jsonl(raw_output: str, target_host: str, target_origin: str = "") -> Dict[str, Any]:
    endpoints: List[Dict[str, Any]] = []
    api_specs: List[str] = []
    js_files: List[str] = []
    params: Set[str] = set()
    websockets: Set[str] = set()
    seen_urls: Set[str] = set()

    for line in raw_output.splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        req = obj.get("request") or {}
        resp = obj.get("response") or {}
        url = str(req.get("endpoint") or obj.get("endpoint") or "").strip()
        if not url:
            continue
        parsed = urlparse(url)
        in_scope = (_normalized_origin(parsed) == target_origin) if target_origin else (
            not parsed.hostname or parsed.hostname.lower() == target_host.lower()
        )
        if parsed.scheme in ("ws", "wss"):
            if in_scope:
                websockets.add(url)
            continue
        if not in_scope:
            continue
        if url in seen_urls:
            continue
        seen_urls.add(url)
        qparams = list(parse_qs(parsed.query).keys())
        params.update(qparams)
        low_path = parsed.path.lower()
        if low_path.endswith(".js"):
            js_files.append(url)
        if any(tok in low_path for tok in ("swagger", "openapi", "api-docs", "v2/api-docs", "v3/api-docs")):
            api_specs.append(url)
        endpoints.append({
            "url": url,
            "method": str(req.get("method", "GET")).upper(),
            "status_code": resp.get("status_code"),
            "source": str(req.get("tag", obj.get("tag", "katana"))),
            "params": qparams,
        })

    return {
        "endpoints": endpoints,
        "parameters": sorted(params),
        "js_files": sorted(set(js_files)),
        "api_specs": sorted(set(api_specs)),
        "websockets": sorted(websockets),
    }


async def run_builtin_scope_crawler(
    ctx: Optional[TaskContext],
    rate_governor: HostRateGovernor,
    base_url: str,
    *,
    depth: int = 2,
    max_pages: int = 30,
    proxy_url: str = "",
) -> Dict[str, Any]:
    """Conservative built-in HTTP/JS endpoint crawler strictly confined to target origin (host + port)."""
    root_parsed = urlparse(base_url)
    target_host = (root_parsed.hostname or "").lower()
    target_origin = _normalized_origin(root_parsed)
    queue: List[tuple[str, int]] = [
        (base_url.rstrip("/") + "/", 0),
        (urljoin(base_url.rstrip("/") + "/", "robots.txt"), 1),
        (urljoin(base_url.rstrip("/") + "/", "sitemap.xml"), 1),
    ]
    visited: Set[str] = set()
    endpoints: List[Dict[str, Any]] = []
    params: Set[str] = set()
    js_files: List[str] = []
    api_specs: List[str] = []
    forms: List[Dict[str, str]] = []
    websockets: Set[str] = set()

    client_kw: Dict[str, Any] = {"verify": False, "follow_redirects": False, "timeout": 8.0}
    if proxy_url:
        client_kw["proxy"] = proxy_url

    async with httpx.AsyncClient(**client_kw) as client:
        while queue and len(visited) < max_pages:
            if ctx:
                await ctx.checkpoint()
            cur_url, cur_depth = queue.pop(0)
            if cur_url in visited:
                continue
            p_cur = urlparse(cur_url)
            if _normalized_origin(p_cur) != target_origin:
                continue
            visited.add(cur_url)
            try:
                async with rate_governor.throttle(target_host, per_host_rps=3.0):
                    resp = await client.get(cur_url)
            except httpx.HTTPError:
                continue

            qparams = list(parse_qs(p_cur.query).keys())
            params.update(qparams)
            if resp.status_code < 500 and resp.status_code != 404:
                endpoints.append({
                    "url": cur_url,
                    "method": "GET",
                    "status_code": resp.status_code,
                    "source": "builtin_crawler",
                    "params": qparams,
                })

            body = resp.text[:250_000]
            low = p_cur.path.lower()
            if any(tok in low for tok in ("swagger", "openapi", "api-docs")) and resp.status_code == 200:
                api_specs.append(cur_url)

            for ws in _WS_RE.findall(body):
                wsp = urlparse(ws)
                if _normalized_origin(wsp) == target_origin:
                    websockets.add(ws)

            for frm in _FORM_RE.findall(body):
                abs_act = urljoin(cur_url, frm or p_cur.path)
                if _normalized_origin(urlparse(abs_act)) == target_origin:
                    forms.append({"page": cur_url, "action": abs_act})

            if cur_depth < depth:
                for link in _LINK_RE.findall(body) + _JS_ROUTE_RE.findall(body):
                    abs_url = urljoin(cur_url, link)
                    ap = urlparse(abs_url)
                    if ap.scheme in ("http", "https") and _normalized_origin(ap) == target_origin:
                        if abs_url.lower().endswith(".js") and abs_url not in js_files:
                            js_files.append(abs_url)
                        if abs_url not in visited and len(queue) < max_pages * 2:
                            queue.append((abs_url, cur_depth + 1))

    return {
        "tool_used": "builtin_crawler",
        "endpoints": endpoints,
        "parameters": sorted(params),
        "js_files": sorted(set(js_files)),
        "api_specs": sorted(set(api_specs)),
        "forms": forms,
        "websockets": sorted(websockets),
    }


class KatanaAdapter:
    """Adapter for ProjectDiscovery Katana with built-in scope-locked crawler fallback."""

    def __init__(self, custom_path: Optional[str] = None) -> None:
        self.binary = find_katana(custom_path)

    def is_available(self) -> bool:
        return self.binary is not None

    async def get_version(self) -> str:
        if not self.binary:
            return "not_installed"
        return (await probe_version(self.binary, ["-version"])) or "unknown"

    async def crawl(
        self,
        ctx: Optional[TaskContext],
        rate_governor: HostRateGovernor,
        target_url: str,
        *,
        depth: int = 2,
        rate_limit_rps: float = 2.0,
        proxy_url: str = "",
        timeout_sec: Optional[float] = None,
        extra_args: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        parsed_root = urlparse(target_url)
        target_host = (parsed_root.hostname or "").lower()
        target_origin = _normalized_origin(parsed_root)
        if self.binary:
            ver = await self.get_version()
            args = build_safe_katana_command(
                self.binary, target_url, depth=depth, rate_limit_rps=rate_limit_rps, proxy_url=proxy_url, extra_args=extra_args
            )
            import tempfile
            with tempfile.TemporaryDirectory(prefix="flawhawk_katana_") as tmpdir:
                res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=timeout_sec, tool_version=ver)
            if res.exit_code == 0 and res.stdout.strip():
                parsed = parse_katana_jsonl(res.stdout, target_host, target_origin=target_origin)
                return {"tool_used": "katana", "execution": res, **parsed}

        fallback = await run_builtin_scope_crawler(ctx, rate_governor, target_url, depth=depth, proxy_url=proxy_url)
        fallback["execution"] = None
        return fallback
