"""
Kiterunner (`kr`) API Route Discovery Adapter + Rate-Governed Built-In Route Scanner Fallback.
Strictly bounded by scope, conservative concurrency, and zero automatic credential brute-forcing.
"""

from __future__ import annotations

import json
import platform
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

import httpx

from app.adapters.base import ExecutionResult, UnsafeArgumentError, probe_version, run_managed_subprocess
from app.config import DEFAULT_KITERUNNER_ROUTES, KITERUNNER_WORDLISTS_DIR, PATHPLUNDERER_WORDLISTS_DIR, find_executable
from app.core.rate_limiter import HostRateGovernor
from app.core.task_engine import TaskContext

FORBIDDEN_KR_FLAGS = {"--fail-status-codes=none", "--max-connection-per-host=100", "--brute"}

BUILTIN_COMMON_API_ROUTES = [
    ("GET", "/openapi.json"),
    ("GET", "/swagger.json"),
    ("GET", "/swagger/v1/swagger.json"),
    ("GET", "/v3/api-docs"),
    ("GET", "/api-docs"),
    ("GET", "/graphql"),
    ("GET", "/api/health"),
    ("GET", "/api/v1/health"),
    ("GET", "/api/v1/users"),
    ("GET", "/api/v1/status"),
    ("GET", "/api/v2/users"),
    ("GET", "/api/version"),
    ("GET", "/actuator/health"),
    ("GET", "/actuator/env"),
    ("GET", "/metrics"),
]


@dataclass
class DiscoveredApiEndpoint:
    method: str
    url: str
    path: str
    status_code: int
    content_length: int
    content_type: str = ""
    source_tool: str = "kiterunner"


def find_kiterunner(custom_path: Optional[str] = None) -> Optional[str]:
    extras = [Path(custom_path)] if custom_path else []
    extras.extend([
        Path("/usr/local/bin/kr"),
        Path("/usr/bin/kr"),
        Path("/usr/bin/kiterunner"),
        Path.home() / "go" / "bin" / ("kr.exe" if platform.system() == "Windows" else "kr"),
    ])
    return find_executable(["kr", "kiterunner", "kr.exe"], extras)


def resolve_kiterunner_wordlist(name_or_path: Optional[str] = None, *, prefer_kite: bool = False) -> str:
    """Resolve Kiterunner wordlist paths, safely extracting bundled `.kite.tar.gz` archives on demand."""
    raw = (name_or_path or "").strip()
    if raw:
        cand = Path(raw)
        if cand.is_file():
            if cand.name.endswith(".kite.tar.gz"):
                return _extract_kite_archive(cand)
            return str(cand)
        bundled = KITERUNNER_WORDLISTS_DIR / raw
        if bundled.is_file():
            if bundled.name.endswith(".kite.tar.gz"):
                return _extract_kite_archive(bundled)
            return str(bundled)
        # Support requesting `routes-large.kite` / `routes-small.kite` by name when only `.tar.gz` is committed
        for arch_name in (f"{raw}.tar.gz", f"{raw}.kite.tar.gz"):
            arch = KITERUNNER_WORDLISTS_DIR / arch_name
            if arch.is_file():
                return _extract_kite_archive(arch)
        pp_wl = PATHPLUNDERER_WORDLISTS_DIR / raw
        if pp_wl.is_file():
            return str(pp_wl)
        return raw

    if prefer_kite:
        for cand in (
            DEFAULT_KITERUNNER_ROUTES,
            KITERUNNER_WORDLISTS_DIR / "routes-small.kite",
            KITERUNNER_WORDLISTS_DIR / "routes-small.kite.tar.gz",
            KITERUNNER_WORDLISTS_DIR / "routes-large.kite",
            KITERUNNER_WORDLISTS_DIR / "routes-large.kite.tar.gz",
        ):
            if cand.is_file():
                return _extract_kite_archive(cand) if cand.name.endswith(".tar.gz") else str(cand)
    cand = PATHPLUNDERER_WORDLISTS_DIR / "api-endpoints.txt"
    if cand.is_file():
        return str(cand)
    common = PATHPLUNDERER_WORDLISTS_DIR / "common.txt"
    return str(common) if common.is_file() else ""


def _extract_kite_archive(archive_path: Path) -> str:
    """Safely extract a single `.kite` file from a bundled Assetnote `.kite.tar.gz` archive."""
    target_name = archive_path.name.removesuffix(".tar.gz")
    dest_path = archive_path.parent / target_name
    if dest_path.is_file() and dest_path.stat().st_size > 0:
        return str(dest_path)
    with tarfile.open(archive_path, "r:gz") as tf:
        members = [m for m in tf.getmembers() if m.isfile() and Path(m.name).name == target_name and ".." not in Path(m.name).parts]
        if not members:
            raise FileNotFoundError(f"Expected '{target_name}' not found inside {archive_path.name}")
        member = members[0]
        src = tf.extractfile(member)
        if src is None:
            raise RuntimeError(f"Could not read '{target_name}' from {archive_path.name}")
        tmp_path = dest_path.with_suffix(".kite.tmp")
        with open(tmp_path, "wb") as out:
            while True:
                chunk = src.read(1024 * 1024)
                if not chunk:
                    break
                out.write(chunk)
        tmp_path.replace(dest_path)
    return str(dest_path)


def default_api_wordlist(*, prefer_kite: bool = False) -> str:
    return resolve_kiterunner_wordlist(prefer_kite=prefer_kite)


def build_safe_kiterunner_command(
    kr_bin: str,
    target_url: str,
    wordlist_path: str,
    *,
    max_conn_per_host: int = 2,
    max_parallel_hosts: int = 1,
    timeout_sec: int = 8,
    extra_args: Optional[List[str]] = None,
) -> List[str]:
    safe_conn = max(1, min(int(max_conn_per_host), 5))
    safe_par = max(1, min(int(max_parallel_hosts), 2))
    args = [
        kr_bin,
        "scan",
        target_url,
        "-w",
        wordlist_path,
        "-x",
        str(safe_conn),
        "-j",
        str(safe_par),
        "--timeout",
        f"{max(3, min(int(timeout_sec), 25))}s",
        "--fail-status-codes",
        "404",
        "-o",
        "json",
    ]
    for tok in extra_args or []:
        t = tok.strip()
        if not t:
            continue
        if t.lower() in FORBIDDEN_KR_FLAGS or any(c in t for c in (";", "&", "|", "`", "$", "\n", "\r")):
            raise UnsafeArgumentError(f"Disallowed Kiterunner argument rejected: {t}")
        args.append(t)
    return args


def parse_kiterunner_json(raw_output: str, base_url: str) -> List[DiscoveredApiEndpoint]:
    results: List[DiscoveredApiEndpoint] = []
    seen: set[tuple[str, str]] = set()
    for line in (raw_output or "").splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith("{"):
            try:
                obj = json.loads(s)
            except json.JSONDecodeError:
                continue
            method = str(obj.get("method") or "GET").upper()
            target = str(obj.get("target") or obj.get("url") or "")
            path = str(obj.get("path") or urlparse(target).path or "/")
            full_url = target if target.startswith(("http://", "https://")) else urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
            sc = int(obj.get("status") or obj.get("status_code") or 0)
            length = int(obj.get("length") or obj.get("bytes") or 0)
            if sc and (method, full_url) not in seen:
                seen.add((method, full_url))
                results.append(
                    DiscoveredApiEndpoint(
                        method=method,
                        url=full_url,
                        path=path,
                        status_code=sc,
                        content_length=length,
                        content_type=str(obj.get("content-type") or ""),
                        source_tool="kiterunner",
                    )
                )
    return results


class KiterunnerAdapter:
    """Rate-limited API route discovery via Kiterunner with built-in API wordlist fallback."""

    def __init__(self, custom_path: Optional[str] = None) -> None:
        self.binary = find_kiterunner(custom_path)

    def is_available(self) -> bool:
        return self.binary is not None

    async def get_version(self) -> str:
        if not self.binary:
            return "not_installed"
        return (await probe_version(self.binary, ["version"])) or "unknown"

    async def discover_routes(
        self,
        ctx: Optional[TaskContext],
        rate_governor: HostRateGovernor,
        base_url: str,
        *,
        custom_wordlist: Optional[str] = None,
        rate_limit_rps: float = 2.0,
        timeout_sec: float = 120.0,
        proxy_url: str = "",
        extra_args: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        wl = resolve_kiterunner_wordlist(custom_wordlist, prefer_kite=bool(self.binary))
        if self.binary and wl and Path(wl).is_file():
            ver = await self.get_version()
            args = build_safe_kiterunner_command(self.binary, base_url, wl, extra_args=extra_args)
            with tempfile.TemporaryDirectory(prefix="flawhawk_kr_") as tmpdir:
                res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=timeout_sec, tool_version=ver)
            if res.exit_code == 0 and res.stdout.strip():
                eps = parse_kiterunner_json(res.stdout, base_url)
                if eps:
                    return {
                        "tool_used": "kiterunner",
                        "command": res.command_str,
                        "tool_version": ver,
                        "fallback_used": False,
                        "endpoints": eps,
                        "raw_output": res.stdout[:4000],
                    }
            if ctx:
                ctx.log(f"Kiterunner returned exit={res.exit_code}; falling back to FlawHawk safe API route discovery.", level="WARN")

        # Built-in rate-governed API endpoint discovery fallback (always use text list if .kite binary file was targeted)
        text_wl = wl if (wl and not wl.lower().endswith(".kite") and Path(wl).is_file()) else default_api_wordlist(prefer_kite=False)
        parsed = urlparse(base_url)
        host = parsed.hostname or base_url
        root = base_url.rstrip("/") + "/"
        routes: List[tuple[str, str]] = list(BUILTIN_COMMON_API_ROUTES)
        if text_wl and Path(text_wl).is_file():
            for ln in Path(text_wl).read_text(encoding="utf-8", errors="ignore").splitlines():
                w = ln.strip().lstrip("/")
                if w and not w.startswith("#"):
                    routes.append(("GET", "/" + w))
                if len(routes) >= 120:
                    break

        discovered: List[DiscoveredApiEndpoint] = []
        seen: set[tuple[str, str]] = set()
        kw: Dict[str, Any] = {"verify": False, "follow_redirects": False, "timeout": 6.0}
        if proxy_url:
            kw["proxy"] = proxy_url

        async with httpx.AsyncClient(**kw) as client:
            for method, rel in routes:
                if ctx:
                    await ctx.checkpoint()
                target_u = urljoin(root, rel.lstrip("/"))
                if (method, target_u) in seen:
                    continue
                seen.add((method, target_u))
                try:
                    async with rate_governor.throttle(host, per_host_rps=rate_limit_rps):
                        r = await client.request(method, target_u)
                    if r.status_code in (200, 201, 204, 301, 302, 401, 403, 405):
                        discovered.append(
                            DiscoveredApiEndpoint(
                                method=method,
                                url=target_u,
                                path=rel,
                                status_code=r.status_code,
                                content_length=len(r.content),
                                content_type=r.headers.get("content-type", ""),
                                source_tool="flawhawk_api_prober",
                            )
                        )
                except httpx.HTTPError:
                    continue

        return {
            "tool_used": "flawhawk_api_prober",
            "command": f"internal:api_route_probe({base_url}, routes={len(seen)})",
            "tool_version": "2.0.0",
            "fallback_used": bool(self.binary),
            "endpoints": discovered,
            "raw_output": f"Probed {len(seen)} API paths; identified {len(discovered)} responsive routes.",
        }
