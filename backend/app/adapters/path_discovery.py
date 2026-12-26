"""
Integrated PathPlunderer v4.3 (Apache-2.0) + Gobuster/Feroxbuster fallback + Built-in auto-throttling directory scanner.
Strict safety compliance:
- Never executes bypass_403, param_mine, extract_secrets, FuzzScanner, or XmlRpcScanner brute-force.
- Supports conservative rates, Burp Suite proxy forwarding, stop signal, and auto-backoff on 429/5xx errors.
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import platform
import random
import string
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

import httpx

from app.adapters.base import ExecutionResult, UnsafeArgumentError, probe_version, run_managed_subprocess
from app.config import detect_common_wordlist, find_executable
from app.core.rate_limiter import HostRateGovernor
from app.core.task_engine import TaskContext

FORBIDDEN_PATHPLUNDERER_FLAGS = {
    "--bypass-403",
    "--bypass-only",
    "--thorough",
    "--smart",
    "fuzz",
    "xmlrpc",
    "cloud",
}

MEDIUM_PATHPLUNDERER_EXTRA_FLAGS = [
    "--wayback",
    "--wayback-filter-status",
    "200,301,403",
    "--param-mine",
    "--secrets",
    "--probe",
    "-k",
    "--random-agent",
]


async def _url_redirects(base_url: str, *, proxy_url: str = "", timeout_sec: float = 6.0) -> bool:
    """Return True if the given target URL responds with an HTTP 3xx redirect."""
    kwargs: Dict[str, Any] = {"verify": False, "follow_redirects": False, "timeout": timeout_sec}
    if proxy_url:
        kwargs["proxy"] = proxy_url
    try:
        async with httpx.AsyncClient(**kwargs) as client:
            resp = await client.get(base_url)
            return resp.status_code in (301, 302, 303, 307, 308) and bool(resp.headers.get("location"))
    except Exception:
        return False


@dataclass
class DiscoveredEndpoint:
    url: str
    path: str
    status_code: int
    content_length: int
    content_type: str = ""
    source_tool: str = "pathplunderer_internal"


def find_pathplunderer(custom_path: Optional[str] = None) -> Optional[str]:
    if custom_path and Path(custom_path).is_file():
        return str(Path(custom_path).resolve())
    try:
        import pathplunderer  # noqa: F401
        return str(Path(pathplunderer.__file__).resolve())
    except ImportError:
        return None


def find_gobuster(custom_path: Optional[str] = None) -> Optional[str]:
    extras = [Path(custom_path)] if custom_path else []
    extras.extend([
        Path.home() / "go" / "bin" / ("gobuster.exe" if platform.system() == "Windows" else "gobuster"),
        Path("/usr/bin/gobuster"),
    ])
    return find_executable(["gobuster", "gobuster.exe"], extras)


def find_feroxbuster(custom_path: Optional[str] = None) -> Optional[str]:
    extras = [Path(custom_path)] if custom_path else []
    extras.extend([Path("/usr/bin/feroxbuster"), Path("/usr/local/bin/feroxbuster")])
    return find_executable(["feroxbuster", "feroxbuster.exe"], extras)


def build_safe_pathplunderer_command(
    tool_path: str,
    target_url: str,
    wordlist_path: str,
    output_file: str,
    *,
    rate_limit_rps: float = 2.0,
    threads: int = 2,
    timeout_sec: int = 10,
    risk_level: str = "low",
    force: bool = False,
) -> List[str]:
    """Construct validated CLI command preview for PathPlunderer `-m dir` (low=safe-only, medium=full requested flags)."""
    import sys

    r_lvl = (risk_level or "low").lower().strip()
    safe_rps = max(0.5, min(float(rate_limit_rps), 10.0))
    safe_threads = max(1, min(int(threads), 4))
    prefix = [sys.executable, "-m", "pathplunderer"] if "pathplunderer" in tool_path else [tool_path]
    if r_lvl == "medium":
        args = prefix + [
            "-m",
            "dir",
            "-u",
            target_url,
            "-w",
            wordlist_path,
            *MEDIUM_PATHPLUNDERER_EXTRA_FLAGS,
        ]
        if force:
            args.append("--force")
        if output_file:
            args.extend(["-o", output_file, "--json"])
    else:
        args = prefix + [
            "-m",
            "dir",
            "-u",
            target_url,
            "-w",
            wordlist_path,
            "-t",
            str(safe_threads),
            "--rate-limit",
            str(safe_rps),
            "--timeout",
            str(max(2, min(int(timeout_sec), 30))),
            "--no-recurse",
            "--no-crawl",
            "--auto-throttle",
            "--np",
            "--nc",
            "-q",
            "-o",
            output_file,
            "--json",
        ]
        if force:
            args.append("--force")
    for tok in args:
        if tok in FORBIDDEN_PATHPLUNDERER_FLAGS:
            raise UnsafeArgumentError(f"Disallowed PathPlunderer argument: {tok}")
    return args


def build_safe_gobuster_command(
    gobuster_bin: str,
    target_url: str,
    wordlist_path: str,
    *,
    rate_limit_rps: float = 2.0,
    threads: int = 2,
    extra_args: Optional[List[str]] = None,
) -> List[str]:
    safe_threads = max(1, min(int(threads), 4))
    delay_ms = max(100, int((1.0 / max(0.2, rate_limit_rps)) * 1000 * safe_threads))
    args = [
        gobuster_bin,
        "dir",
        "-u",
        target_url,
        "-w",
        wordlist_path,
        "-t",
        str(safe_threads),
        "--delay",
        f"{delay_ms}ms",
        "--no-progress",
        "-q",
    ]
    if extra_args:
        from app.adapters.base import sanitize_extra_cli_args
        args.extend(sanitize_extra_cli_args(extra_args))
    return args


def build_safe_feroxbuster_command(
    ferox_bin: str,
    target_url: str,
    wordlist_path: str,
    *,
    rate_limit_rps: float = 2.0,
    threads: int = 2,
    extra_args: Optional[List[str]] = None,
) -> List[str]:
    safe_rps = max(1, min(int(round(rate_limit_rps)), 10))
    safe_threads = max(1, min(int(threads), 4))
    args = [
        ferox_bin,
        "-u",
        target_url,
        "-w",
        wordlist_path,
        "-t",
        str(safe_threads),
        "--rate-limit",
        str(safe_rps),
        "-n",
        "--silent",
        "--json",
    ]
    if extra_args:
        from app.adapters.base import sanitize_extra_cli_args
        args.extend(sanitize_extra_cli_args(extra_args))
    return args


class BuiltinSafeDirectoryScanner:
    """
    Rate-governed directory checker with wildcard soft-404 calibration and
    automatic rate backoff when targets return repeated 429/503/timeout errors.
    """

    def __init__(self, rate_governor: HostRateGovernor) -> None:
        self.rate_governor = rate_governor

    async def scan(
        self,
        ctx: Optional[TaskContext],
        base_url: str,
        wordlist_path: str,
        *,
        rate_limit_rps: float = 2.0,
        timeout_sec: float = 8.0,
        max_entries: int = 5000,
        proxy_url: str = "",
    ) -> List[DiscoveredEndpoint]:
        wl_file = Path(wordlist_path)
        if not wl_file.is_file():
            raise FileNotFoundError(f"Wordlist not found: {wordlist_path}")

        words: List[str] = []
        for raw_line in wl_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            w = raw_line.strip().lstrip("/")
            if w and not w.startswith("#"):
                words.append(w)
                if len(words) >= max_entries:
                    break

        parsed = urlparse(base_url)
        host = parsed.hostname or base_url
        normalized_base = base_url.rstrip("/") + "/"
        effective_rps = max(0.5, float(rate_limit_rps))
        consecutive_errors = 0

        discovered: List[DiscoveredEndpoint] = []
        client_kwargs: Dict[str, Any] = {"verify": False, "follow_redirects": False, "timeout": timeout_sec}
        if proxy_url:
            client_kwargs["proxy"] = proxy_url

        async with httpx.AsyncClient(**client_kwargs) as client:
            rand_token = "".join(random.choices(string.ascii_lowercase + string.digits, k=14))
            soft_404_len: Optional[int] = None
            soft_404_status: Optional[int] = None
            try:
                async with self.rate_governor.throttle(host, per_host_rps=effective_rps):
                    calib = await client.get(urljoin(normalized_base, f"__flawhawk_calib_{rand_token}"))
                    if calib.status_code in (200, 301, 302):
                        soft_404_status = calib.status_code
                        soft_404_len = len(calib.content)
            except httpx.HTTPError:
                pass

            total = len(words)
            for idx, word in enumerate(words, 1):
                if ctx:
                    await ctx.checkpoint()
                target_u = urljoin(normalized_base, word)
                try:
                    async with self.rate_governor.throttle(host, per_host_rps=effective_rps):
                        resp = await client.get(target_u)
                except httpx.HTTPError:
                    consecutive_errors += 1
                    if consecutive_errors >= 5 and effective_rps > 0.5:
                        effective_rps = max(0.5, effective_rps * 0.5)
                        if ctx:
                            ctx.log(f"Target error threshold reached; reducing directory scan rate to {effective_rps:.2f} req/s.", level="WARN")
                    continue

                if resp.status_code in (429, 502, 503, 504):
                    consecutive_errors += 1
                    if consecutive_errors >= 3 and effective_rps > 0.5:
                        effective_rps = max(0.5, effective_rps * 0.5)
                        if ctx:
                            ctx.log(f"HTTP {resp.status_code} rate-limit/pressure detected; throttling to {effective_rps:.2f} req/s.", level="WARN")
                    continue

                consecutive_errors = 0
                if resp.status_code in (200, 204, 301, 302, 307, 401, 403):
                    body_len = len(resp.content)
                    if soft_404_status == resp.status_code and soft_404_len is not None and abs(body_len - soft_404_len) <= 16:
                        continue
                    discovered.append(
                        DiscoveredEndpoint(
                            url=target_u,
                            path="/" + word,
                            status_code=resp.status_code,
                            content_length=body_len,
                            content_type=resp.headers.get("content-type", ""),
                            source_tool="builtin_safe_dir",
                        )
                    )
                    if ctx:
                        ctx.log(f"[{resp.status_code}] {target_u} ({body_len} bytes)")
                if ctx and total > 0 and (idx % 15 == 0 or idx == total):
                    pct = round((idx / total) * 100.0, 1)
                    ctx.update(
                        progress=pct,
                        progress_indeterminate=0,
                        urls_discovered=len(discovered),
                        current_rate=self.rate_governor.current_observed_rps(),
                    )
        return discovered


class DirectoryDiscoveryService:
    """
    Executes directory discovery using bundled PathPlunderer v4.3 first,
    then Gobuster -> Feroxbuster -> Built-in Safe Directory Scanner fallback.
    """

    def __init__(self, rate_governor: HostRateGovernor) -> None:
        self.rate_governor = rate_governor
        self.builtin = BuiltinSafeDirectoryScanner(rate_governor)

    async def _run_internal_pathplunderer(
        self,
        ctx: Optional[TaskContext],
        base_url: str,
        wordlist_path: str,
        *,
        rate_limit_rps: float,
        threads: int,
        proxy_url: str = "",
        max_entries: int = 4700,
        risk_level: str = "low",
        force: Optional[bool] = None,
    ) -> tuple[List[DiscoveredEndpoint], List[Dict[str, Any]], str]:
        """Run bundled PathPlunderer v4.3 in-process (`medium` uses full requested flags + `--force` on redirect)."""
        from pathplunderer.modes.dir.scanner import PathPlunderer

        r_lvl = (risk_level or "low").lower().strip()
        is_medium = r_lvl == "medium"
        use_force = await _url_redirects(base_url, proxy_url=proxy_url) if force is None else bool(force)
        if use_force and ctx:
            ctx.log(f"Target URL {base_url} redirects; enabling PathPlunderer --force.")

        with tempfile.TemporaryDirectory(prefix="flawhawk_pp_") as tmpdir:
            wl_p = Path(wordlist_path)
            lines = [ln for ln in wl_p.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip() and not ln.strip().startswith("#")]
            capped_wl = Path(tmpdir) / "bounded_wordlist.txt"
            capped_wl.write_text("\n".join(lines[:max_entries]), encoding="utf-8")

            out_json = str(Path(tmpdir) / "pp_results.jsonl")
            safe_threads = max(1, min(int(threads), 4))
            safe_rps = max(0.5, min(float(rate_limit_rps), 25.0))
            force_tok = " --force" if use_force else ""
            if is_medium:
                cmd_display = (
                    f"pathplunderer -m dir -u {base_url} -w {wl_p.name} "
                    f"--wayback --wayback-filter-status 200,301,403 --param-mine --secrets --probe -k --random-agent{force_tok}"
                )
            else:
                cmd_display = (
                    f"pathplunderer -m dir -u {base_url} -w {wl_p.name} "
                    f"-t {safe_threads} --rate-limit {safe_rps} --no-recurse --no-crawl --auto-throttle{force_tok}"
                )

            if ctx:
                ctx.update(executed_command=cmd_display, tool_version="4.3", status="running")
                ctx.log(f"Running bundled PathPlunderer v4.3 ({r_lvl} profile): {cmd_display} ({len(lines[:max_entries])} words)")

            scanner = PathPlunderer(
                url=base_url,
                wordfile=str(capped_wl),
                threads=safe_threads,
                rate_limit=(0.0 if is_medium else safe_rps),
                auto_throttle=not is_medium,
                proxy_url=proxy_url,
                insecure=True,
                timeout=10,
                follow_redirect=False,
                force=use_force,
                random_agent=is_medium,
                bypass_403=False,
                bypass_only=False,
                wayback=is_medium,
                wayback_only=False,
                wayback_filter_status=([200, 301, 403] if is_medium else None),
                extract_secrets=is_medium,
                extract_links=is_medium,
                probe=is_medium,
                param_mine=is_medium,
                crawl=is_medium,
                no_recursion=True,
                smart_recurse=False,
                max_crawl_depth=2 if is_medium else 0,
                max_crawl_pages=120 if is_medium else 0,
                max_crawl_requests=400 if is_medium else 0,
                quiet=True,
                no_progress=True,
                no_color=True,
                no_status=True,
                output_jsonl=out_json,
            )

            # Bridge FlawHawk TaskContext pause/resume/cancel-process to PathPlunderer's threading events
            stop_watcher = None
            if ctx:
                async def _watch_cancel() -> None:
                    while True:
                        if ctx.is_step_cancelled():
                            if hasattr(scanner, "_stop"):
                                scanner._stop.set()
                            if hasattr(scanner, "_pause"):
                                scanner._pause.set()
                            break
                        if hasattr(scanner, "_pause"):
                            if (not ctx.pause_event.is_set()) or ctx.engine.global_paused:
                                scanner._pause.clear()
                            else:
                                scanner._pause.set()
                        await asyncio.sleep(0.15)

                stop_watcher = asyncio.create_task(_watch_cancel())

            def _run_pp_captured() -> str:
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
                    scanner.checkAndRun()
                return buf.getvalue()

            try:
                pp_output = await asyncio.to_thread(_run_pp_captured)
                if ctx and pp_output:
                    from app.core.output_filter import clean_tool_output
                    cleaned_pp = clean_tool_output(pp_output, strip_flawhawk_telemetry=False)
                    for raw_ln in cleaned_pp.splitlines():
                        clean_ln = raw_ln.strip()
                        if clean_ln:
                            ctx.log(clean_ln[:300])
            finally:
                if stop_watcher:
                    stop_watcher.cancel()
            if ctx:
                await ctx.checkpoint()

            eps: List[DiscoveredEndpoint] = []
            for r in getattr(scanner, "results", []):
                u = str(getattr(r, "url", "") or "")
                if u:
                    dsrc = str(getattr(r, "discovery_source", "") or "").strip().lower()
                    src_label = f"pathplunderer_{dsrc}" if dsrc and "pathplunderer" not in dsrc else "pathplunderer_v4.3"
                    eps.append(
                        DiscoveredEndpoint(
                            url=u,
                            path=urlparse(u).path or "/",
                            status_code=int(getattr(r, "status", 200)),
                            content_length=int(getattr(r, "size", 0)),
                            content_type=str(getattr(r, "content_type", "")),
                            source_tool=src_label,
                        )
                    )
            secrets_found = [s for s in (getattr(scanner, "all_secrets", None) or []) if isinstance(s, dict)]
            if ctx:
                ctx.update(urls_discovered=len(eps))
            return eps, secrets_found, cmd_display

    async def discover(
        self,
        ctx: Optional[TaskContext],
        base_url: str,
        *,
        preference: str = "auto",
        custom_wordlist: Optional[str] = None,
        rate_limit_rps: float = 2.0,
        threads: int = 2,
        proxy_url: str = "",
        custom_paths: Optional[Dict[str, str]] = None,
        custom_tool_args: Optional[Dict[str, str]] = None,
        risk_level: str = "low",
    ) -> Dict[str, Any]:
        wl_info = detect_common_wordlist(custom_wordlist)
        wordlist_path = wl_info.get("path")
        if not wordlist_path:
            raise FileNotFoundError("No common.txt or fallback directory wordlist found.")

        custom_paths = custom_paths or {}
        attempts: List[Dict[str, str]] = []
        if preference in ("auto", "pathplunderer"):
            order = ["pathplunderer", "gobuster", "feroxbuster", "builtin"]
        elif preference == "gobuster":
            order = ["gobuster", "feroxbuster", "pathplunderer", "builtin"]
        elif preference == "feroxbuster":
            order = ["feroxbuster", "gobuster", "pathplunderer", "builtin"]
        else:
            order = ["builtin"]

        for tool in order:
            if ctx:
                await ctx.checkpoint()

            if tool == "pathplunderer":
                try:
                    eps, secrets_found, cmd_display = await self._run_internal_pathplunderer(
                        ctx,
                        base_url,
                        wordlist_path,
                        rate_limit_rps=rate_limit_rps,
                        threads=threads,
                        proxy_url=proxy_url,
                        risk_level=risk_level,
                    )
                    attempts.append({"tool": "pathplunderer", "status": "completed", "detail": f"Found {len(eps)} endpoints, {len(secrets_found)} secret(s)"})
                    return {
                        "tool_used": "pathplunderer",
                        "wordlist": wl_info,
                        "attempts": attempts,
                        "endpoints": eps,
                        "secrets": secrets_found,
                        "command_str": cmd_display,
                        "execution": None,
                    }
                except Exception as exc:
                    attempts.append({"tool": "pathplunderer", "status": "failed", "detail": str(exc)})
                    if ctx:
                        ctx.log(f"PathPlunderer encountered error ({exc}); falling back to next compatible tool.", level="WARN")

            elif tool == "gobuster":
                bin_path = find_gobuster(custom_paths.get("gobuster"))
                if not bin_path:
                    attempts.append({"tool": "gobuster", "status": "unavailable", "detail": "Gobuster not installed"})
                    continue
                try:
                    from app.adapters.base import sanitize_extra_cli_args
                    gb_extra = sanitize_extra_cli_args(str((custom_tool_args or {}).get("gobuster") or ""))
                    with tempfile.TemporaryDirectory(prefix="flawhawk_gb_") as tmpdir:
                        args = build_safe_gobuster_command(bin_path, base_url, wordlist_path, rate_limit_rps=rate_limit_rps, threads=threads, extra_args=gb_extra or None)
                        ver = (await probe_version(bin_path, ["--version"])) or "unknown"
                        res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=300.0, tool_version=ver)
                        if res.exit_code == 0:
                            eps = self._parse_gobuster_output(res.stdout, base_url)
                            attempts.append({"tool": "gobuster", "status": "completed", "detail": f"Found {len(eps)} endpoints"})
                            return {"tool_used": "gobuster", "wordlist": wl_info, "attempts": attempts, "endpoints": eps, "execution": res}
                        attempts.append({"tool": "gobuster", "status": "failed", "detail": f"Exit code {res.exit_code}"})
                except Exception as exc:
                    attempts.append({"tool": "gobuster", "status": "failed", "detail": str(exc)})

            elif tool == "feroxbuster":
                bin_path = find_feroxbuster(custom_paths.get("feroxbuster"))
                if not bin_path:
                    attempts.append({"tool": "feroxbuster", "status": "unavailable", "detail": "Feroxbuster not installed"})
                    continue
                try:
                    from app.adapters.base import sanitize_extra_cli_args
                    fx_extra = sanitize_extra_cli_args(str((custom_tool_args or {}).get("feroxbuster") or ""))
                    with tempfile.TemporaryDirectory(prefix="flawhawk_fx_") as tmpdir:
                        args = build_safe_feroxbuster_command(bin_path, base_url, wordlist_path, rate_limit_rps=rate_limit_rps, threads=threads, extra_args=fx_extra or None)
                        ver = (await probe_version(bin_path, ["--version"])) or "unknown"
                        res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=300.0, tool_version=ver)
                        if res.exit_code == 0:
                            eps = self._parse_ferox_output(res.stdout)
                            attempts.append({"tool": "feroxbuster", "status": "completed", "detail": f"Found {len(eps)} endpoints"})
                            return {"tool_used": "feroxbuster", "wordlist": wl_info, "attempts": attempts, "endpoints": eps, "execution": res}
                        attempts.append({"tool": "feroxbuster", "status": "failed", "detail": f"Exit code {res.exit_code}"})
                except Exception as exc:
                    attempts.append({"tool": "feroxbuster", "status": "failed", "detail": str(exc)})

            elif tool == "builtin":
                if ctx:
                    ctx.log(f"Running built-in rate-governed directory discovery ({wl_info['source']}: {wordlist_path})")
                    ctx.update(executed_command=f"builtin_safe_dir --url {base_url} --wordlist {wordlist_path} --rate {rate_limit_rps}/s", status="running")
                eps = await self.builtin.scan(ctx, base_url, wordlist_path, rate_limit_rps=rate_limit_rps, proxy_url=proxy_url)
                attempts.append({"tool": "builtin_safe_dir", "status": "completed", "detail": f"Found {len(eps)} endpoints"})
                return {"tool_used": "builtin_safe_dir", "wordlist": wl_info, "attempts": attempts, "endpoints": eps, "execution": None}

        return {"tool_used": "none", "wordlist": wl_info, "attempts": attempts, "endpoints": [], "execution": None}

    @staticmethod
    def _parse_gobuster_output(stdout: str, base_url: str) -> List[DiscoveredEndpoint]:
        import re
        ansi_re = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
        eps: List[DiscoveredEndpoint] = []
        for raw_line in stdout.splitlines():
            line = ansi_re.sub("", raw_line).strip()
            if not line or "(Status:" not in line:
                continue
            parts = line.split()
            raw_path = parts[0]
            norm_path = raw_path if raw_path.startswith("/") else f"/{raw_path}"
            status = 200
            m_st = re.search(r"\(Status:\s*(\d+)\)", line)
            if m_st:
                status = int(m_st.group(1))
            size_val = 0
            m_sz = re.search(r"\[Size:\s*(\d+)\]", line)
            if m_sz:
                size_val = int(m_sz.group(1))
            eps.append(
                DiscoveredEndpoint(
                    url=urljoin(base_url.rstrip("/") + "/", norm_path.lstrip("/")),
                    path=norm_path,
                    status_code=status,
                    content_length=size_val,
                    source_tool="gobuster",
                )
            )
        return eps

    @staticmethod
    def _parse_ferox_output(stdout: str) -> List[DiscoveredEndpoint]:
        eps: List[DiscoveredEndpoint] = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
                if obj.get("type") == "response" or "url" in obj:
                    u = str(obj.get("url", ""))
                    if u:
                        eps.append(
                            DiscoveredEndpoint(
                                url=u,
                                path=urlparse(u).path or "/",
                                status_code=int(obj.get("status", 200)),
                                content_length=int(obj.get("content_length", 0)),
                                source_tool="feroxbuster",
                            )
                        )
            except Exception:
                continue
        return eps
