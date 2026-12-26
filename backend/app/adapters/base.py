"""Base adapter abstractions, safe subprocess runner, and argument guardrails."""

from __future__ import annotations

import asyncio
import json
import os
import re
import shlex
import subprocess
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from app.core.task_engine import TaskContext, terminate_process_tree


@dataclass
class ToolInfo:
    name: str
    display_name: str
    mandatory: bool
    installed: bool
    executable_path: Optional[str] = None
    version: Optional[str] = None
    latest_known_version: str = ""
    update_available: bool = False
    compatible: bool = True
    compatibility_note: str = ""
    install_instructions: Dict[str, str] = field(default_factory=dict)


@dataclass
class ExecutionResult:
    command: List[str]
    command_str: str
    working_directory: str
    tool_version: str
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool = False
    cancelled_by_user: bool = False


FORBIDDEN_GENERIC_CUSTOM_FLAGS = {
    "--dump", "--dump-all", "--os-shell", "--os-pwn", "--sql-shell", "--brute",
    "--ddos", "--dos", "-oS", "--exploit", "--eval",
}


def sanitize_extra_cli_args(raw_or_tokens: str | List[str] | None) -> List[str]:
    """Validate optional user-supplied CLI tokens, blocking shell injection and destructive flags."""
    if not raw_or_tokens:
        return []
    if isinstance(raw_or_tokens, str):
        clean = raw_or_tokens.strip()
        if not clean:
            return []
        if any(ch in clean for ch in (";", "&", "|", "`", "$", "\n", "\r", ">", "<")):
            raise UnsafeArgumentError("Shell metacharacters (`;`, `&`, `|`, `` ` ``, `$`, `<`, `>`) are forbidden in optional arguments.")
        try:
            tokens = shlex.split(clean)
        except ValueError as exc:
            raise UnsafeArgumentError(f"Malformed custom command flags: {exc}") from exc
    else:
        tokens = [str(t).strip() for t in raw_or_tokens if str(t).strip()]
    out: List[str] = []
    for tok in tokens:
        if any(ch in tok for ch in (";", "&", "|", "`", "$", "\n", "\r", ">", "<")):
            raise UnsafeArgumentError(f"Disallowed shell character in custom argument: {tok}")
        low = tok.lower().split("=")[0]
        if low in FORBIDDEN_GENERIC_CUSTOM_FLAGS:
            raise UnsafeArgumentError(f"Disallowed destructive/exploit flag rejected: {tok}")
        out.append(tok)
    return out


class UnsafeArgumentError(ValueError):
    """Raised when forbidden offensive/evasive/arbitrary flags are passed to an adapter."""


def format_command_display(args: List[str]) -> str:
    if os.name == "nt":
        return subprocess.list2cmdline(args)
    return shlex.join(args)


_NMAP_TASKPROG_RE = re.compile(r'<taskprogress[^>]*\btask="([^"]+)"[^>]*\bpercent="([\d.]+)"', re.IGNORECASE)
_NMAP_OPEN_PORT_RE = re.compile(r'<state\s+state="open"', re.IGNORECASE)


async def run_managed_subprocess(
    ctx: Optional[TaskContext],
    args: List[str],
    *,
    cwd: str,
    timeout_sec: Optional[float] = None,
    tool_version: str = "",
    env: Optional[Dict[str, str]] = None,
    redact_values: Optional[List[str]] = None,
) -> ExecutionResult:
    """
    Execute a validated argument list without shell=True, stream output & real telemetry
    (Nuclei `-sj` RPS/progress/matched, Nmap `<taskprogress>` & open ports, Katana URL count)
    to task logs/Redis, and support cooperative per-process cancellation with zero orphan PIDs.
    When `timeout_sec` is None or <= 0, the process runs without a premature timeout until
    it finishes or the user cancels it.
    """
    cmd_str = format_command_display(args)
    if redact_values:
        from app.core.security import redact_secrets
        cmd_str = redact_secrets(cmd_str, redact_values)
    exe_low = os.path.basename(args[0]).lower() if args else ""
    is_nuclei = "nuclei" in exe_low
    is_nmap = "nmap" in exe_low
    is_katana = "katana" in exe_low
    if ctx:
        ctx.update(executed_command=cmd_str, working_directory=cwd, tool_version=tool_version, status="running")
        ctx.log(f"Executing: {cmd_str}")

    proc = await asyncio.create_subprocess_exec(
        *args,
        cwd=cwd,
        env=env,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    if ctx:
        ctx.register_process(proc)

    stdout_chunks: List[str] = []
    stderr_chunks: List[str] = []
    live_counts = {"ports": 0, "urls": 0, "findings": 0, "last_stat_log": 0.0}

    def _parse_telemetry_line(text: str, is_err: bool) -> bool:
        if not ctx or not text:
            return False
        if is_nuclei and text.startswith("{") and '"rps"' in text and '"percent"' in text:
            try:
                st = json.loads(text)
                rps = float(st.get("rps") or 0)
                pct = float(st.get("percent") or 0)
                matched = int(st.get("matched") or 0)
                reqs = int(st.get("requests") or 0)
                total = int(st.get("total") or 0)
                live_counts["findings"] = max(live_counts["findings"], matched)
                ctx.update(
                    current_rate=round(rps, 2),
                    progress=round(min(max(pct, 0.0), 100.0), 1),
                    progress_indeterminate=0,
                    live_findings_hint=live_counts["findings"],
                )
                now = time.monotonic()
                if now - live_counts["last_stat_log"] >= 15.0 or pct >= 100.0:
                    live_counts["last_stat_log"] = now
                    ctx.log(f"[STATS] Nuclei: {pct:.0f}% | {reqs}/{total} reqs | {rps:.0f} req/s | matched={matched}")
                return True
            except Exception:
                return False
        if is_nmap:
            mp = _NMAP_TASKPROG_RE.search(text)
            if mp:
                try:
                    t_name, pct_s = mp.group(1), float(mp.group(2))
                    ctx.update(progress=round(min(max(pct_s, 0.0), 100.0), 1), progress_indeterminate=0)
                    now = time.monotonic()
                    if now - live_counts["last_stat_log"] >= 15.0:
                        live_counts["last_stat_log"] = now
                        ctx.log(f"[STATS] Nmap ({t_name}): {pct_s:.1f}%")
                except Exception:
                    pass
                return True
            if not is_err and _NMAP_OPEN_PORT_RE.search(text):
                live_counts["ports"] += 1
                ctx.update(live_ports_hint=live_counts["ports"])
        if is_katana and not is_err and text.startswith("{") and '"request"' in text:
            live_counts["urls"] += 1
            if live_counts["urls"] == 1 or live_counts["urls"] % 5 == 0:
                ctx.update(live_urls_hint=live_counts["urls"])
        return False

    async def _read_stream(stream: Optional[asyncio.StreamReader], sink: List[str], level: str) -> None:
        if stream is None:
            return
        from app.core.output_filter import is_noise_output_line, strip_ansi_and_ctrl
        is_err = level == "WARN"
        while True:
            line = await stream.readline()
            if not line:
                break
            raw_text = line.decode("utf-8", errors="replace").rstrip("\r\n")
            if redact_values:
                from app.core.security import redact_secrets
                raw_text = redact_secrets(raw_text, redact_values)
            segments = raw_text.split("\r") if "\r" in raw_text else [raw_text]
            for seg in segments:
                text = strip_ansi_and_ctrl(seg, strip_cr=True).rstrip()
                if not text and "\r" in raw_text:
                    continue
                if ctx and text and _parse_telemetry_line(text, is_err):
                    if not (is_nuclei and is_err):
                        sink.append(text)
                    continue
                if text and is_noise_output_line(text):
                    continue
                sink.append(text)
                if ctx and text:
                    if not (is_nmap and text.lstrip().startswith("<")):
                        ctx.log(text, level=level)

    timed_out = False
    cancelled_by_user = False

    async def _watch_step_cancel() -> None:
        nonlocal cancelled_by_user
        if ctx is None:
            return
        check_fn = getattr(ctx, "is_step_cancelled", None)
        if not callable(check_fn):
            return
        while proc.returncode is None:
            if check_fn():
                cancelled_by_user = True
                await terminate_process_tree(proc)
                ctx.log(f"Process '{exe_low}' cancelled by user request; continuing remaining stages.", level="WARN")
                return
            await asyncio.sleep(0.5)

    read_task = asyncio.gather(
        _read_stream(proc.stdout, stdout_chunks, "INFO"),
        _read_stream(proc.stderr, stderr_chunks, "WARN"),
    )
    cancel_task = asyncio.create_task(_watch_step_cancel())
    try:
        runner = asyncio.gather(read_task, proc.wait())
        if timeout_sec is not None and timeout_sec > 0:
            await asyncio.wait_for(runner, timeout=timeout_sec)
        else:
            await runner
    except asyncio.TimeoutError:
        timed_out = True
        await terminate_process_tree(proc)
        if ctx:
            ctx.log(f"Subprocess timed out after {timeout_sec}s; process tree terminated.", level="ERROR")
    except asyncio.CancelledError:
        await terminate_process_tree(proc)
        raise
    finally:
        if not cancel_task.done():
            cancel_task.cancel()
        try:
            await cancel_task
        except (asyncio.CancelledError, Exception):
            pass
        if ctx:
            ctx.unregister_process(proc)

    if not cancelled_by_user and ctx is not None:
        check_fn = getattr(ctx, "is_step_cancelled", None)
        if callable(check_fn) and check_fn():
            cancelled_by_user = True

    exit_code = -15 if cancelled_by_user else (proc.returncode if proc.returncode is not None else -1)
    return ExecutionResult(
        command=args,
        command_str=cmd_str,
        working_directory=cwd,
        tool_version=tool_version,
        exit_code=exit_code,
        stdout="\n".join(stdout_chunks),
        stderr="\n".join(stderr_chunks),
        timed_out=timed_out,
        cancelled_by_user=cancelled_by_user,
    )


_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_ASCII_BANNER_LINE_RE = re.compile(r"^[_\s/\\|╚╔╗╝═╠╣╦╩╬#*~.=<>-]+$")
_ASCII_ART_WORD_RE = re.compile(r"_{4,}")
_ARGPARSE_USAGE_CONT_RE = re.compile(r"^\[-[A-Za-z0-9]")


def extract_clean_version(raw: str) -> str:
    """Extract the most informative single version line from multi-line / ASCII-banner CLI output."""
    cleaned = _ANSI_ESCAPE_RE.sub("", raw or "").strip()
    if not cleaned:
        return ""
    lines = [ln.strip() for ln in cleaned.splitlines() if ln.strip()]
    usable = [
        ln
        for ln in lines
        if not _ASCII_BANNER_LINE_RE.match(ln)
        and not _ASCII_ART_WORD_RE.search(ln)
        and not _ARGPARSE_USAGE_CONT_RE.match(ln)
        and not ln.lower().startswith(("usage:", "try '", "for more information", "options:"))
        and not re.search(r"\[(?:warning|error|critical)\]", ln, re.IGNORECASE)
        and len(ln) >= 2
    ]
    if not usable:
        usable = [
            ln
            for ln in lines
            if not _ASCII_BANNER_LINE_RE.match(ln)
            and not _ASCII_ART_WORD_RE.search(ln)
            and len(ln) >= 2
        ]
    for ln in usable:
        if re.search(
            r"(?:current\s+version|engine\s+version|version\s*:?\s*v?|gobuster\s+version|testssl\s+version|nmap\s+version|whatweb\s+version|nikto\s+\d|hydra\s+v|medusa\s+v|net-snmp\s+version|ghauri\s+\d)",
            ln,
            re.IGNORECASE,
        ):
            return ln[:120]
    for ln in usable:
        if re.search(r"(?<!\d)v?\d+\.\d+(?:\.\d+)?", ln):
            return ln[:120]
    return (usable[0] if usable else lines[0])[:120]


async def probe_version(executable: str, args: List[str] | None = None, *, timeout_sec: float = 12.0) -> Optional[str]:
    """Safely capture tool version output with bounded timeout."""
    cmd = [executable] + (args or ["--version"])
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout_sec)
        out_txt = (out or b"").decode("utf-8", errors="replace").strip()
        err_txt = (err or b"").decode("utf-8", errors="replace").strip()
        combined = f"{out_txt}\n{err_txt}".strip()
        ver = extract_clean_version(combined)
        return ver if ver else None
    except Exception:
        return None
