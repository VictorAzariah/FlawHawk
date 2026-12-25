"""Base adapter abstractions, safe subprocess runner, and argument guardrails."""

from __future__ import annotations

import asyncio
import os
import re
import shlex
import subprocess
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


async def run_managed_subprocess(
    ctx: Optional[TaskContext],
    args: List[str],
    *,
    cwd: str,
    timeout_sec: float = 300.0,
    tool_version: str = "",
    env: Optional[Dict[str, str]] = None,
    redact_values: Optional[List[str]] = None,
) -> ExecutionResult:
    """
    Execute a validated argument list without shell=True, stream output lines to task logs,
    enforce timeouts, and support cooperative pause/cancel/process-tree termination.
    """
    cmd_str = format_command_display(args)
    if redact_values:
        from app.core.security import redact_secrets
        cmd_str = redact_secrets(cmd_str, redact_values)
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

    async def _read_stream(stream: Optional[asyncio.StreamReader], sink: List[str], level: str) -> None:
        if stream is None:
            return
        while True:
            line = await stream.readline()
            if not line:
                break
            text = line.decode("utf-8", errors="replace").rstrip("\r\n")
            if redact_values:
                from app.core.security import redact_secrets
                text = redact_secrets(text, redact_values)
            sink.append(text)
            if ctx and text:
                ctx.log(text, level=level)

    timed_out = False
    try:
        read_tasks = asyncio.gather(
            _read_stream(proc.stdout, stdout_chunks, "INFO"),
            _read_stream(proc.stderr, stderr_chunks, "WARN"),
        )
        await asyncio.wait_for(asyncio.gather(read_tasks, proc.wait()), timeout=timeout_sec)
    except asyncio.TimeoutError:
        timed_out = True
        await terminate_process_tree(proc)
        if ctx:
            ctx.log(f"Subprocess timed out after {timeout_sec}s; process tree terminated.", level="ERROR")
    except asyncio.CancelledError:
        await terminate_process_tree(proc)
        raise
    finally:
        if ctx:
            ctx.unregister_process(proc)

    exit_code = proc.returncode if proc.returncode is not None else -1
    return ExecutionResult(
        command=args,
        command_str=cmd_str,
        working_directory=cwd,
        tool_version=tool_version,
        exit_code=exit_code,
        stdout="\n".join(stdout_chunks),
        stderr="\n".join(stderr_chunks),
        timed_out=timed_out,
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
