"""
SQLMap + Ghauri SQL Injection Integration Adapter:
- Non-destructive verification only (`--batch`, `--level=1`, `--risk=1`, no database dumping or OS takeover)
- Preferred engine selection (`auto`, `sqlmap`, `ghauri`)
- Automatic SQLMap -> Ghauri fallback when SQLMap encounters compatibility or execution failures,
  recording the exact fallback trigger reason in logs and evidence artifacts.
"""

from __future__ import annotations

import platform
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.adapters.base import ExecutionResult, UnsafeArgumentError, probe_version, run_managed_subprocess
from app.config import find_executable, venv_script_candidates
from app.core.task_engine import TaskContext

FORBIDDEN_SQLI_FLAGS = {
    "--dump",
    "--dump-all",
    "--os-shell",
    "--os-pwn",
    "--os-smbrelay",
    "--sql-shell",
    "--sql-query",
    "--file-write",
    "--file-read",
    "--passwords",
    "--udf-inject",
    "--priv-esc",
    "--all",
    "-a",
}


@dataclass
class SqliFindingRecord:
    tool: str
    url: str
    parameter: str
    place: str
    injection_type: str
    title: str
    payload: str
    dbms: str = ""
    evidence: str = ""


def find_sqlmap(custom_path: Optional[str] = None) -> Optional[str]:
    extras = [Path(custom_path)] if custom_path else []
    extras.extend(venv_script_candidates(["sqlmap", "sqlmap.py"]))
    extras.extend([Path("/usr/bin/sqlmap"), Path("/usr/local/bin/sqlmap")])
    return find_executable(["sqlmap", "sqlmap.py"], extras, prefer_extras=bool(custom_path))


def find_ghauri(custom_path: Optional[str] = None) -> Optional[str]:
    extras = [Path(custom_path)] if custom_path else []
    extras.extend(venv_script_candidates(["ghauri"]))
    extras.extend([
        Path("/usr/bin/ghauri"),
        Path("/usr/local/bin/ghauri"),
        Path.home() / ".local" / "bin" / ("ghauri.exe" if platform.system() == "Windows" else "ghauri"),
    ])
    return find_executable(["ghauri", "ghauri.exe"], extras, prefer_extras=True)


def _validate_sqli_extra_args(extra_args: Optional[List[str]]) -> List[str]:
    cleaned: List[str] = []
    for tok in extra_args or []:
        low = tok.strip().lower()
        if not low:
            continue
        for bad in FORBIDDEN_SQLI_FLAGS:
            if low == bad or low.startswith(bad + "="):
                raise UnsafeArgumentError(f"Disallowed destructive SQLi flag rejected: {tok}")
        if any(c in tok for c in (";", "&", "|", "`", "$", "\n", "\r")):
            raise UnsafeArgumentError(f"Invalid shell character in SQLi flag: {tok}")
        cleaned.append(tok.strip())
    return cleaned


def build_safe_sqlmap_command(
    sqlmap_bin: str,
    target_url: str,
    *,
    parameter: str = "",
    data: str = "",
    cookie: str = "",
    headers: Optional[List[str]] = None,
    timeout_sec: int = 10,
    delay_sec: float = 0.5,
    extra_args: Optional[List[str]] = None,
) -> List[str]:
    safe_extra = _validate_sqli_extra_args(extra_args)
    args = [
        sqlmap_bin,
        "-u",
        target_url,
        "--batch",
        "--level=1",
        "--risk=1",
        "--technique=BEUST",
        "--threads=1",
        "--delay",
        str(max(1, min(int(round(delay_sec)), 5))),
        "--timeout",
        str(max(3, min(int(timeout_sec), 30))),
        "--retries=1",
        "--disable-coloring",
    ]
    if parameter.strip():
        args.extend(["-p", parameter.strip()])
    if data.strip():
        args.extend(["--data", data.strip()])
    if cookie.strip():
        args.extend(["--cookie", cookie.strip()])
    for h in headers or []:
        if ":" in h:
            args.extend(["--header", h.strip()])
    args.extend(safe_extra)
    return args


def build_safe_ghauri_command(
    ghauri_bin: str,
    target_url: str,
    *,
    parameter: str = "",
    data: str = "",
    cookie: str = "",
    headers: Optional[List[str]] = None,
    timeout_sec: int = 10,
    delay_sec: float = 0.5,
    extra_args: Optional[List[str]] = None,
) -> List[str]:
    safe_extra = _validate_sqli_extra_args(extra_args)
    args = [
        ghauri_bin,
        "-u",
        target_url,
        "--batch",
        "--level=1",
        "--threads=1",
        "--delay",
        str(max(1, min(int(round(delay_sec)), 5))),
        "--timeout",
        str(max(3, min(int(timeout_sec), 30))),
        "--retries=1",
    ]
    if parameter.strip():
        args.extend(["-p", parameter.strip()])
    if data.strip():
        args.extend(["--data", data.strip()])
    if cookie.strip():
        args.extend(["--cookie", cookie.strip()])
    for h in headers or []:
        if ":" in h:
            args.extend(["-H", h.strip()])
    args.extend(safe_extra)
    return args


def parse_sqli_output(raw_output: str, *, tool: str, target_url: str) -> List[SqliFindingRecord]:
    """Parse SQLMap or Ghauri text output into normalized, deduplicated SqliFindingRecord entries."""
    findings: List[SqliFindingRecord] = []
    seen: set[tuple[str, str, str]] = set()
    cur_param = ""
    cur_place = "GET"
    cur_dbms = ""

    for line in (raw_output or "").splitlines():
        clean = line.strip()
        m_dbms = re.search(r"back-end DBMS:\s*(.+)$", clean, re.I)
        if m_dbms:
            cur_dbms = m_dbms.group(1).strip()

        m_param = re.search(r"Parameter:\s*([^\s(]+)\s*(?:\(([^)]+)\))?", clean, re.I)
        if m_param:
            cur_param = m_param.group(1).strip()
            if m_param.group(2):
                cur_place = m_param.group(2).strip()
            continue

        m_vuln = re.search(r"Type:\s*(.+)$", clean, re.I)
        if m_vuln and cur_param:
            inj_type = m_vuln.group(1).strip()
            key = (target_url, cur_param.lower(), inj_type.lower())
            if key not in seen:
                seen.add(key)
                findings.append(
                    SqliFindingRecord(
                        tool=tool,
                        url=target_url,
                        parameter=cur_param,
                        place=cur_place,
                        injection_type=inj_type,
                        title=f"SQL Injection Verification ({cur_param} — {inj_type})",
                        payload="",
                        dbms=cur_dbms,
                        evidence=f"[{tool}] Parameter={cur_param} ({cur_place}) | Type={inj_type}",
                    )
                )
            continue

        m_payload = re.search(r"Payload:\s*(.+)$", clean, re.I)
        if m_payload and findings:
            findings[-1].payload = m_payload.group(1).strip()[:240]
            findings[-1].evidence = f"{findings[-1].evidence} | Payload={findings[-1].payload[:120]}"

    # Secondary Ghauri summary detection if Ghauri printed concise vulnerable line without sqlmap-style block
    if not findings:
        for m in re.finditer(r"parameter ['\"]?([^'\"]+)['\"]?\s+is vulnerable(?:.*?type[:=]\s*([^\n]+))?", raw_output or "", re.I):
            param = m.group(1).strip()
            inj = (m.group(2) or "SQL injection").strip()
            key = (target_url, param.lower(), inj.lower())
            if key not in seen:
                seen.add(key)
                findings.append(
                    SqliFindingRecord(
                        tool=tool,
                        url=target_url,
                        parameter=param,
                        place="GET/POST",
                        injection_type=inj,
                        title=f"SQL Injection Verification ({param} — {inj})",
                        payload="",
                        dbms=cur_dbms,
                        evidence=f"[{tool}] {m.group(0)[:200]}",
                    )
                )
    return findings


def _is_sqlmap_recoverable_failure(res: ExecutionResult) -> Optional[str]:
    """Identify SQLMap execution or compatibility failures warranting Ghauri fallback."""
    combined = f"{res.stdout}\n{res.stderr}".lower()
    if res.timed_out:
        return "SQLMap timed out during verification"
    failure_markers = [
        ("waf/ips or 403 blocking", ("waf/ips", "403 waf", "blocked by waf")),
        ("unhandled exception", ("unhandled exception",)),
        ("connection timeout / unreachable", ("connection timed out", "unable to connect")),
        ("critical execution error", ("[critical]",)),
    ]
    for reason, toks in failure_markers:
        if any(t in combined for t in toks):
            return f"SQLMap recoverable failure ({reason}, exit={res.exit_code})"
    if res.exit_code != 0:
        return f"SQLMap exited with status {res.exit_code}"
    return None


class SQLiAssessmentAdapter:
    """Coordinated SQLMap + Ghauri verification adapter with provenance & fallback logging."""

    def __init__(self, sqlmap_path: Optional[str] = None, ghauri_path: Optional[str] = None) -> None:
        self.sqlmap_bin = find_sqlmap(sqlmap_path)
        self.ghauri_bin = find_ghauri(ghauri_path)

    async def get_versions(self) -> Dict[str, Any]:
        return {
            "sqlmap": {
                "installed": bool(self.sqlmap_bin),
                "path": self.sqlmap_bin,
                "version": (await probe_version(self.sqlmap_bin, ["--version"])) if self.sqlmap_bin else None,
            },
            "ghauri": {
                "installed": bool(self.ghauri_bin),
                "path": self.ghauri_bin,
                "version": (await probe_version(self.ghauri_bin, ["--version"])) if self.ghauri_bin else None,
            },
        }

    async def assess_target(
        self,
        ctx: Optional[TaskContext],
        target_url: str,
        *,
        preferred_engine: str = "auto",
        parameter: str = "",
        data: str = "",
        cookie: str = "",
        headers: Optional[List[str]] = None,
        timeout_sec: float = 120.0,
        allow_fallback: bool = True,
        custom_tool_args: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        pref = (preferred_engine or "auto").lower().strip()
        if pref not in ("auto", "sqlmap", "ghauri"):
            pref = "auto"

        if pref == "ghauri":
            order = ["ghauri", "sqlmap"] if allow_fallback else ["ghauri"]
        elif pref == "sqlmap":
            order = ["sqlmap", "ghauri"] if allow_fallback else ["sqlmap"]
        else:
            order = ["sqlmap", "ghauri"]

        fallback_reason = ""
        executions: List[Dict[str, Any]] = []
        collected: List[SqliFindingRecord] = []
        seen_keys: set[tuple[str, str, str]] = set()

        for idx, eng in enumerate(order):
            binary = self.sqlmap_bin if eng == "sqlmap" else self.ghauri_bin
            if not binary:
                if idx == 0:
                    fallback_reason = f"{eng} binary not installed on this host"
                    if ctx:
                        ctx.log(f"{fallback_reason}; evaluating fallback engine.", level="WARN")
                continue

            from app.adapters.base import sanitize_extra_cli_args
            eng_extra = sanitize_extra_cli_args(str((custom_tool_args or {}).get(eng) or ""))
            ver = (await probe_version(binary, ["--version"])) or "unknown"
            args = (
                build_safe_sqlmap_command(binary, target_url, parameter=parameter, data=data, cookie=cookie, headers=headers, extra_args=eng_extra or None)
                if eng == "sqlmap"
                else build_safe_ghauri_command(binary, target_url, parameter=parameter, data=data, cookie=cookie, headers=headers, extra_args=eng_extra or None)
            )
            with tempfile.TemporaryDirectory(prefix=f"flawhawk_{eng}_") as tmpdir:
                res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=timeout_sec, tool_version=ver)

            executions.append({
                "engine": eng,
                "command": res.command_str,
                "tool_version": ver,
                "exit_code": res.exit_code,
                "timed_out": res.timed_out,
                "stdout": res.stdout,
                "stderr": res.stderr,
            })

            parsed = parse_sqli_output(res.stdout + "\n" + res.stderr, tool=eng, target_url=target_url)
            for rec in parsed:
                key = (rec.url, rec.parameter.lower(), rec.injection_type.lower())
                if key not in seen_keys:
                    seen_keys.add(key)
                    collected.append(rec)

            if eng == "sqlmap":
                fail_why = _is_sqlmap_recoverable_failure(res)
                if fail_why and allow_fallback and "ghauri" in order[idx + 1:]:
                    fallback_reason = fail_why
                    if ctx:
                        ctx.log(f"SQLMap fallback to Ghauri triggered: {fail_why}", level="WARN")
                    continue
            break

        return {
            "target_url": target_url,
            "preferred_engine": pref,
            "fallback_triggered": bool(fallback_reason and any(e["engine"] == "ghauri" for e in executions)),
            "fallback_reason": fallback_reason,
            "executions": executions,
            "findings": collected,
        }
