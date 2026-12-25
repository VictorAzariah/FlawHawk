"""
Wapiti Web Vulnerability Scanner Adapter:
- Strict module impact classification (safe passive/header modules vs approval-gated injection/active modules)
- Excludes destructive/exec modules by default
- Conservative crawl depth, scan time cap, optional Burp proxy support, JSON output parsing
"""

from __future__ import annotations

import json
import platform
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.adapters.base import ExecutionResult, UnsafeArgumentError, probe_version, run_managed_subprocess
from app.config import find_executable, venv_script_candidates
from app.core.task_engine import TaskContext

WAPITI_SAFE_MODULES = ["http_headers", "cookieflags", "csp", "htaccess", "backup", "redirect", "ssl", "wapp", "methods"]
WAPITI_APPROVAL_MODULES = ["xss", "sql", "timesql", "file", "ssrf", "xxe", "csrf", "permanentxss"]
WAPITI_FORBIDDEN_MODULES = {"exec", "shellshock", "buster", "brute_login_form"}


def find_wapiti(custom_path: Optional[str] = None) -> Optional[str]:
    extras = [Path(custom_path)] if custom_path else []
    extras.extend(venv_script_candidates(["wapiti"]))
    extras.extend([Path("/usr/bin/wapiti"), Path("/usr/local/bin/wapiti")])
    return find_executable(["wapiti", "wapiti.exe"], extras, prefer_extras=True)


def select_wapiti_modules(
    requested: Optional[List[str]] = None,
    *,
    approve_intrusive: bool = False,
    risk_level: str = "medium",
) -> List[str]:
    r_lvl = (risk_level or "medium").lower().strip()
    if not requested:
        if r_lvl == "low":
            return list(WAPITI_SAFE_MODULES)
        # MEDIUM / HIGH: run Wapiti's default module set while still blocking forbidden modules
        return ["common", "-exec", "-shellshock", "-buster", "-brute_login_form"]

    clean: List[str] = []
    for raw in requested:
        mod = raw.strip().lower().split(":", 1)[0]
        if not mod:
            continue
        bare = mod.lstrip("-")
        if bare in WAPITI_FORBIDDEN_MODULES and not mod.startswith("-"):
            raise UnsafeArgumentError(f"Wapiti module '{mod}' is disabled by FlawHawk safety policy.")
        if bare in WAPITI_APPROVAL_MODULES and not mod.startswith("-") and not approve_intrusive:
            raise UnsafeArgumentError(
                f"Wapiti module '{mod}' may submit active state/injection probes and requires explicit approval."
            )
        clean.append(raw.strip().lower())
    return clean or (list(WAPITI_SAFE_MODULES) if r_lvl == "low" else ["common", "-exec", "-shellshock", "-buster", "-brute_login_form"])


def build_safe_wapiti_command(
    wapiti_bin: str,
    target_url: str,
    output_json: str,
    *,
    modules: Optional[List[str]] = None,
    approve_intrusive: bool = False,
    risk_level: str = "medium",
    max_scan_time_sec: Optional[int] = None,
    scope: str = "folder",
    proxy_url: str = "",
    extra_args: Optional[List[str]] = None,
) -> List[str]:
    r_lvl = (risk_level or "medium").lower().strip()
    mods = select_wapiti_modules(modules, approve_intrusive=approve_intrusive, risk_level=r_lvl)
    eff_time = max_scan_time_sec if max_scan_time_sec is not None else (90 if r_lvl == "low" else None)
    safe_scope = scope if scope in ("url", "page", "folder", "subdomain", "domain") else "folder"
    args = [
        wapiti_bin,
        "-u",
        target_url,
        "-m",
        ",".join(mods),
        "--scope",
        safe_scope,
    ]
    if eff_time is not None and int(eff_time) > 0:
        args.extend(["--max-scan-time", str(max(15, int(eff_time)))])
    args.extend([
        "--max-links-per-page",
        "25",
        "--max-files-per-dir",
        "25",
        "-d",
        "2",
        "-t",
        "10",
        "--no-bugreport",
        "-f",
        "json",
        "-o",
        output_json,
    ])
    if proxy_url:
        args.extend(["-p", proxy_url])
    if extra_args:
        from app.adapters.base import sanitize_extra_cli_args
        args.extend(sanitize_extra_cli_args(extra_args))
    return args


def parse_wapiti_json(raw_json: str, target_url: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    if not raw_json.strip():
        return findings
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError:
        return findings

    classifications = data.get("classifications") or {}
    for bucket_name in ("vulnerabilities", "anomalies", "additionals"):
        bucket = data.get(bucket_name) or {}
        if not isinstance(bucket, dict):
            continue
        for cat_name, entries in bucket.items():
            if not isinstance(entries, list) or not entries:
                continue
            cls = classifications.get(cat_name) if isinstance(classifications, dict) else {}
            desc = str((cls or {}).get("desc", ""))
            sol = str((cls or {}).get("sol", "Harden the affected HTTP configuration or endpoint."))
            refs = (cls or {}).get("ref") or {}
            ref_list = [str(v) for v in refs.values()] if isinstance(refs, dict) else []

            for item in entries[:15]:
                if not isinstance(item, dict):
                    continue
                lvl = int(item.get("level", 1) or 1)
                sev = "high" if lvl >= 3 else ("medium" if lvl == 2 else "low")
                if bucket_name == "additionals" and lvl <= 1:
                    sev = "informational"
                path = str(item.get("path") or target_url)
                info = str(item.get("info") or item.get("curl_command") or cat_name)
                method = str(item.get("method") or "GET")
                findings.append({
                    "title": f"Wapiti: {cat_name}",
                    "severity": sev,
                    "confidence": "medium" if bucket_name == "vulnerabilities" else "low",
                    "cwe": "",
                    "evidence": f"{method} {path} | {info[:450]}",
                    "affected_endpoint": path if path.startswith("http") else f"{target_url.rstrip('/')}/{path.lstrip('/')}",
                    "description": desc or f"Wapiti module detected {cat_name}.",
                    "recommended_fix": sol,
                    "references": ref_list[:5],
                    "detection_tool": "wapiti",
                })
    return findings


class WapitiAdapter:
    """Adapter for conservative, modular Wapiti web scanning."""

    def __init__(self, custom_path: Optional[str] = None) -> None:
        self.binary = find_wapiti(custom_path)

    def is_available(self) -> bool:
        return self.binary is not None

    async def get_version(self) -> str:
        if not self.binary:
            return "not_installed"
        return (await probe_version(self.binary, ["--version"])) or "unknown"

    async def scan_target(
        self,
        ctx: Optional[TaskContext],
        target_url: str,
        *,
        modules: Optional[List[str]] = None,
        approve_intrusive: bool = False,
        risk_level: str = "medium",
        proxy_url: str = "",
        timeout_sec: Optional[float] = None,
        extra_args: Optional[List[str]] = None,
    ) -> tuple[ExecutionResult, List[Dict[str, Any]]]:
        if not self.binary:
            raise FileNotFoundError("Wapiti binary is not installed.")
        ver = await self.get_version()
        with tempfile.TemporaryDirectory(prefix="flawhawk_wapiti_") as tmpdir:
            out_file = Path(tmpdir) / "wapiti_report.json"
            args = build_safe_wapiti_command(
                self.binary,
                target_url,
                str(out_file),
                modules=modules,
                approve_intrusive=approve_intrusive,
                risk_level=risk_level,
                proxy_url=proxy_url,
                extra_args=extra_args,
            )
            res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=timeout_sec, tool_version=ver)
            raw = out_file.read_text(encoding="utf-8", errors="ignore") if out_file.is_file() else ""
            return res, parse_wapiti_json(raw, target_url)
