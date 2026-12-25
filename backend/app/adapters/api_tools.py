"""
Optional API Security Testing Adapters:
- Schemathesis (OpenAPI / Swagger / GraphQL property & response schema auditor)
- Pynt CLI (`pyntcli` / `pynt` API security analyzer)
Both operate strictly inside authorized scope with conservative workers and zero destructive payloads.
"""

from __future__ import annotations

import json
import platform
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.adapters.base import ExecutionResult, probe_version, run_managed_subprocess
from app.config import find_executable, venv_script_candidates
from app.core.task_engine import TaskContext


def find_schemathesis(custom_path: Optional[str] = None) -> Optional[str]:
    extras = [Path(custom_path)] if custom_path else []
    extras.extend(venv_script_candidates(["schemathesis", "st"]))
    return find_executable(["schemathesis", "st"], extras, prefer_extras=True)


def find_pynt(custom_path: Optional[str] = None) -> Optional[str]:
    extras = [Path(custom_path)] if custom_path else []
    repo_root = Path(__file__).resolve().parents[3]
    pynt_sub = repo_root / ".venv_pynt"
    if platform.system() == "Windows":
        extras.extend([pynt_sub / "Scripts" / "pynt.exe", pynt_sub / "Scripts" / "pyntcli.exe"])
    else:
        pynt_wsl = repo_root / ".venv_pynt_wsl"
        extras.extend([
            Path("/usr/local/bin/pynt"),
            Path("/opt/pynt-venv/bin/pynt"),
            Path("/opt/pynt-venv/bin/pyntcli"),
            pynt_wsl / "bin" / "pynt",
            pynt_wsl / "bin" / "pyntcli",
            pynt_sub / "bin" / "pynt",
            pynt_sub / "bin" / "pyntcli",
        ])
    return find_executable(["pynt", "pyntcli"], extras)


class SchemathesisAdapter:
    """Non-destructive OpenAPI schema validation & 5xx/header conformance checks via Schemathesis."""

    def __init__(self, custom_path: Optional[str] = None) -> None:
        self.binary = find_schemathesis(custom_path)

    def is_available(self) -> bool:
        return self.binary is not None

    async def get_version(self) -> str:
        if not self.binary:
            return "not_installed"
        return (await probe_version(self.binary, ["--version"])) or "unknown"

    async def audit_spec(
        self,
        ctx: Optional[TaskContext],
        spec_file_or_url: str,
        base_url: str,
        *,
        auth_header: str = "",
        max_examples: int = 10,
        rate_limit_rps: float = 3.0,
        timeout_sec: float = 120.0,
    ) -> Dict[str, Any]:
        if not self.binary:
            return {"installed": False, "findings": [], "error": "schemathesis not installed"}
        ver = await self.get_version()
        with tempfile.TemporaryDirectory(prefix="flawhawk_st_") as tmpdir:
            report_path = Path(tmpdir) / "schemathesis.junit.xml"
            args = [
                self.binary,
                "run",
                spec_file_or_url,
                "--url",
                base_url,
                "--checks",
                "not_a_server_error,status_code_conformance,content_type_conformance",
                "--workers",
                "1",
                "--max-examples",
                str(max(1, min(int(max_examples), 25))),
                "--rate-limit",
                f"{max(1, int(round(rate_limit_rps)))}/s",
                "--report",
                "junit",
                "--report-junit-path",
                str(report_path),
                "--no-color",
            ]
            if auth_header.strip():
                args.extend(["-H", f"Authorization: {auth_header.strip()}"])
            res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=timeout_sec, tool_version=ver)
            findings: List[Dict[str, Any]] = []
            junit_failures: List[str] = []
            if report_path.is_file():
                try:
                    import xml.etree.ElementTree as ET
                    root = ET.fromstring(report_path.read_text(encoding="utf-8", errors="ignore"))
                    for fail_el in root.findall(".//failure"):
                        msg = (fail_el.attrib.get("message") or fail_el.text or "").strip()
                        if msg:
                            junit_failures.append(msg[:300])
                except Exception:
                    pass
            low = (res.stdout + "\n" + res.stderr).lower()
            has_v4_fail = any(tok in low for tok in ("not_a_server_error", "st101 server error", "server error:", "status_code_conformance", "content_type_conformance"))
            if junit_failures or (has_v4_fail and ("failed" in low or "error" in low or "failures:" in low)):
                ev_text = "\n".join(junit_failures[:5]) if junit_failures else (res.stdout[-1200:] or res.stderr[-800:])
                findings.append({
                    "title": "API Unhandled 5xx / Schema Conformance Failure Detected (Schemathesis)",
                    "severity": "medium",
                    "confidence": "medium",
                    "cwe": "CWE-755",
                    "affected_endpoint": base_url,
                    "evidence": ev_text,
                    "description": "Schemathesis OpenAPI schema validation triggered server 5xx or content-type/status conformance failures.",
                    "recommended_fix": "Validate API request DTOs cleanly, return explicit 4xx validation errors, and match documented OpenAPI responses.",
                })
            return {
                "installed": True,
                "command": res.command_str if not auth_header else res.command_str.replace(auth_header.strip(), "[REDACTED]"),
                "tool_version": ver,
                "exit_code": res.exit_code,
                "findings": findings,
                "output_tail": (res.stdout or res.stderr)[-1200:],
            }


class PyntAdapter:
    """Optional Pynt (`pyntcli`) API security runner & detection wrapper."""

    def __init__(self, custom_path: Optional[str] = None) -> None:
        self.binary = find_pynt(custom_path)

    def is_available(self) -> bool:
        return self.binary is not None

    async def get_version(self) -> str:
        if not self.binary:
            return "not_installed"
        return (await probe_version(self.binary, ["--version"])) or "unknown"

    async def check_collection(
        self,
        ctx: Optional[TaskContext],
        *,
        postman_file: Optional[str] = None,
        timeout_sec: float = 180.0,
    ) -> Dict[str, Any]:
        if not self.binary:
            return {"installed": False, "executed": False, "findings": [], "note": "pynt (pyntcli) is not installed."}
        ver = await self.get_version()
        if not postman_file or not Path(postman_file).is_file():
            return {
                "installed": True,
                "executed": False,
                "tool_version": ver,
                "findings": [],
                "note": "Pynt CLI detected; supply a Postman collection (.json) in API Assessment to invoke `pynt newman`.",
            }
        args = [self.binary, "newman", "--collection", postman_file, "--no-proxy-export", "--return-error", "never"]
        with tempfile.TemporaryDirectory(prefix="flawhawk_pynt_") as tmpdir:
            res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=timeout_sec, tool_version=ver)
        combined = f"{res.stdout}\n{res.stderr}"
        note = ""
        if "DockerNotAvailableException" in combined or "docker" in combined.lower() and "no such file" in combined.lower():
            note = "Pynt CLI requires Docker CLI/daemon access on the execution host (kept disabled inside sandboxed worker-web for least privilege). Run `pynt` on host/WSL with Docker Desktop."
        return {
            "installed": True,
            "executed": res.exit_code == 0,
            "tool_version": ver,
            "command": res.command_str,
            "exit_code": res.exit_code,
            "output_tail": combined.strip()[-1500:],
            "note": note,
            "findings": [],
        }
