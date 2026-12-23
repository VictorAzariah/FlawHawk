"""Trivy adapter for local container image, repository, and IaC vulnerability scanning."""

from __future__ import annotations

import json
import platform
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.adapters.base import ExecutionResult, probe_version, run_managed_subprocess
from app.config import find_executable
from app.core.task_engine import TaskContext


@dataclass
class TrivyFindingRecord:
    target: str
    vuln_id: str
    title: str
    severity: str
    package_name: str = ""
    installed_version: str = ""
    fixed_version: str = ""
    description: str = ""
    kind: str = "vulnerability"  # vulnerability or misconfiguration


def find_trivy(custom_path: Optional[str] = None) -> Optional[str]:
    extras = [Path(custom_path)] if custom_path else []
    if platform.system() == "Windows":
        extras.extend([
            Path(r"C:\Program Files\Trivy\trivy.exe"),
            Path.home() / "scoop" / "shims" / "trivy.exe",
        ])
    else:
        extras.extend([Path("/usr/bin/trivy"), Path("/usr/local/bin/trivy")])
    return find_executable(["trivy", "trivy.exe"], extras)


def build_trivy_command(trivy_bin: str, target_type: str, target: str, *, extra_args: Optional[List[str]] = None) -> List[str]:
    if target_type not in ("fs", "image", "config"):
        raise ValueError(f"Unsupported Trivy target type: {target_type}")
    args = [trivy_bin, target_type, "--format", "json", "--quiet"]
    if extra_args:
        from app.adapters.base import sanitize_extra_cli_args
        args.extend(sanitize_extra_cli_args(extra_args))
    args.append(target)
    return args


def parse_trivy_json(raw_json: str) -> List[TrivyFindingRecord]:
    if not raw_json.strip():
        return []
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError:
        return []
    records: List[TrivyFindingRecord] = []
    for result in data.get("Results") or []:
        tgt = str(result.get("Target", ""))
        for vuln in result.get("Vulnerabilities") or []:
            records.append(
                TrivyFindingRecord(
                    target=tgt,
                    vuln_id=str(vuln.get("VulnerabilityID", "")),
                    title=str(vuln.get("Title", vuln.get("VulnerabilityID", "Container Vulnerability"))),
                    severity=str(vuln.get("Severity", "medium")).lower(),
                    package_name=str(vuln.get("PkgName", "")),
                    installed_version=str(vuln.get("InstalledVersion", "")),
                    fixed_version=str(vuln.get("FixedVersion", "")),
                    description=str(vuln.get("Description", "")),
                    kind="vulnerability",
                )
            )
        for mis in result.get("Misconfigurations") or []:
            records.append(
                TrivyFindingRecord(
                    target=tgt,
                    vuln_id=str(mis.get("ID", "")),
                    title=str(mis.get("Title", "IaC Misconfiguration")),
                    severity=str(mis.get("Severity", "medium")).lower(),
                    description=str(mis.get("Description", "")),
                    fixed_version=str(mis.get("Resolution", "")),
                    kind="misconfiguration",
                )
            )
    return records


class TrivyAdapter:
    def __init__(self, custom_path: Optional[str] = None) -> None:
        self.binary = find_trivy(custom_path)

    def is_available(self) -> bool:
        return self.binary is not None

    async def get_version(self) -> str:
        if not self.binary:
            return "not_installed"
        return (await probe_version(self.binary, ["--version"])) or "unknown"

    async def scan(
        self,
        ctx: Optional[TaskContext],
        target_type: str,
        target: str,
        *,
        extra_args: Optional[List[str]] = None,
    ) -> tuple[ExecutionResult, List[TrivyFindingRecord]]:
        if not self.binary:
            raise FileNotFoundError("Trivy is not installed on this host.")
        ver = await self.get_version()
        args = build_trivy_command(self.binary, target_type, target, extra_args=extra_args)
        with tempfile.TemporaryDirectory(prefix="flawhawk_trivy_") as tmpdir:
            res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=300.0, tool_version=ver)
        return res, parse_trivy_json(res.stdout)
