"""Safe, rate-limited Nuclei adapter strictly restricted to non-intrusive templates."""

from __future__ import annotations

import json
import os
import platform
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.adapters.base import ExecutionResult, UnsafeArgumentError, probe_version, run_managed_subprocess
from app.config import EXCLUDED_NUCLEI_TAGS, SAFE_NUCLEI_TAGS, find_executable
from app.core.risk_profiles import ALWAYS_FORBIDDEN_NUCLEI_TAGS, get_risk_profile, validate_cve_ids
from app.core.task_engine import TaskContext

FORBIDDEN_NUCLEI_TAGS = {"dos", "fuzz", "intrusive", "exploit", "bruteforce", "brute-force", "sqli", "rce", "xss"}


@dataclass
class NucleiFindingRecord:
    template_id: str
    name: str
    severity: str
    matched_at: str
    host: str
    description: str = ""
    reference: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    matcher_name: str = ""
    cve: str = ""
    cwe: str = ""
    extracted_results: List[str] = field(default_factory=list)


def find_nuclei(custom_path: Optional[str] = None) -> Optional[str]:
    extras = []
    if custom_path:
        extras.append(Path(custom_path))
    extras.extend([
        Path.home() / "go" / "bin" / ("nuclei.exe" if platform.system() == "Windows" else "nuclei"),
        Path("/usr/bin/nuclei"),
        Path("/usr/local/bin/nuclei"),
    ])
    return find_executable(["nuclei", "nuclei.exe"], extras)


def find_nuclei_templates() -> Optional[Path]:
    env_dir = os.environ.get("NUCLEI_TEMPLATES_DIR", "").strip()
    candidates = ([Path(env_dir)] if env_dir else []) + [
        Path.home() / "nuclei-templates",
        Path.home() / ".local" / "nuclei-templates",
        Path.home() / ".local" / "share" / "nuclei-templates",
        Path("/root/nuclei-templates"),
        Path("/root/.local/nuclei-templates"),
        Path("/usr/share/nuclei-templates"),
        Path("/opt/nuclei-templates"),
    ]
    for d in candidates:
        try:
            if d.is_dir() and any(d.iterdir()):
                return d
        except OSError:
            continue
    return None


def build_safe_nuclei_command(
    nuclei_bin: str,
    target_url: str,
    *,
    rate_limit_rps: Optional[float] = None,
    concurrency: Optional[int] = None,
    tags: Optional[List[str]] = None,
    risk_level: str = "medium",
    extra_args: Optional[List[str]] = None,
) -> List[str]:
    """
    Construct Nuclei invocation running default vulnerability templates by default across all risk levels
    while always excluding `dos,exploit,bruteforce,brute-force` (and `fuzz` on low/medium).
    """
    prof = get_risk_profile(risk_level)
    chosen_tags = [t.strip().lower() for t in (tags if tags is not None else prof.nuclei_tags) if t.strip()]
    for t in chosen_tags:
        if t in ALWAYS_FORBIDDEN_NUCLEI_TAGS or (prof.level == "low" and t in FORBIDDEN_NUCLEI_TAGS):
            raise UnsafeArgumentError(f"Disallowed Nuclei tag requested: {t}")

    eff_rps = rate_limit_rps if rate_limit_rps is not None else prof.nuclei_rate_limit
    safe_conc = max(1, min(int(concurrency if concurrency is not None else prof.nuclei_concurrency), 8))

    cmd = [nuclei_bin, "-u", target_url]
    if chosen_tags:
        cmd.extend(["-tags", ",".join(chosen_tags)])
    cmd.extend(["-etags", ",".join(prof.nuclei_exclude_tags)])
    if eff_rps is not None:
        safe_rps = max(1, min(int(round(eff_rps)), 15) if prof.level == "low" else int(round(eff_rps)))
        cmd.extend(["-rl", str(safe_rps)])
    cmd.extend([
        "-c",
        str(safe_conc),
        "-timeout",
        "5",
        "-retries",
        "1",
        "-duc",
        "-stats",
        "-sj",
        "-si",
        "3",
        "-jsonl",
        "-silent",
        "-nc",
    ])
    for tok in extra_args or []:
        t = tok.strip()
        if not t:
            continue
        if any(c in t for c in (";", "&", "|", "`", "$", "\n", "\r")):
            raise UnsafeArgumentError(f"Disallowed shell character in Nuclei arg: {t}")
        cmd.append(t)
    return cmd


def parse_nuclei_jsonl(raw_output: str) -> List[NucleiFindingRecord]:
    findings: List[NucleiFindingRecord] = []
    for line in raw_output.splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            obj: Dict[str, Any] = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = obj.get("info") or {}
        cls = info.get("classification") or {}
        cves = cls.get("cve-id") or []
        cwes = cls.get("cwe-id") or []
        cve_str = cves[0] if isinstance(cves, list) and cves else (str(cves) if cves else "")
        cwe_str = cwes[0] if isinstance(cwes, list) and cwes else (str(cwes) if cwes else "")
        findings.append(
            NucleiFindingRecord(
                template_id=str(obj.get("template-id", "")),
                name=str(info.get("name", obj.get("template-id", "Nuclei Detection"))),
                severity=str(info.get("severity", "informational")).lower(),
                matched_at=str(obj.get("matched-at", obj.get("host", ""))),
                host=str(obj.get("host", "")),
                description=str(info.get("description", "")),
                reference=list(info.get("reference") or []),
                tags=list(info.get("tags") or []),
                matcher_name=str(obj.get("matcher-name", "")),
                cve=cve_str,
                cwe=cwe_str,
                extracted_results=[str(x) for x in (obj.get("extracted-results") or []) if x],
            )
        )
    return findings


def build_specific_cve_command(
    nuclei_bin: str,
    target: str,
    cve_ids: str | List[str],
    *,
    rate_limit_rps: float = 5.0,
) -> List[str]:
    """Construct targeted non-DoS Nuclei command for validated CVE IDs (`-id CVE-...`)."""
    cves = validate_cve_ids(cve_ids if isinstance(cve_ids, str) else ",".join(cve_ids))
    if not cves:
        raise ValueError("No valid CVE identifier supplied.")
    safe_rps = max(1, min(int(round(rate_limit_rps)), 10))
    return [
        nuclei_bin,
        "-u",
        target,
        "-id",
        ",".join(cves),
        "-etags",
        "dos,fuzz,bruteforce,brute-force",
        "-rl",
        str(safe_rps),
        "-c",
        "2",
        "-timeout",
        "6",
        "-retries",
        "1",
        "-duc",
        "-stats",
        "-sj",
        "-si",
        "3",
        "-jsonl",
        "-silent",
        "-nc",
    ]


class NucleiAdapter:
    """Optional external Nuclei adapter with conservative defaults."""

    def __init__(self, custom_path: Optional[str] = None) -> None:
        self.binary = find_nuclei(custom_path)

    def is_available(self) -> bool:
        return self.binary is not None

    async def get_version(self) -> str:
        if not self.binary:
            return "not_installed"
        return (await probe_version(self.binary, ["-version"])) or "unknown"

    async def scan_target(
        self,
        ctx: Optional[TaskContext],
        target_url: str,
        *,
        rate_limit_rps: Optional[float] = None,
        risk_level: str = "medium",
        timeout_sec: Optional[float] = None,
        extra_args: Optional[List[str]] = None,
    ) -> tuple[ExecutionResult, List[NucleiFindingRecord]]:
        if not self.binary:
            raise FileNotFoundError("Nuclei binary is not installed on this host.")
        ver = await self.get_version()
        if not find_nuclei_templates():
            return (
                ExecutionResult(
                    command=[self.binary, "-u", target_url, "-duc"],
                    command_str=f"{self.binary} -u {target_url} -duc",
                    working_directory=".",
                    tool_version=ver,
                    exit_code=0,
                    stdout="",
                    stderr="Nuclei templates not installed locally (~/nuclei-templates); skipping template download during scan.",
                ),
                [],
            )
        args = build_safe_nuclei_command(
            self.binary, target_url, rate_limit_rps=rate_limit_rps, risk_level=risk_level, extra_args=extra_args
        )
        with tempfile.TemporaryDirectory(prefix="flawhawk_nuclei_") as tmpdir:
            res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=timeout_sec, tool_version=ver)
        return res, parse_nuclei_jsonl(res.stdout)

    async def scan_specific_cve(
        self,
        ctx: Optional[TaskContext],
        target: str,
        cve_ids_raw: str,
        *,
        rate_limit_rps: float = 5.0,
        timeout_sec: Optional[float] = None,
    ) -> tuple[ExecutionResult, List[NucleiFindingRecord]]:
        """Execute targeted non-DoS Nuclei template check (`-id CVE-...`) for user-specified CVE(s)."""
        cves = validate_cve_ids(cve_ids_raw)
        if not cves:
            raise ValueError("No valid CVE identifier supplied.")
        if not self.binary:
            raise FileNotFoundError("Nuclei binary is not installed on this host.")
        ver = await self.get_version()
        args = build_specific_cve_command(self.binary, target, cves, rate_limit_rps=rate_limit_rps)
        if not find_nuclei_templates():
            return (
                ExecutionResult(
                    command=args,
                    command_str=" ".join(args),
                    working_directory=".",
                    tool_version=ver,
                    exit_code=0,
                    stdout="",
                    stderr="Nuclei templates not installed locally (~/nuclei-templates); cannot test specific CVE offline.",
                ),
                [],
            )
        with tempfile.TemporaryDirectory(prefix="flawhawk_nuclei_cve_") as tmpdir:
            res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=timeout_sec, tool_version=ver)
        return res, parse_nuclei_jsonl(res.stdout)
