"""
Prowler Cloud Security Posture Management (CSPM) & IaC Adapter for FlawHawk.

Safety & isolation policy:
- Strictly read-only security posture & compliance checks (no destructive cloud modifications).
- `iac` provider scans local Terraform/CloudFormation/Dockerfile/K8s manifests via bundled Trivy with zero cloud credentials required.
- Live cloud provider scans (`aws`, `azure`, `gcp`, `kubernetes`) require explicit user authorization
  (`approve_live_cloud=True`) and rely on standard environment/CLI credentials (never hardcoded or logged).
- Installed inside an isolated virtualenv (`/opt/prowler-venv`) in Docker `worker-cloud` so its heavy SDK
  dependencies never conflict with FastAPI, Celery, Schemathesis, or bundled recon modules.
"""

from __future__ import annotations

import json
import os
import platform
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.adapters.base import ExecutionResult, UnsafeArgumentError, probe_version, run_managed_subprocess
from app.config import find_executable
from app.core.task_engine import TaskContext

SUPPORTED_PROWLER_PROVIDERS = ("iac", "aws", "azure", "gcp", "kubernetes")
_ALLOWED_SEV = {"critical", "high", "medium", "low", "informational"}


@dataclass
class ProwlerFindingRecord:
    finding_id: str
    title: str
    severity: str
    status: str  # FAIL, PASS, MANUAL, etc.
    provider: str
    service: str = ""
    region: str = ""
    resource_uid: str = ""
    description: str = ""
    remediation: str = ""
    risk_details: str = ""
    compliance: List[str] = field(default_factory=list)


def find_prowler(custom_path: Optional[str] = None) -> Optional[str]:
    extras: List[Path] = [Path(custom_path)] if custom_path else []
    repo_root = Path(__file__).resolve().parents[3]
    if platform.system() == "Windows":
        extras.extend([
            repo_root / ".venv_prowler" / "Scripts" / "prowler.exe",
            Path.home() / ".local" / "bin" / "prowler.exe",
        ])
    else:
        extras.extend([
            Path("/usr/local/bin/prowler"),
            Path("/opt/prowler-venv/bin/prowler"),
            repo_root / ".venv_prowler_wsl" / "bin" / "prowler",
            repo_root / ".venv_prowler" / "bin" / "prowler",
            Path.home() / ".local" / "bin" / "prowler",
        ])
    return find_executable(["prowler", "prowler.exe"], extras)


def _sanitize_tokens(values: Optional[List[str]]) -> List[str]:
    clean: List[str] = []
    for raw in values or []:
        tok = str(raw).strip()
        if not tok:
            continue
        if any(c in tok for c in (";", "&", "|", "`", "$", "\n", "\r")) or tok.startswith("-"):
            raise UnsafeArgumentError(f"Unsafe Prowler filter token rejected: {tok}")
        clean.append(tok)
    return clean


def build_prowler_command(
    prowler_bin: str,
    provider: str,
    *,
    target_path: str = "",
    services: Optional[List[str]] = None,
    checks: Optional[List[str]] = None,
    compliance: str = "",
    severity: Optional[List[str]] = None,
    output_dir: str = "",
    output_filename: str = "flawhawk_prowler",
    aws_profile: str = "",
    gcp_project_id: str = "",
    extra_args: Optional[List[str]] = None,
) -> List[str]:
    prov = (provider or "iac").strip().lower()
    if prov not in SUPPORTED_PROWLER_PROVIDERS:
        raise ValueError(f"Unsupported Prowler provider '{provider}'. Choose one of: {', '.join(SUPPORTED_PROWLER_PROVIDERS)}")

    args = [prowler_bin, prov]

    if prov == "iac":
        clean_path = (target_path or ".").strip()
        if any(c in clean_path for c in (";", "&", "|", "`", "$", "\n", "\r")):
            raise UnsafeArgumentError("Unsafe characters rejected in Prowler IaC scan path.")
        args.extend(["--scan-path", clean_path])
    else:
        svcs = _sanitize_tokens(services)
        if svcs:
            args.append("--service")
            args.extend(svcs)
        chks = _sanitize_tokens(checks)
        if chks:
            args.append("--check")
            args.extend(chks)
        if compliance.strip():
            comp_clean = _sanitize_tokens([compliance])[0]
            args.extend(["--compliance", comp_clean])
        sevs = [s.lower() for s in _sanitize_tokens(severity) if s.lower() in _ALLOWED_SEV]
        if sevs:
            args.append("--severity")
            args.extend(sevs)
        if prov == "aws" and aws_profile.strip():
            args.extend(["--profile", _sanitize_tokens([aws_profile])[0]])
        if prov == "gcp" and gcp_project_id.strip():
            args.extend(["--project-ids", _sanitize_tokens([gcp_project_id])[0]])

    if output_dir:
        args.extend(["-o", output_dir])
    args.extend(["-F", output_filename, "-M", "json-ocsf", "--no-banner", "--ignore-exit-code-3"])
    if extra_args:
        from app.adapters.base import sanitize_extra_cli_args
        args.extend(sanitize_extra_cli_args(extra_args))
    return args


def _normalize_severity(raw: Any) -> str:
    val = str(raw or "medium").strip().lower()
    if val in _ALLOWED_SEV:
        return val
    mapping = {"info": "informational", "urgent": "critical", "moderate": "medium"}
    return mapping.get(val, "medium")


def parse_prowler_json(raw_json: str, default_provider: str = "iac") -> List[ProwlerFindingRecord]:
    """
    Parse Prowler v5 OCSF (`json-ocsf`) and legacy JSON/ASFF output formats.
    Only FAIL findings are emitted as actionable vulnerabilities; PASS records are ignored.
    """
    text = (raw_json or "").strip()
    if not text:
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        # Handle JSONL fallback if emitted line-by-line
        items: List[Any] = []
        for ln in text.splitlines():
            ln = ln.strip()
            if ln.startswith("{"):
                try:
                    items.append(json.loads(ln))
                except json.JSONDecodeError:
                    continue
        if not items:
            return []
        data = items

    entries = data if isinstance(data, list) else (data.get("Findings") or data.get("findings") or [data])
    records: List[ProwlerFindingRecord] = []

    for item in entries:
        if not isinstance(item, dict):
            continue

        # 1. Prowler v4/v5 OCSF (`json-ocsf`) schema
        if "finding_info" in item or "status_code" in item or "metadata" in item:
            status_code = str(item.get("status_code") or item.get("status") or "").upper()
            if status_code not in ("FAIL", "FAILED", "NEW"):
                # Skip PASS / OTHER / INFO-only passing controls
                if status_code in ("PASS", "PASSED", "MANUAL", "SUPPRESSED", "OK"):
                    continue
            finfo = item.get("finding_info") if isinstance(item.get("finding_info"), dict) else {}
            unmapped = item.get("unmapped") if isinstance(item.get("unmapped"), dict) else {}
            cloud = item.get("cloud") if isinstance(item.get("cloud"), dict) else {}
            resources = item.get("resources") if isinstance(item.get("resources"), list) else []
            res0 = resources[0] if resources and isinstance(resources[0], dict) else {}
            remed = item.get("remediation") if isinstance(item.get("remediation"), dict) else {}
            ev_code = item.get("metadata", {}).get("event_code") if isinstance(item.get("metadata"), dict) else ""

            fid = str(ev_code or finfo.get("uid") or unmapped.get("check_id") or "prowler_check")
            title = str(finfo.get("title") or item.get("message") or fid).strip()
            sev = _normalize_severity(item.get("severity") or unmapped.get("severity"))
            prov = str(cloud.get("provider") or default_provider).lower()
            svc = str(unmapped.get("service_name") or res0.get("type") or prov)
            region = str(cloud.get("region") or res0.get("region") or "")
            res_uid = str(res0.get("uid") or res0.get("name") or "")
            desc = str(finfo.get("desc") or item.get("message") or item.get("status_detail") or "")
            fix_txt = str(remed.get("desc") or "")
            refs = remed.get("references")
            if isinstance(refs, list) and refs and not fix_txt:
                fix_txt = f"See remediation guidance: {refs[0]}"
            comp_raw = unmapped.get("compliance")
            comp_list: List[str] = []
            if isinstance(comp_raw, dict):
                comp_list = [f"{k}: {','.join(v) if isinstance(v, list) else v}" for k, v in list(comp_raw.items())[:5]]
            elif isinstance(comp_raw, list):
                comp_list = [str(x) for x in comp_raw[:5]]

            records.append(
                ProwlerFindingRecord(
                    finding_id=fid,
                    title=title,
                    severity=sev,
                    status=status_code or "FAIL",
                    provider=prov,
                    service=svc,
                    region=region,
                    resource_uid=res_uid,
                    description=desc,
                    remediation=fix_txt or "Apply cloud security posture hardening per Prowler recommendation.",
                    risk_details=str(item.get("risk_details") or item.get("status_detail") or ""),
                    compliance=comp_list,
                )
            )
            continue

        # 2. Legacy Prowler JSON schema
        status_legacy = str(item.get("Status") or item.get("status") or "").upper()
        if status_legacy and status_legacy != "FAIL":
            continue
        rem_l = item.get("Remediation") if isinstance(item.get("Remediation"), dict) else {}
        rec_l = rem_l.get("Recommendation") if isinstance(rem_l.get("Recommendation"), dict) else {}
        records.append(
            ProwlerFindingRecord(
                finding_id=str(item.get("CheckID") or item.get("Id") or "prowler_check"),
                title=str(item.get("CheckTitle") or item.get("Title") or "Prowler Cloud Finding"),
                severity=_normalize_severity(item.get("Severity")),
                status=status_legacy or "FAIL",
                provider=str(item.get("Provider") or default_provider).lower(),
                service=str(item.get("ServiceName") or default_provider),
                region=str(item.get("Region") or ""),
                resource_uid=str(item.get("ResourceId") or item.get("ResourceArn") or ""),
                description=str(item.get("Description") or item.get("StatusExtended") or ""),
                remediation=str(rec_l.get("Text") or "Review cloud IAM, network, or encryption policy."),
                risk_details=str(item.get("Risk") or item.get("StatusExtended") or ""),
            )
        )

    return records


class ProwlerAdapter:
    """Managed async runner for Prowler v5 CSPM & IaC scanning."""

    def __init__(self, custom_path: Optional[str] = None) -> None:
        self.binary = find_prowler(custom_path)

    def is_available(self) -> bool:
        return self.binary is not None

    async def get_version(self) -> str:
        if not self.binary:
            return "not_installed"
        return (await probe_version(self.binary, ["--version"])) or "unknown"

    async def scan(
        self,
        ctx: Optional[TaskContext],
        provider: str = "iac",
        *,
        target_path: str = "",
        services: Optional[List[str]] = None,
        checks: Optional[List[str]] = None,
        compliance: str = "",
        severity: Optional[List[str]] = None,
        aws_profile: str = "",
        gcp_project_id: str = "",
        timeout_sec: float = 420.0,
        extra_args: Optional[List[str]] = None,
    ) -> tuple[ExecutionResult, List[ProwlerFindingRecord]]:
        if not self.binary:
            raise FileNotFoundError("Prowler is not installed on this host.")
        ver = await self.get_version()
        with tempfile.TemporaryDirectory(prefix="flawhawk_prowler_") as tmpdir:
            args = build_prowler_command(
                self.binary,
                provider,
                target_path=target_path,
                services=services,
                checks=checks,
                compliance=compliance,
                severity=severity,
                output_dir=tmpdir,
                output_filename="flawhawk_prowler",
                aws_profile=aws_profile,
                gcp_project_id=gcp_project_id,
                extra_args=extra_args,
            )
            env_overrides = {"NO_COLOR": "1", "TERM": "dumb"}
            res = await run_managed_subprocess(
                ctx,
                args,
                cwd=tmpdir,
                timeout_sec=timeout_sec,
                tool_version=ver,
                env={**os.environ, **env_overrides},
            )
            json_files = sorted(Path(tmpdir).rglob("*.ocsf.json")) + sorted(Path(tmpdir).rglob("*.json"))
            records: List[ProwlerFindingRecord] = []
            seen_files = set()
            for jf in json_files:
                if jf in seen_files:
                    continue
                seen_files.add(jf)
                records.extend(parse_prowler_json(jf.read_text(encoding="utf-8", errors="ignore"), default_provider=provider))
            return res, records
