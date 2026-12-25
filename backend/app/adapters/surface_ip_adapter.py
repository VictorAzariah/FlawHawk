"""
Adapter for VictorAzariah/surface-ip-inventory (passive external asset OSINT CLI).
Supports free keyless providers (urlscan, crtsh, hackertarget, certspotter) and optional
user-supplied API-key providers (shodan, fofa, censys, zoomeye) via ephemeral env vars.
"""

from __future__ import annotations

import ipaddress
import json
import os
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.adapters.base import ExecutionResult, probe_version, run_managed_subprocess
from app.config import find_executable, venv_script_candidates
from app.core.task_engine import TaskContext

ALLOWED_PROVIDERS = {
    "shodan",
    "fofa",
    "censys",
    "zoomeye",
    "urlscan",
    "hackertarget",
    "crtsh",
    "certspotter",
}
FREE_PROVIDERS = ("urlscan", "crtsh", "hackertarget", "certspotter")


def find_surface_ip_inventory(custom_path: Optional[str] = None) -> Optional[str]:
    extras = [Path(custom_path)] if custom_path else []
    extras.extend(venv_script_candidates(["surface-ip-inventory"]))
    extras.extend([
        Path("/opt/surface-ip-venv/bin/surface-ip-inventory"),
        Path("/usr/local/bin/surface-ip-inventory"),
        Path("/usr/bin/surface-ip-inventory"),
    ])
    return find_executable(["surface-ip-inventory", "surface-ip-inventory.exe"], extras, prefer_extras=True)


def parse_ips_file(ips_path: Path) -> List[str]:
    if not ips_path.is_file():
        return []
    out: List[str] = []
    seen: set[str] = set()
    for line in ips_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        token = line.strip()
        if not token or token.startswith("#"):
            continue
        try:
            norm = str(ipaddress.ip_address(token))
        except ValueError:
            continue
        if norm not in seen:
            seen.add(norm)
            out.append(norm)
    return out


class SurfaceIpInventoryAdapter:
    """Wrapper around `surface-ip-inventory` CLI with strict scope.json filtering & key redaction."""

    def __init__(self, custom_path: Optional[str] = None) -> None:
        self.binary = find_surface_ip_inventory(custom_path)

    def is_available(self) -> bool:
        return self.binary is not None

    async def status(self) -> Dict[str, Any]:
        if not self.binary:
            return {"installed": False, "path": None, "version": None, "free_providers": list(FREE_PROVIDERS)}
        ver = await probe_version(self.binary, ["--version"])
        return {
            "installed": True,
            "path": self.binary,
            "version": ver or "installed",
            "free_providers": list(FREE_PROVIDERS),
            "supported_providers": sorted(ALLOWED_PROVIDERS),
        }

    async def collect(
        self,
        ctx: Optional[TaskContext],
        *,
        providers: List[str],
        query: str,
        scope_domains: Optional[List[str]] = None,
        scope_cidrs: Optional[List[str]] = None,
        max_results: int = 100,
        api_keys: Optional[Dict[str, str]] = None,
        timeout_sec: float = 120.0,
    ) -> tuple[ExecutionResult, List[str]]:
        if not self.binary:
            raise FileNotFoundError("surface-ip-inventory is not installed.")
        clean_provs = [p.strip().lower() for p in providers if p.strip().lower() in ALLOWED_PROVIDERS]
        if not clean_provs:
            raise ValueError("Select at least one valid surface-ip-inventory provider.")
        clean_query = (query or "").strip()
        if not clean_query:
            raise ValueError("A search query or domain is required.")

        env = dict(os.environ)
        redact_vals: List[str] = []
        key_env_map = {
            "shodan_api_key": "SHODAN_API_KEY",
            "fofa_key": "FOFA_KEY",
            "fofa_email": "FOFA_EMAIL",
            "censys_api_token": "CENSYS_API_TOKEN",
            "censys_api_id": "CENSYS_API_ID",
            "censys_api_secret": "CENSYS_API_SECRET",
            "zoomeye_api_key": "ZOOMEYE_API_KEY",
        }
        for k, env_name in key_env_map.items():
            val = str((api_keys or {}).get(k) or "").strip()
            if val:
                env[env_name] = val
                redact_vals.append(val)

        ver = (await probe_version(self.binary, ["--version"])) or "installed"
        with tempfile.TemporaryDirectory(prefix="flawhawk_surface_ip_") as tmpdir:
            tmp = Path(tmpdir)
            out_ips = tmp / "ips.txt"
            scope_data: Dict[str, List[str]] = {}
            valid_cidrs = []
            for c in scope_cidrs or []:
                try:
                    net = ipaddress.ip_network(c.strip(), strict=False)
                    if (net.version == 4 and net.prefixlen >= 8) or (net.version == 6 and net.prefixlen >= 16):
                        valid_cidrs.append(str(net))
                except ValueError:
                    continue
            valid_doms = [d.strip().lower().lstrip("*.") for d in (scope_domains or []) if d.strip() and "." in d]
            if valid_cidrs:
                scope_data["cidrs"] = sorted(set(valid_cidrs))
            if valid_doms:
                scope_data["domains"] = sorted(set(valid_doms))

            args = [
                self.binary,
                "--no-banner",
                "collect",
                "--authorized",
                "--max-results",
                str(max(10, min(int(max_results), 500))),
                "--output",
                str(out_ips),
            ]
            if len(clean_provs) == 1:
                args.extend(["--provider", clean_provs[0], "--query", clean_query])
            else:
                args.extend(["--providers", ",".join(clean_provs)])
                for p in clean_provs:
                    args.extend([f"--{p}-query", clean_query])

            if scope_data:
                scope_file = tmp / "scope.json"
                scope_file.write_text(json.dumps(scope_data, indent=2), encoding="utf-8")
                args.extend(["--scope", str(scope_file)])

            res = await run_managed_subprocess(
                ctx,
                args,
                cwd=tmpdir,
                timeout_sec=timeout_sec,
                tool_version=ver,
                env=env,
                redact_values=redact_vals or None,
            )
            ips = parse_ips_file(out_ips)
            return res, ips
