"""
Integrated EndpointGalaxy v4.12.0 (MIT License) adapter.
Executes EndpointGalaxy directly from the bundled Python module in passive-first mode
or approval-gated active recon inside the Red Team Reconnaissance workflow.
"""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

from app.core.task_engine import TaskContext


def find_endpoint_galaxy(custom_path: Optional[str] = None) -> Optional[str]:
    if custom_path and Path(custom_path).is_file():
        return str(Path(custom_path).resolve())
    try:
        import endpointgalaxy  # noqa: F401
        return str(Path(endpointgalaxy.__file__).resolve())
    except ImportError:
        return None


def build_passive_endpoint_galaxy_command(tool_path: str, domain: str, company_name: str = "") -> List[str]:
    prefix = [sys.executable, "-m", "endpointgalaxy"] if "endpointgalaxy" in tool_path else [tool_path]
    args = prefix + [
        domain,
        "--mode",
        "subdomains",
        "--no-external-tools",
        "--no-amass-active",
        "--no-findomain",
        "--no-port-scan",
        "--no-crawl",
        "--no-js-secrets",
        "--no-zone-transfer",
        "--no-bruteforce",
        "--no-permutations",
        "--no-recon",
        "--json",
    ]
    if company_name.strip():
        args.extend(["--company", company_name.strip()])
    return args


class EndpointGalaxyAdapter:
    """In-process & CLI integration wrapper for EndpointGalaxy v4.12.0."""

    def __init__(self, custom_path: Optional[str] = None) -> None:
        self.binary = find_endpoint_galaxy(custom_path)

    def is_available(self) -> bool:
        return self.binary is not None

    async def get_version(self) -> str:
        try:
            from endpointgalaxy.__version__ import __version__
            return str(__version__)
        except ImportError:
            return "not_installed"

    async def run_discovery(
        self,
        ctx: Optional[TaskContext],
        domain: str,
        *,
        company_name: str = "",
        mode: str = "subdomains",
        allow_active: bool = False,
        strict_scope: bool = True,
        wordlist_path: str = "",
        timeout_sec: float = 12.0,
    ) -> Dict[str, Any]:
        """
        Execute bundled EndpointGalaxy engine inside an isolated temp output workspace
        and parse its structured JSON report + categorized subdomain outputs.
        """
        from endpointgalaxy.engine import execute_scan
        from endpointgalaxy.utils import DiagnosticLogger

        with tempfile.TemporaryDirectory(prefix="flawhawk_eg_") as tmpdir:
            out_dir = Path(tmpdir) / "eg_out"
            args = SimpleNamespace(
                mode=mode if mode in ("subdomains", "endpoints", "both") else "subdomains",
                company=company_name,
                output=str(out_dir),
                alive=False,
                threads=5,
                domain_concurrency=4,
                timeout=timeout_sec,
                retries=1,
                dns_timeout=4.0,
                no_external_tools=not allow_active,
                no_amass_passive=True,
                no_amass_active=not allow_active,
                no_assetfinder=True,
                no_subfinder=True,
                no_findomain=True,
                no_passive_apis=False,
                no_recon=not allow_active,
                no_whois=not allow_active,
                no_dns_audit=not allow_active,
                no_reverse_ip=True,
                no_emails=not allow_active,
                no_github_recon=not allow_active,
                no_management=True,
                no_extended_passive=not allow_active,
                no_port_scan=True,  # FlawHawk owns scoped Nmap port scanning
                nmap_max_hosts=0,
                nmap_timeout=0,
                no_zone_transfer=not allow_active,
                no_bruteforce=not allow_active,
                wordlist=wordlist_path,
                no_permutations=True,
                no_asn=False,
                dnsx_verify=False,
                no_dns_verify=False,
                no_http_probe=not allow_active,
                no_takeover=False,
                no_robots=not allow_active,
                no_wayback=False,
                no_commoncrawl=False,
                no_crawl=not allow_active,
                crawl_depth=2,
                crawl_max_pages=40,
                no_js_secrets=not allow_active,
                js_max_files=40,
                dir_scan="",  # FlawHawk owns PathPlunderer directory discovery
                dir_wordlist="",
                dir_max_targets=5,
                dir_timeout=120,
                cc_index="",
                include_unresolved=True,
                strict_scope=strict_scope,
                skip_preflight=True,
                offline=False,
                quiet=True,
                json=True,
                resume=False,
                resolvers=None,
                otx_limit=100,
                urlscan_limit=100,
                no_color=True,
                verbose=False,
                debug=False,
            )
            if ctx:
                ctx.update(
                    executed_command=(
                        f"internal:endpointgalaxy.execute_scan({domain}, mode={args.mode}, "
                        f"company={company_name!r}, allow_active={allow_active})"
                    ),
                    tool_version=await self.get_version(),
                )
                ctx.log(f"Running bundled EndpointGalaxy v{await self.get_version()} on {domain} (allow_active={allow_active})")

            logger = DiagnosticLogger(quiet=True)
            exit_code = await asyncio.to_thread(execute_scan, domain, args, {}, logger)
            report_path = out_dir / "report.json"
            parsed: Dict[str, Any] = {}
            if report_path.is_file():
                parsed = json.loads(report_path.read_text(encoding="utf-8", errors="ignore"))

            sub_bucket = parsed.get("subdomains") or {}
            resolved = sub_bucket.get("valid_resolved") or []
            unresolved = sub_bucket.get("valid_unresolved") or []
            wildcards = sub_bucket.get("potential_wildcard") or []
            takeovers = parsed.get("takeover_findings") or []
            endpoints_info = parsed.get("endpoints") or {}
            sensitive = endpoints_info.get("sensitive_findings") or parsed.get("sensitive_findings") or []

            all_subs = sorted({
                *(r.get("domain", "") for r in resolved),
                *(r.get("domain", "") for r in unresolved),
            } - {""})

            return {
                "exit_code": exit_code,
                "version": await self.get_version(),
                "subdomains": all_subs,
                "resolved": resolved,
                "unresolved": unresolved,
                "wildcards": wildcards,
                "takeover_findings": takeovers,
                "sensitive_findings": sensitive,
                "js_secrets": endpoints_info.get("js_secrets") or [],
                "file_paths": endpoints_info.get("file_paths") or [],
                "highlights": parsed.get("potentially_vulnerable_or_interesting") or [],
                "recon": parsed.get("recon") or {},
                "endpoints": endpoints_info,
                "html_report_generated": (out_dir / "report.html").is_file(),
                "raw_report": parsed,
            }

    async def run_passive(
        self,
        ctx: Optional[TaskContext],
        domain: str,
        company_name: str = "",
    ) -> tuple[None, List[str]]:
        res = await self.run_discovery(ctx, domain, company_name=company_name, mode="subdomains", allow_active=False)
        return None, res["subdomains"]
