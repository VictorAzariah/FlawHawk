"""
Cloud Security Assessment Service:
- DNS/CNAME cloud service correlation (AWS, Azure, GCP, CDNs)
- Strictly metadata-only posture checks on explicitly in-scope cloud storage URLs
  (never downloads, enumerates contents of, modifies, or brute-forces third-party storage)
- Trivy integration for local container images, repositories, and IaC misconfigurations
"""

from __future__ import annotations

import asyncio
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import httpx

from app.adapters.trivy_adapter import TrivyAdapter
from app.core.rate_limiter import HostRateGovernor
from app.core.scope_engine import ScopeEngine
from app.core.task_engine import TaskContext
from app.services.discovery import resolve_dns_records

CLOUD_CNAME_PATTERNS = [
    ("AWS S3", "s3.amazonaws.com"),
    ("AWS CloudFront", "cloudfront.net"),
    ("AWS ELB / ALB", "elb.amazonaws.com"),
    ("AWS API Gateway", "execute-api."),
    ("Azure Blob Storage", "blob.core.windows.net"),
    ("Azure App Service", "azurewebsites.net"),
    ("Azure Traffic Manager / CDN", "azureedge.net"),
    ("Google Cloud Storage", "storage.googleapis.com"),
    ("Google Cloud Run / App Engine", "run.app"),
    ("Cloudflare", "cloudflare.net"),
    ("Fastly CDN", "fastly.net"),
]


def detect_cloud_provider_from_hostname(hostname: str) -> Optional[str]:
    low = hostname.lower()
    for provider, marker in CLOUD_CNAME_PATTERNS:
        if marker in low:
            return provider
    return None


class CloudAssessor:
    """Performs scoped cloud metadata checks, DNS/CNAME cloud correlation, and Trivy scans."""

    def __init__(self, scope_engine: ScopeEngine, rate_governor: HostRateGovernor) -> None:
        self.scope_engine = scope_engine
        self.rate_governor = rate_governor

    async def inspect_domain_cloud_dns(self, domain: str) -> Dict[str, Any]:
        records = await asyncio.to_thread(resolve_dns_records, domain)
        matches: List[Dict[str, str]] = []
        for cname in records.get("CNAME") or []:
            provider = detect_cloud_provider_from_hostname(cname)
            if provider:
                matches.append({"domain": domain, "cname": cname, "provider": provider})
        return {"domain": domain, "records": records, "cloud_indicators": matches}

    async def check_scoped_storage_metadata(
        self,
        ctx: Optional[TaskContext],
        project_id: str,
        storage_url: str,
    ) -> Dict[str, Any]:
        """
        Metadata-only posture check (HEAD / limited headers) on an explicitly scoped storage URL.
        Never downloads files, enumerates bucket keys, or probes third-party unapproved buckets.
        """
        parsed = urlparse(storage_url)
        host = parsed.hostname or ""
        chk = self.scope_engine.check_target(project_id, storage_url, "cloud_metadata")
        if not chk.allowed:
            return {
                "url": storage_url,
                "checked": False,
                "reason": f"Blocked by scope engine: {chk.reason}",
                "findings": [],
            }

        provider = detect_cloud_provider_from_hostname(host) or "Custom/Unknown Cloud Storage"
        findings: List[Dict[str, Any]] = []
        async with self.rate_governor.throttle(host, per_host_rps=1.0):
            async with httpx.AsyncClient(verify=True, follow_redirects=False, timeout=8.0) as client:
                # HEAD check first; only inspect headers/status — never download bucket objects
                resp = await client.head(storage_url)

        headers_lower = {k.lower(): v for k, v in resp.headers.items()}
        if resp.status_code == 200:
            findings.append({
                "title": f"Scoped Cloud Storage Endpoint Returns HTTP 200 on Metadata Check ({provider})",
                "severity": "high",
                "confidence": "medium",
                "cwe": "CWE-284",
                "affected_endpoint": storage_url,
                "evidence": f"HEAD {storage_url} returned HTTP 200 (headers: {list(headers_lower.keys())[:8]}). Verify public-access policy.",
                "description": "An explicitly scoped cloud storage endpoint responded with HTTP 200 to an unauthenticated HEAD check.",
                "recommended_fix": "Verify bucket/container ACLs and enforce Block Public Access policies if data is not intended to be public.",
            })
        elif parsed.scheme == "http":
            findings.append({
                "title": "Cloud Storage Endpoint Configured Over Unencrypted HTTP",
                "severity": "medium",
                "confidence": "high",
                "cwe": "CWE-319",
                "affected_endpoint": storage_url,
                "evidence": f"URL scheme is HTTP ({storage_url}), status={resp.status_code}.",
                "description": "Cloud storage endpoint uses cleartext HTTP instead of HTTPS.",
                "recommended_fix": "Require HTTPS-only transport policies on the storage account/bucket.",
            })

        return {
            "url": storage_url,
            "provider": provider,
            "checked": True,
            "status_code": resp.status_code,
            "headers": dict(resp.headers),
            "findings": findings,
        }

    async def run_trivy_assessment(
        self,
        ctx: Optional[TaskContext],
        target_type: str,
        target: str,
        custom_trivy_path: Optional[str] = None,
        *,
        extra_args: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        from app.adapters.trivy_adapter import TrivyFindingRecord
        from app.config import REDIS_URL

        adapter = TrivyAdapter(custom_trivy_path)
        if not adapter.is_available():
            # Offload to Docker worker-cloud via Celery/Redis when running in distributed compose mode
            if REDIS_URL and ctx is not None:
                try:
                    from app.core.celery_app import celery_cloud_trivy

                    ctx.log(f"Dispatching Trivy ({target_type}) scan for {target} to worker-cloud queue.")
                    remote = await asyncio.to_thread(
                        lambda: celery_cloud_trivy.apply_async(
                            args=("distributed", target_type, target),
                            kwargs={"extra_args": extra_args},
                            queue="cloud",
                        ).get(timeout=300)
                    )
                    recs = [TrivyFindingRecord(**r) for r in (remote.get("records") or [])]
                    return {
                        "installed": bool(remote.get("installed")),
                        "target": target,
                        "exit_code": 0 if remote.get("installed") else 1,
                        "records": recs,
                        "error": remote.get("error"),
                    }
                except Exception as exc:
                    return {
                        "installed": False,
                        "target": target,
                        "error": f"Remote worker-cloud Trivy dispatch failed: {exc}",
                        "records": [],
                    }
            return {
                "installed": False,
                "target": target,
                "error": "Trivy is not installed. Install Trivy (winget install AquaSecurity.Trivy or apt install trivy) to run container/IaC scans.",
                "records": [],
            }
        res, records = await adapter.scan(ctx, target_type, target, extra_args=extra_args)
        return {
            "installed": True,
            "target": target,
            "exit_code": res.exit_code,
            "records": records,
        }

    async def run_prowler_assessment(
        self,
        ctx: Optional[TaskContext],
        provider: str = "iac",
        *,
        target_path: str = "",
        services: Optional[List[str]] = None,
        compliance: str = "",
        aws_profile: str = "",
        gcp_project_id: str = "",
        approve_live_cloud: bool = False,
        custom_prowler_path: Optional[str] = None,
        extra_args: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Execute Prowler v5 CSPM/IaC assessment locally or via Docker worker-cloud queue."""
        from app.adapters.prowler_adapter import ProwlerAdapter, ProwlerFindingRecord
        from app.config import REDIS_URL

        prov = (provider or "iac").strip().lower()
        if prov != "iac" and not approve_live_cloud:
            return {
                "installed": False,
                "provider": prov,
                "blocked": True,
                "error": f"Live Prowler '{prov}' cloud audit requires explicit authorization (`approve_live_cloud_prowler=true`).",
                "records": [],
            }

        adapter = ProwlerAdapter(custom_prowler_path)
        if not adapter.is_available():
            if REDIS_URL and ctx is not None:
                try:
                    from app.core.celery_app import celery_cloud_prowler

                    ctx.log(f"Dispatching Prowler ({prov}) audit to worker-cloud queue.")
                    remote = await asyncio.to_thread(
                        lambda: celery_cloud_prowler.apply_async(
                            args=(prov,),
                            kwargs={
                                "target_path": target_path or "/app/docker",
                                "services": services,
                                "compliance": compliance,
                                "aws_profile": aws_profile,
                                "gcp_project_id": gcp_project_id,
                                "extra_args": extra_args,
                            },
                            queue="cloud",
                        ).get(timeout=450)
                    )
                    recs = [ProwlerFindingRecord(**r) for r in (remote.get("records") or [])]
                    return {
                        "installed": bool(remote.get("installed")),
                        "provider": prov,
                        "exit_code": int(remote.get("exit_code", 0 if remote.get("installed") else 1)),
                        "tool_version": str(remote.get("tool_version", "")),
                        "command_str": str(remote.get("command_str", "")),
                        "records": recs,
                        "error": remote.get("error") or remote.get("stderr") or "",
                    }
                except Exception as exc:
                    return {
                        "installed": False,
                        "provider": prov,
                        "error": f"Remote worker-cloud Prowler dispatch failed: {exc}",
                        "records": [],
                    }
            return {
                "installed": False,
                "provider": prov,
                "error": "Prowler is not installed locally. Use Docker worker-cloud or install inside isolated virtualenv: python3 -m venv .venv_prowler && .venv_prowler/bin/pip install prowler==5.55.0",
                "records": [],
            }

        res, records = await adapter.scan(
            ctx,
            prov,
            target_path=target_path,
            services=services,
            compliance=compliance,
            aws_profile=aws_profile,
            gcp_project_id=gcp_project_id,
            extra_args=extra_args,
        )
        return {
            "installed": True,
            "provider": prov,
            "exit_code": res.exit_code,
            "tool_version": res.tool_version,
            "command_str": res.command_str,
            "records": records,
            "error": (res.stderr or "")[-400:] if res.exit_code not in (0, 3) else "",
        }
