"""
OWASP OFFAT (API Security Assessment) Adapter:
- Spec-only offline OpenAPI / Swagger v2 & v3 static analysis (safe default)
- Source-code API route inventory discovery where a local repository path is supplied
- Explicitly approval-gated live API assessment using installed `offat` CLI with JSON output parsing
"""

from __future__ import annotations

import json
import platform
import re
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin

import httpx

from app.adapters.base import ExecutionResult, probe_version, run_managed_subprocess
from app.config import find_executable, venv_script_candidates
from app.core.task_engine import TaskContext


def find_offat(custom_path: Optional[str] = None) -> Optional[str]:
    extras = [Path(custom_path)] if custom_path else []
    extras.extend(venv_script_candidates(["offat", "offat-platform"]))
    extras.extend([Path("/usr/local/bin/offat"), Path("/usr/bin/offat")])
    return find_executable(["offat", "offat.exe", "offat-platform"], extras, prefer_extras=True)


def _extract_openapi_spec_findings(spec: Dict[str, Any], source_label: str) -> Dict[str, Any]:
    """Perform deterministic static OpenAPI/Swagger security hygiene & endpoint inventory analysis."""
    paths = spec.get("paths") if isinstance(spec.get("paths"), dict) else {}
    components = spec.get("components") if isinstance(spec.get("components"), dict) else {}
    sec_defs = spec.get("securityDefinitions") or components.get("securitySchemes") or {}
    global_security = spec.get("security") or []

    endpoints: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []
    unauthenticated_mutating: List[str] = []
    sensitive_unauth_reads: List[str] = []

    for route, methods in paths.items():
        if not isinstance(methods, dict):
            continue
        for method, meta in methods.items():
            m_low = str(method).lower()
            if m_low not in ("get", "post", "put", "patch", "delete", "head", "options"):
                continue
            op = meta if isinstance(meta, dict) else {}
            op_security = op.get("security")
            effective_sec = global_security if op_security is None else op_security
            has_auth = bool(effective_sec)
            endpoints.append({
                "path": str(route),
                "method": m_low.upper(),
                "summary": str(op.get("summary", ""))[:120],
                "authenticated": has_auth,
                "parameters_count": len(op.get("parameters") or []) + (1 if op.get("requestBody") else 0),
            })
            low_route = str(route).lower()
            if not has_auth:
                if m_low in ("post", "put", "patch", "delete") and not any(x in low_route for x in ("login", "auth", "token", "register", "health")):
                    unauthenticated_mutating.append(f"{m_low.upper()} {route}")
                elif any(x in low_route for x in ("admin", "user", "account", "secret", "key", "config", "export", "debug")):
                    sensitive_unauth_reads.append(f"{m_low.upper()} {route}")

    if not sec_defs and endpoints:
        findings.append({
            "title": "OpenAPI Specification Defines No Authentication Security Schemes",
            "severity": "medium",
            "confidence": "high",
            "cwe": "CWE-306",
            "owasp_category": "API2:2023 Broken Authentication",
            "evidence": f"Spec '{source_label}' defines {len(endpoints)} endpoint operation(s) with 0 global securitySchemes/securityDefinitions.",
            "affected_endpoint": source_label,
            "description": "The analyzed OpenAPI/Swagger specification does not declare security schemes for its documented endpoints.",
            "recommended_fix": "Define explicit OAuth2/JWT/API-key securitySchemes and enforce authentication across protected API routes.",
            "detection_tool": "offat_spec_analyzer",
        })

    if unauthenticated_mutating:
        findings.append({
            "title": "OpenAPI State-Changing Endpoints Lack Security Requirement",
            "severity": "medium",
            "confidence": "medium",
            "cwe": "CWE-862",
            "owasp_category": "API5:2023 Broken Function Level Authorization",
            "evidence": f"{len(unauthenticated_mutating)} state-changing route(s) without security requirement: {', '.join(unauthenticated_mutating[:8])}",
            "affected_endpoint": source_label,
            "description": "POST/PUT/PATCH/DELETE API operations appear in the OpenAPI schema without route or global security enforcement.",
            "recommended_fix": "Require explicit authorization middleware and document security blocks on all mutating API endpoints.",
            "detection_tool": "offat_spec_analyzer",
        })

    if sensitive_unauth_reads:
        findings.append({
            "title": "OpenAPI Sensitive Resource Endpoints Missing Security Requirement",
            "severity": "medium",
            "confidence": "medium",
            "cwe": "CWE-284",
            "owasp_category": "API1:2023 Broken Object Level Authorization",
            "evidence": f"Sensitive route(s) lacking declared security: {', '.join(sensitive_unauth_reads[:8])}",
            "affected_endpoint": source_label,
            "description": "Privileged-sounding API paths (users/admin/config) lack documented authentication requirements.",
            "recommended_fix": "Enforce object-level and role-level authorization checks and require authentication tokens.",
            "detection_tool": "offat_spec_analyzer",
        })

    return {
        "source": source_label,
        "title": str((spec.get("info") or {}).get("title", "OpenAPI Spec")),
        "version": str((spec.get("info") or {}).get("version", "")),
        "security_schemes": list(sec_defs.keys()) if isinstance(sec_defs, dict) else [],
        "endpoints_count": len(endpoints),
        "endpoints": endpoints,
        "findings": findings,
    }


def scan_source_routes_static(repo_dir: str) -> Dict[str, Any]:
    """Safely extract FastAPI / Flask / Express route definitions from a local source tree without executing code."""
    root = Path(repo_dir)
    if not root.is_dir():
        return {"error": f"Source directory not found: {repo_dir}", "routes": [], "findings": []}

    route_re = re.compile(
        r"""@(?:app|router|bp|[a-z_]*router)\.(get|post|put|patch|delete|api_route)\(\s*['"]([^'"]+)['"]""",
        re.IGNORECASE,
    )
    js_re = re.compile(
        r"""(?:app|router)\.(get|post|put|patch|delete)\(\s*['"]([^'"]+)['"]""",
        re.IGNORECASE,
    )
    routes: List[Dict[str, str]] = []
    scanned_files = 0
    for ext in ("*.py", "*.js", "*.ts"):
        for fpath in root.rglob(ext):
            if any(skip in fpath.parts for skip in (".git", "node_modules", ".venv", "__pycache__", "dist", "build")):
                continue
            if fpath.stat().st_size > 1_000_000:
                continue
            scanned_files += 1
            text = fpath.read_text(encoding="utf-8", errors="ignore")
            rx = route_re if fpath.suffix == ".py" else js_re
            for m in rx.finditer(text):
                routes.append({
                    "method": m.group(1).upper(),
                    "path": m.group(2),
                    "file": str(fpath.relative_to(root)),
                })
                if len(routes) >= 400:
                    break
            if len(routes) >= 400:
                break

    return {"source_dir": str(root), "files_scanned": scanned_files, "routes": routes, "findings": []}


def parse_offat_json_output(raw_text: str, base_url: str) -> List[Dict[str, Any]]:
    """Parse OWASP OFFAT JSON report entries into FlawHawk finding candidates."""
    findings: List[Dict[str, Any]] = []
    if not raw_text.strip():
        return findings
    try:
        payload = json.loads(raw_text)
    except json.JSONDecodeError:
        return findings

    items = payload if isinstance(payload, list) else (payload.get("results") or [])
    for entry in items:
        if not isinstance(entry, dict):
            continue
        is_vuln = entry.get("result") is False or bool(entry.get("vulnerable")) or str(entry.get("status", "")).lower() in ("fail", "vulnerable")
        if not is_vuln:
            continue
        test_name = str(entry.get("test_name") or entry.get("name") or "API Security Weakness")
        endpoint = str(entry.get("endpoint") or entry.get("url") or base_url)
        method = str(entry.get("method") or "GET").upper()
        status_code = entry.get("status_code") or entry.get("response_status_code") or ""
        findings.append({
            "title": f"OWASP OFFAT: {test_name}",
            "severity": "medium",
            "confidence": "medium",
            "cwe": "CWE-284",
            "owasp_category": "API1:2023 Broken Object Level Authorization",
            "evidence": f"{method} {endpoint} | HTTP Status: {status_code} | Detail: {str(entry.get('response_body', entry.get('details', '')))[:400]}",
            "affected_endpoint": urljoin(base_url.rstrip("/") + "/", endpoint.lstrip("/")) if not endpoint.startswith("http") else endpoint,
            "description": f"OWASP OFFAT API test '{test_name}' flagged an authorization or validation response anomaly.",
            "recommended_fix": "Verify BOLA/BFLA object ownership checks, strict authentication enforcement, and response schema filtering.",
            "detection_tool": "offat",
        })
    return findings


class OffatAdapter:
    """Adapter integrating OWASP OFFAT spec analysis and approval-gated API assessment."""

    def __init__(self, custom_path: Optional[str] = None) -> None:
        self.binary = find_offat(custom_path)

    def is_available(self) -> bool:
        return self.binary is not None

    async def get_version(self) -> str:
        import importlib.metadata
        try:
            return importlib.metadata.version("offat")
        except Exception:
            if not self.binary:
                return "not_installed"
            return (await probe_version(self.binary, ["--version"])) or "installed"

    async def analyze_spec_url_or_dict(
        self,
        *,
        spec_dict: Optional[Dict[str, Any]] = None,
        spec_url: Optional[str] = None,
        base_url: str = "",
        proxy_url: str = "",
    ) -> Dict[str, Any]:
        if spec_dict is None and spec_url:
            client_kw: Dict[str, Any] = {"verify": False, "timeout": 10.0}
            if proxy_url:
                client_kw["proxy"] = proxy_url
            async with httpx.AsyncClient(**client_kw) as client:
                r = await client.get(spec_url)
                r.raise_for_status()
                spec_dict = r.json()
        if not spec_dict:
            return {"endpoints_count": 0, "endpoints": [], "findings": []}
        return _extract_openapi_spec_findings(spec_dict, spec_url or base_url or "openapi.json")

    def build_live_command(
        self,
        spec_file: str,
        server_url: str,
        output_file: str,
        *,
        rate_limit_rps: float = 2.0,
    ) -> List[str]:
        if not self.binary:
            raise FileNotFoundError("OWASP OFFAT binary is not installed.")
        safe_rps = max(1, min(int(round(rate_limit_rps)), 10))
        return [
            self.binary,
            "-f",
            spec_file,
            "--server",
            server_url,
            "-o",
            output_file,
            "-of",
            "json",
            "-rl",
            str(safe_rps),
        ]

    async def run_live_assessment(
        self,
        ctx: Optional[TaskContext],
        spec_dict: Dict[str, Any],
        target_url: str,
        *,
        explicit_approval: bool = False,
        rate_limit_rps: float = 2.0,
        timeout_sec: float = 180.0,
    ) -> Dict[str, Any]:
        spec_analysis = _extract_openapi_spec_findings(spec_dict, target_url)
        if not explicit_approval:
            return {
                "executed_live": False,
                "reason": "Live OFFAT API testing requires explicit authorization confirmation.",
                "spec_analysis": spec_analysis,
                "findings": spec_analysis["findings"],
                "execution": None,
            }
        if not self.binary:
            return {
                "executed_live": False,
                "reason": "OWASP OFFAT CLI binary not installed; returning static OpenAPI security analysis.",
                "spec_analysis": spec_analysis,
                "findings": spec_analysis["findings"],
                "execution": None,
            }

        ver = await self.get_version()
        with tempfile.TemporaryDirectory(prefix="flawhawk_offat_") as tmpdir:
            spec_path = Path(tmpdir) / "openapi.json"
            out_path = Path(tmpdir) / "offat_out.json"
            spec_path.write_text(json.dumps(spec_dict), encoding="utf-8")
            cmd = self.build_live_command(str(spec_path), target_url, str(out_path), rate_limit_rps=rate_limit_rps)
            res = await run_managed_subprocess(ctx, cmd, cwd=tmpdir, timeout_sec=timeout_sec, tool_version=ver)
            live_findings: List[Dict[str, Any]] = []
            if out_path.is_file():
                live_findings = parse_offat_json_output(out_path.read_text(encoding="utf-8", errors="ignore"), target_url)
            elif res.stdout.strip().startswith("{") or res.stdout.strip().startswith("["):
                live_findings = parse_offat_json_output(res.stdout, target_url)
            return {
                "executed_live": True,
                "spec_analysis": spec_analysis,
                "findings": spec_analysis["findings"] + live_findings,
                "execution": res,
            }
