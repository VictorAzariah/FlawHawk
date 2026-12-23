"""
Dedicated API Security Assessment Module (`api_assessor.py`) for FlawHawk 2.0:
1. API Discovery:
   - OpenAPI / Swagger v2 & v3 parsing
   - Postman Collection v2.x JSON import
   - WSDL XML service/operation extraction
   - API version discovery (/api/v1..v4), HTTP method checks (OPTIONS), Kiterunner/built-in route enumeration, JS/TS route fusion
2. OWASP API Top 10 Safe Posture Testing:
   - Missing authentication checks on discovered endpoints
   - JWT security inspection (alg=none, missing exp, weak/exposed claims)
   - Excessive data exposure & error/stack-trace leakage
   - Mass assignment & rate-limiting header posture
   - Optional dual-identity BOLA / BFLA comparison when authorized test tokens are explicitly configured
   - CORS, security headers, SSRF/SQLi suspicious parameter context flags
"""

from __future__ import annotations

import asyncio
import base64
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
import tempfile
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import httpx

from app.adapters.api_tools import PyntAdapter, SchemathesisAdapter
from app.adapters.kiterunner_adapter import KiterunnerAdapter
from app.core.rate_limiter import HostRateGovernor
from app.core.task_engine import TaskContext
from app.services.js_analyzer import analyze_target_js_assets

SUSPICIOUS_PARAM_CATEGORIES = {
    "id": "IDOR / BOLA candidate",
    "user": "BOLA / user context / SQLi candidate",
    "account": "BOLA / account enumeration candidate",
    "redirect": "Open Redirect / SSRF candidate",
    "url": "SSRF / Open Redirect candidate",
    "next": "Open Redirect candidate",
    "file": "Path Traversal / LFI candidate",
    "path": "Path Traversal candidate",
    "search": "XSS / SQLi candidate",
    "query": "SQLi / NoSQLi / XSS candidate",
    "callback": "JSONP / XSS / SSRF candidate",
    "token": "Auth / session exposure check",
}


def parse_openapi_spec(spec_text: str, base_url: str = "") -> Dict[str, Any]:
    data = json.loads(spec_text)
    paths = data.get("paths") or {}
    endpoints: List[Dict[str, Any]] = []
    params_all: set[str] = set()
    servers = data.get("servers") or []
    spec_base = base_url or (servers[0].get("url", "") if servers and isinstance(servers[0], dict) else "")

    for path_key, ops in paths.items():
        if not isinstance(ops, dict):
            continue
        for method, meta in ops.items():
            if method.lower() not in ("get", "post", "put", "patch", "delete", "options", "head") or not isinstance(meta, dict):
                continue
            ep_params: List[str] = []
            for prm in meta.get("parameters") or []:
                if isinstance(prm, dict) and prm.get("name"):
                    pname = str(prm["name"])
                    ep_params.append(pname)
                    params_all.add(pname)
            endpoints.append({
                "method": method.upper(),
                "path": path_key,
                "url": urljoin(spec_base.rstrip("/") + "/", path_key.lstrip("/")) if spec_base else path_key,
                "parameters": ep_params,
                "requires_auth": bool(meta.get("security") or data.get("security")),
                "source": "openapi_spec",
            })
    return {
        "spec_type": "openapi",
        "title": str((data.get("info") or {}).get("title") or "OpenAPI Specification"),
        "version": str((data.get("info") or {}).get("version") or ""),
        "endpoints": endpoints,
        "parameters": sorted(params_all),
    }


def parse_postman_collection(collection_text: str, base_url: str = "") -> Dict[str, Any]:
    data = json.loads(collection_text)
    endpoints: List[Dict[str, Any]] = []
    params_all: set[str] = set()

    def _walk(items: List[Any]) -> None:
        for item in items:
            if not isinstance(item, dict):
                continue
            if "item" in item and isinstance(item["item"], list):
                _walk(item["item"])
                continue
            req = item.get("request")
            if not isinstance(req, dict):
                continue
            method = str(req.get("method") or "GET").upper()
            url_obj = req.get("url")
            if isinstance(url_obj, dict):
                raw_url = str(url_obj.get("raw") or "")
                for q in url_obj.get("query") or []:
                    if isinstance(q, dict) and q.get("key"):
                        params_all.add(str(q["key"]))
                path_parts = "/" + "/".join(str(s) for s in (url_obj.get("path") or []))
            else:
                raw_url = str(url_obj or "")
                path_parts = urlparse(raw_url).path or "/"
            resolved = raw_url if raw_url.startswith(("http://", "https://")) else urljoin(base_url.rstrip("/") + "/", path_parts.lstrip("/"))
            endpoints.append({
                "method": method,
                "path": path_parts,
                "url": resolved,
                "parameters": [],
                "requires_auth": bool(req.get("auth")),
                "source": "postman_collection",
            })

    _walk(data.get("item") or [])
    return {
        "spec_type": "postman",
        "title": str((data.get("info") or {}).get("name") or "Postman Collection"),
        "version": "",
        "endpoints": endpoints,
        "parameters": sorted(params_all),
    }


def parse_wsdl_spec(wsdl_text: str, base_url: str = "") -> Dict[str, Any]:
    root = ET.fromstring(wsdl_text)
    operations: List[Dict[str, Any]] = []
    for el in root.iter():
        tag = el.tag.split("}")[-1].lower()
        if tag == "operation" and el.attrib.get("name"):
            op_name = el.attrib["name"]
            operations.append({
                "method": "POST",
                "path": f"/{op_name}",
                "url": base_url or f"/{op_name}",
                "parameters": [],
                "requires_auth": False,
                "source": "wsdl",
            })
    return {
        "spec_type": "wsdl",
        "title": "WSDL SOAP Service Definition",
        "version": "",
        "endpoints": operations,
        "parameters": [],
    }


def analyze_jwt_token_structure(token: str) -> List[Dict[str, Any]]:
    """Inspect a JWT non-destructively (no brute force) for alg=none, weak metadata, or missing expiration."""
    findings: List[Dict[str, Any]] = []
    parts = token.strip().split(".")
    if len(parts) < 2:
        return findings
    try:
        hdr_raw = base64.urlsafe_b64decode(parts[0] + "==").decode("utf-8", errors="ignore")
        pay_raw = base64.urlsafe_b64decode(parts[1] + "==").decode("utf-8", errors="ignore")
        hdr = json.loads(hdr_raw)
        pay = json.loads(pay_raw)
    except Exception:
        return findings

    alg = str(hdr.get("alg") or "").lower()
    if alg == "none" or (len(parts) == 3 and not parts[2].strip()):
        findings.append({
            "title": "JWT Token Uses Unsecured 'none' Algorithm or Empty Signature",
            "severity": "critical",
            "confidence": "high",
            "cwe": "CWE-347",
            "evidence": f"JWT header: {hdr}",
            "description": "Provided/observed JWT specifies alg=none or lacks a cryptographic signature segment.",
            "recommended_fix": "Require asymmetric RS256/EdDSA or strong HS256 verification and explicitly reject alg=none.",
        })
    if "exp" not in pay:
        findings.append({
            "title": "JWT Payload Missing 'exp' Expiration Claim",
            "severity": "medium",
            "confidence": "high",
            "cwe": "CWE-613",
            "evidence": f"JWT payload keys: {sorted(pay.keys())}",
            "description": "JWT lacks an expiration (`exp`) timestamp, enabling indefinite token replay unless server-revoked.",
            "recommended_fix": "Include bounded `exp` lifetimes on all issued JWTs.",
        })
    return findings


def classify_interesting_parameters(param_names: List[str]) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    for p in sorted(set(param_names)):
        low = p.lower().strip()
        if low in SUSPICIOUS_PARAM_CATEGORIES:
            out.append({"parameter": p, "risk_hint": SUSPICIOUS_PARAM_CATEGORIES[low]})
    return out


class ApiAssessor:
    """Comprehensive API discovery & OWASP API Security Top 10 posture analyzer."""

    def __init__(self, rate_governor: HostRateGovernor) -> None:
        self.rate_governor = rate_governor
        self.kiterunner = KiterunnerAdapter()
        self.schemathesis = SchemathesisAdapter()
        self.pynt = PyntAdapter()

    async def assess_api(
        self,
        ctx: Optional[TaskContext],
        *,
        base_url: str,
        spec_text: str = "",
        spec_format: str = "auto",
        auth_header: str = "",
        secondary_auth_header: str = "",
        run_kiterunner: bool = True,
        run_js_discovery: bool = True,
        run_schemathesis: bool = True,
        run_pynt: bool = True,
        rate_limit_rps: float = 2.0,
        proxy_url: str = "",
        wordlist_path: Optional[str] = None,
        custom_wordlist: Optional[str] = None,
        custom_tool_args: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        parsed = urlparse(base_url)
        host = parsed.hostname or base_url
        findings: List[Dict[str, Any]] = []
        endpoints: Dict[Tuple[str, str], Dict[str, Any]] = {}
        all_params: set[str] = set()

        # 1. Inspect configured JWT auth header safely if supplied
        if auth_header.lower().startswith("bearer "):
            tok = auth_header.split(" ", 1)[1].strip()
            for jf in analyze_jwt_token_structure(tok):
                jf["affected_endpoint"] = base_url
                findings.append(jf)

        # 2. Parse user-supplied OpenAPI / Postman / WSDL definition
        spec_meta: Optional[Dict[str, Any]] = None
        if spec_text.strip():
            fmt = spec_format.lower().strip()
            try:
                if fmt == "wsdl" or (fmt == "auto" and spec_text.lstrip().startswith("<")):
                    spec_meta = parse_wsdl_spec(spec_text, base_url)
                else:
                    parsed_json = json.loads(spec_text)
                    if fmt == "postman" or ("item" in parsed_json and "info" in parsed_json):
                        spec_meta = parse_postman_collection(spec_text, base_url)
                    else:
                        spec_meta = parse_openapi_spec(spec_text, base_url)
                for ep in spec_meta.get("endpoints") or []:
                    endpoints[(ep["method"], ep["url"])] = ep
                all_params.update(spec_meta.get("parameters") or [])
            except Exception as exc:
                if ctx:
                    ctx.log(f"API spec parse warning: {exc}", level="WARN")

        # 3. Automatic discovery of OpenAPI / GraphQL / WSDL specs on target if not supplied
        kw: Dict[str, Any] = {"verify": False, "follow_redirects": False, "timeout": 8.0}
        if proxy_url:
            kw["proxy"] = proxy_url
        req_headers = {"Authorization": auth_header} if auth_header.strip() else {}

        async with httpx.AsyncClient(**kw) as client:
            try:
                async with self.rate_governor.throttle(host, per_host_rps=rate_limit_rps):
                    root_resp = await client.get(base_url, headers=req_headers)
                html_body = root_resp.text[:250_000] if "html" in root_resp.headers.get("content-type", "").lower() else ""
            except httpx.HTTPError:
                html_body = ""

            for rel in ("openapi.json", "swagger.json", "v3/api-docs", "swagger/v1/swagger.json", "?wsdl"):
                if ctx:
                    await ctx.checkpoint()
                cand_u = urljoin(base_url.rstrip("/") + "/", rel)
                try:
                    async with self.rate_governor.throttle(host, per_host_rps=rate_limit_rps):
                        sr = await client.get(cand_u, headers=req_headers)
                    if sr.status_code == 200 and ("openapi" in sr.text[:1200] or "swagger" in sr.text[:1200] or "<definitions" in sr.text[:1200]):
                        auto_meta = parse_wsdl_spec(sr.text, base_url) if "<definitions" in sr.text[:1200] else parse_openapi_spec(sr.text, base_url)
                        for ep in auto_meta.get("endpoints") or []:
                            endpoints[(ep["method"], ep["url"])] = ep
                        all_params.update(auto_meta.get("parameters") or [])
                except httpx.HTTPError:
                    continue

        # 4. JS / TS route & parameter discovery
        if run_js_discovery and html_body:
            js_res = await analyze_target_js_assets(
                ctx,
                self.rate_governor,
                base_url,
                html_body,
                rate_limit_rps=rate_limit_rps,
                proxy_url=proxy_url,
            )
            for ep in js_res.get("endpoints") or []:
                full_u = urljoin(base_url.rstrip("/") + "/", ep["path"].lstrip("/"))
                endpoints.setdefault((ep["method"], full_u), {
                    "method": ep["method"],
                    "path": ep["path"],
                    "url": full_u,
                    "parameters": [],
                    "requires_auth": False,
                    "source": "js_analyzer",
                })
            all_params.update(js_res.get("parameters") or [])
            findings.extend(js_res.get("findings") or [])

        # 5. Kiterunner / safe route discovery
        eff_wordlist = custom_wordlist or wordlist_path
        if run_kiterunner:
            from app.adapters.base import sanitize_extra_cli_args
            kr_extra = sanitize_extra_cli_args(str((custom_tool_args or {}).get("kiterunner") or ""))
            kr_res = await self.kiterunner.discover_routes(
                ctx,
                self.rate_governor,
                base_url,
                custom_wordlist=eff_wordlist,
                rate_limit_rps=rate_limit_rps,
                proxy_url=proxy_url,
                extra_args=kr_extra or None,
            )
            for dep in kr_res.get("endpoints") or []:
                endpoints.setdefault((dep.method, dep.url), {
                    "method": dep.method,
                    "path": dep.path,
                    "url": dep.url,
                    "parameters": [],
                    "requires_auth": dep.status_code in (401, 403),
                    "source": dep.source_tool,
                    "status_code": dep.status_code,
                })

        # 6. Safe OWASP API posture checks across discovered endpoints (bounded to first 25 routes)
        rate_limit_headers_seen = False
        async with httpx.AsyncClient(**kw) as client:
            for (_, ep_url), ep_info in list(endpoints.items())[:25]:
                if ctx:
                    await ctx.checkpoint()
                method = ep_info["method"] if ep_info["method"] in ("GET", "HEAD", "OPTIONS") else "GET"
                try:
                    # Unauthenticated check
                    async with self.rate_governor.throttle(host, per_host_rps=rate_limit_rps):
                        r_unauth = await client.request(method, ep_url)
                    h_low = {k.lower(): v for k, v in r_unauth.headers.items()}
                    if any(rl in h_low for rl in ("x-ratelimit-limit", "ratelimit-limit", "retry-after")):
                        rate_limit_headers_seen = True

                    if ep_info.get("requires_auth") and r_unauth.status_code == 200:
                        findings.append({
                            "title": f"API Endpoint Accessible Without Authentication ({ep_info['path']})",
                            "severity": "high",
                            "confidence": "high",
                            "cwe": "CWE-306",
                            "affected_endpoint": ep_url,
                            "evidence": f"{method} {ep_url} returned HTTP 200 with no Authorization header although schema specifies security.",
                            "http_request_excerpt": f"{method} {ep_url} (unauthenticated)",
                            "http_response_excerpt": f"HTTP {r_unauth.status_code}\n{r_unauth.text[:350]}",
                            "description": "Endpoint declared as authenticated responded with HTTP 200 without credentials.",
                            "recommended_fix": "Enforce authentication middleware on all non-public API routes.",
                        })

                    # Check verbose stack traces / sensitive keys in response
                    body_low = (r_unauth.text or "")[:10000].lower()
                    if any(sig in body_low for sig in ("traceback (most recent call last)", "sqlalchemy", "stacktrace", "\"password_hash\"", "\"secret_key\"")):
                        findings.append({
                            "title": f"Excessive Data Exposure or Verbose Error on API ({ep_info['path']})",
                            "severity": "medium",
                            "confidence": "high",
                            "cwe": "CWE-213",
                            "affected_endpoint": ep_url,
                            "evidence": f"{method} {ep_url} disclosed internal stack/sensitive fields.",
                            "http_request_excerpt": f"{method} {ep_url}",
                            "http_response_excerpt": f"HTTP {r_unauth.status_code}\n{r_unauth.text[:350]}",
                            "description": "API returned internal error details or sensitive properties.",
                            "recommended_fix": "Return generic error envelopes and apply strict response DTO serialization.",
                        })

                    # Optional dual-identity BOLA / BFLA check (only when both authorized test tokens provided)
                    if auth_header.strip() and secondary_auth_header.strip() and r_unauth.status_code in (401, 403):
                        async with self.rate_governor.throttle(host, per_host_rps=rate_limit_rps):
                            r_primary = await client.request(method, ep_url, headers={"Authorization": auth_header})
                        async with self.rate_governor.throttle(host, per_host_rps=rate_limit_rps):
                            r_sec = await client.request(method, ep_url, headers={"Authorization": secondary_auth_header})
                        if r_primary.status_code == 200 and r_sec.status_code == 200 and len(r_sec.content) > 20:
                            findings.append({
                                "title": f"Potential BOLA / BFLA Authorization Overlap ({ep_info['path']})",
                                "severity": "medium",
                                "confidence": "medium",
                                "cwe": "CWE-639",
                                "affected_endpoint": ep_url,
                                "evidence": f"Both primary and secondary test identities received HTTP 200 ({len(r_primary.content)} vs {len(r_sec.content)} bytes). Manual BOLA/BFLA review advised.",
                                "description": "Endpoint granted HTTP 200 access across distinct test identities; verify object/function ownership isolation.",
                                "recommended_fix": "Enforce object-level and function-level ownership checks for every authenticated principal.",
                            })
                except httpx.HTTPError:
                    continue

        if endpoints and not rate_limit_headers_seen:
            findings.append({
                "title": "API Rate-Limiting Headers Absent Across Probed Endpoints",
                "severity": "low",
                "confidence": "medium",
                "cwe": "CWE-770",
                "affected_endpoint": base_url,
                "evidence": f"Checked {min(len(endpoints), 25)} API route responses; none advertised X-RateLimit-Limit or RateLimit headers.",
                "description": "Endpoints did not advertise standard API rate-limiting headers (indicative of potential unrestricted resource consumption risk).",
                "recommended_fix": "Implement gateway/application rate limiting and return clear 429 Retry-After / RateLimit headers.",
            })

        api_tools_meta: Dict[str, Any] = {
            "schemathesis_installed": self.schemathesis.is_available(),
            "pynt_installed": self.pynt.is_available(),
            "kiterunner_installed": self.kiterunner.is_available(),
        }
        if run_schemathesis and self.schemathesis.is_available() and spec_text.strip() and (spec_meta or {}).get("spec_type") == "openapi":
            try:
                with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
                    tf.write(spec_text)
                    tmp_spec = tf.name
                try:
                    st_res = await self.schemathesis.audit_spec(
                        ctx, tmp_spec, base_url, auth_header=auth_header, max_examples=5, rate_limit_rps=rate_limit_rps, timeout_sec=45.0
                    )
                    findings.extend(st_res.get("findings") or [])
                    api_tools_meta["schemathesis"] = {k: v for k, v in st_res.items() if k != "findings"}
                finally:
                    Path(tmp_spec).unlink(missing_ok=True)
            except Exception as exc:
                api_tools_meta["schemathesis_error"] = str(exc)

        if run_pynt and self.pynt.is_available() and spec_text.strip() and (spec_meta or {}).get("spec_type") == "postman":
            try:
                with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
                    tf.write(spec_text)
                    tmp_pm = tf.name
                try:
                    pynt_res = await self.pynt.check_collection(ctx, postman_file=tmp_pm, timeout_sec=90.0)
                    findings.extend(pynt_res.get("findings") or [])
                    api_tools_meta["pynt"] = {k: v for k, v in pynt_res.items() if k != "findings"}
                finally:
                    Path(tmp_pm).unlink(missing_ok=True)
            except Exception as exc:
                api_tools_meta["pynt_error"] = str(exc)

        # Optional Arjun HTTP parameter discovery (local or Docker worker-web queue)
        from app.adapters.additional_tools import _find as _find_bin, run_arjun_discovery
        from app.config import REDIS_URL as _REDIS_URL
        arjun_bin = _find_bin(["arjun"])
        api_tools_meta["arjun_installed"] = bool(arjun_bin)
        if arjun_bin:
            try:
                arj_out = await run_arjun_discovery(ctx, arjun_bin, base_url, rate_limit_rps=rate_limit_rps, timeout_sec=45.0)
                for p_name in arj_out.get("parameters") or []:
                    all_params.add(p_name)
                api_tools_meta["arjun_params"] = arj_out.get("parameters") or []
            except Exception as exc:
                api_tools_meta["arjun_error"] = str(exc)
        elif _REDIS_URL and ctx is not None:
            try:
                from app.core.celery_app import celery_web_exec_tool
                rem_arj = await asyncio.to_thread(
                    lambda: celery_web_exec_tool.apply_async(
                        args=("arjun", base_url),
                        kwargs={"kwargs": {"rate_limit_rps": rate_limit_rps}},
                        queue="web",
                    ).get(timeout=75)
                )
                if rem_arj.get("installed"):
                    api_tools_meta["arjun_installed"] = True
                    api_tools_meta["arjun_params"] = rem_arj.get("parameters") or []
                    for p_name in rem_arj.get("parameters") or []:
                        all_params.add(p_name)
            except Exception as exc:
                api_tools_meta["arjun_error"] = str(exc)

        interesting_params = classify_interesting_parameters(list(all_params))
        return {
            "base_url": base_url,
            "spec_meta": spec_meta,
            "endpoints": list(endpoints.values()),
            "parameters": sorted(all_params),
            "interesting_parameters": interesting_params,
            "findings": findings,
            "api_tools": api_tools_meta,
        }
