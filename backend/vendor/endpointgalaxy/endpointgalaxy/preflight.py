"""API key configuration validation and safe low-impact credential preflight."""

from __future__ import annotations

import json
import re
from typing import Any, Callable, Dict, List, Optional, Tuple

from .config import API_KEY_DEFINITIONS
from .models import ApiPreflightResult
from .utils import COLORS, DiagnosticLogger, mask_secret, safe_print

# Provider probe definitions:
# key_name -> (service_label, method, url, header_name_or_mode, supports_safe_check)
_PROVIDER_PROBES: Dict[str, Tuple[str, str, str, str, bool]] = {
    "otx": ("AlienVault OTX", "GET", "https://otx.alienvault.com/api/v1/user/me", "header:X-OTX-API-KEY", True),
    "urlscan": ("URLScan.io", "GET", "https://urlscan.io/user/quotas", "header:API-Key", True),
    "shodan": ("Shodan", "GET", "https://api.shodan.io/api-info", "query:key", True),
    "securitytrails": ("SecurityTrails", "GET", "https://api.securitytrails.com/v1/ping", "header:APIKEY", True),
    "virustotal": ("VirusTotal v3", "GET", "https://www.virustotal.com/api/v3/metadata", "header:x-apikey", True),
    "fullhunt": ("FullHunt.io", "GET", "https://fullhunt.io/api/v1/auth/status", "header:X-API-KEY", True),
    "binaryedge": ("BinaryEdge", "GET", "https://api.binaryedge.io/v2/user/subscription", "header:X-Key", True),
    "chaos": ("ProjectDiscovery Chaos", "GET", "", "unverifiable", False),
    "zoomeye": ("ZoomEye", "POST", "https://api.zoomeye.ai/v2/userinfo", "header:API-KEY", True),
    "leakix": ("LeakIX", "GET", "", "unverifiable", False),
    "ipinfo": ("IPinfo", "GET", "https://ipinfo.io/me", "bearer", True),
    "github": ("GitHub", "GET", "https://api.github.com/rate_limit", "bearer", True),
    "gitlab": ("GitLab", "GET", "https://gitlab.com/api/v4/user", "header:PRIVATE-TOKEN", True),
    "hunter": ("Hunter.io", "GET", "https://api.hunter.io/v2/account", "query:api_key", True),
}

_FORMAT_RE = re.compile(r"^[A-Za-z0-9._\-:+/=]{8,256}$")


def _is_plausible_key_format(value: str) -> bool:
    v = (value or "").strip()
    if not v or any(ch.isspace() for ch in v):
        return False
    return bool(_FORMAT_RE.match(v))


def _default_probe_http(
    method: str,
    url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    params: Optional[Dict[str, str]] = None,
    auth: Optional[Tuple[str, str]] = None,
    timeout: float = 8.0,
) -> Tuple[Optional[int], str, str]:
    import httpx

    try:
        with httpx.Client(timeout=timeout, follow_redirects=True) as client:
            resp = client.request(method, url, headers=headers, params=params, auth=auth)
            return resp.status_code, (resp.text or "")[:1024], ""
    except httpx.TimeoutException:
        return None, "", "request timed out"
    except httpx.TransportError as exc:
        return None, "", f"network error: {type(exc).__name__}"
    except Exception as exc:
        return None, "", f"unexpected transport error: {type(exc).__name__}"


def _classify_http_auth_response(status_code: Optional[int], body: str, err: str) -> Tuple[str, str, bool]:
    """Return (status, detail, enabled_for_scan) without exposing secrets."""
    if status_code is None:
        return "Provider unavailable", err or "service unreachable", True
    low = (body or "").lower()
    if status_code in (200, 204):
        return "Valid", "authenticated successfully", True
    if status_code in (401, 403):
        if "quota" in low or "limit exceeded" in low or "credits" in low:
            return "Quota exceeded", f"HTTP {status_code} (quota/credits exhausted)", False
        return "Authentication rejected", f"HTTP {status_code} (credentials rejected)", False
    if status_code == 402:
        return "Quota exceeded", "HTTP 402 (plan/credit quota exceeded)", False
    if status_code == 429:
        if "quota" in low or "monthly" in low:
            return "Quota exceeded", "HTTP 429 (API quota exceeded)", False
        return "Rate limited", "HTTP 429 (rate limit active; keeping enabled with backoff)", True
    if status_code >= 500:
        return "Provider unavailable", f"HTTP {status_code} (upstream service error)", True
    return "Unable to verify", f"unexpected HTTP {status_code}", True


def run_preflight(
    api_keys: Dict[str, str],
    *,
    offline: bool = False,
    timeout: float = 8.0,
    probe_fn: Optional[Callable[..., Tuple[Optional[int], str, str]]] = None,
    disabled_integrations: Optional[set[str]] = None,
    logger: Optional[DiagnosticLogger] = None,
) -> Tuple[List[ApiPreflightResult], Dict[str, str]]:
    """
    Validate all configured API keys before scanning.
    Never modifies stored keys, never exposes raw keys, and isolates invalid
    optional integrations instead of crashing the entire scan.
    """
    probe = probe_fn or _default_probe_http
    disabled = disabled_integrations or set()
    results: List[ApiPreflightResult] = []
    effective_keys: Dict[str, str] = dict(api_keys)

    # 1. Single-key integrations
    for key_name, (_, env_var, label) in API_KEY_DEFINITIONS.items():
        if key_name in ("censys_token", "censys_org_id", "censys_id", "censys_secret"):
            continue
        raw_val = (api_keys.get(key_name) or "").strip()
        if key_name in disabled:
            results.append(ApiPreflightResult(
                key_name=key_name,
                service=label,
                env_var=env_var,
                masked_key=mask_secret(raw_val) if raw_val else "",
                status="Disabled",
                detail="disabled by configuration",
                enabled_for_scan=False,
            ))
            effective_keys[key_name] = ""
            continue

        if not raw_val:
            results.append(ApiPreflightResult(
                key_name=key_name,
                service=label,
                env_var=env_var,
                masked_key="",
                status="Missing",
                detail=f"not configured ({env_var})",
                enabled_for_scan=False,
            ))
            continue

        masked = mask_secret(raw_val)
        if not _is_plausible_key_format(raw_val):
            results.append(ApiPreflightResult(
                key_name=key_name,
                service=label,
                env_var=env_var,
                masked_key=masked,
                status="Invalid",
                detail="key contains whitespace or fails minimum length/character format check",
                enabled_for_scan=False,
            ))
            effective_keys[key_name] = ""
            continue

        service_label, method, url, auth_mode, supports_safe_check = _PROVIDER_PROBES[key_name]
        if not supports_safe_check:
            results.append(ApiPreflightResult(
                key_name=key_name,
                service=service_label,
                env_var=env_var,
                masked_key=masked,
                status="Unable to verify",
                detail="provider lacks a dedicated zero-cost credential validation endpoint",
                enabled_for_scan=True,
            ))
            continue

        if offline:
            results.append(ApiPreflightResult(
                key_name=key_name,
                service=service_label,
                env_var=env_var,
                masked_key=masked,
                status="Unable to verify",
                detail="skipped remote credential verification (--offline); format looks plausible",
                enabled_for_scan=True,
            ))
            continue

        headers: Dict[str, str] = {"User-Agent": "EndpointGalaxy-Preflight/4.2"}
        params: Optional[Dict[str, str]] = None
        if auth_mode.startswith("header:"):
            headers[auth_mode.split(":", 1)[1]] = raw_val
        elif auth_mode == "bearer":
            headers["Authorization"] = f"Bearer {raw_val}"
        elif auth_mode.startswith("query:"):
            params = {auth_mode.split(":", 1)[1]: raw_val}

        code, body, err = probe(method, url, headers=headers, params=params, timeout=timeout)
        status, detail, keep_enabled = _classify_http_auth_response(code, body, err)
        if key_name == "zoomeye" and code == 200 and body:
            try:
                zdata = json.loads(body)
                zcode = zdata.get("code") if isinstance(zdata, dict) else None
                if zcode is not None and zcode != 60000:
                    zmsg = str(zdata.get("message") or f"code {zcode}")[:100]
                    status, detail, keep_enabled = "Authentication rejected", f"ZoomEye v2 error: {zmsg}", False
            except Exception:
                pass
        if not keep_enabled:
            effective_keys[key_name] = ""
        results.append(ApiPreflightResult(
            key_name=key_name,
            service=service_label,
            env_var=env_var,
            masked_key=masked,
            status=status,
            detail=detail,
            enabled_for_scan=keep_enabled,
        ))

    # 2. Censys credentials validation (Platform v3 PAT preferred; legacy v2 ID+Secret fallback)
    ctok = (api_keys.get("censys_token") or "").strip()
    corg = (api_keys.get("censys_org_id") or "").strip()
    cid = (api_keys.get("censys_id") or "").strip()
    csec = (api_keys.get("censys_secret") or "").strip()
    if ctok:
        if not _is_plausible_key_format(ctok):
            results.append(ApiPreflightResult(
                key_name="censys",
                service="Censys Platform (PAT)",
                env_var="CENSYS_API_TOKEN",
                masked_key=mask_secret(ctok),
                status="Invalid",
                detail="PAT contains whitespace or fails minimum length/character format check",
                enabled_for_scan=False,
            ))
            effective_keys["censys_token"] = ""
        elif offline:
            results.append(ApiPreflightResult(
                key_name="censys",
                service="Censys Platform (PAT)",
                env_var="CENSYS_API_TOKEN",
                masked_key=mask_secret(ctok),
                status="Unable to verify",
                detail="skipped remote verification (--offline); format looks plausible",
                enabled_for_scan=True,
            ))
        else:
            c_headers: Dict[str, str] = {
                "User-Agent": "EndpointGalaxy-Preflight/4.11",
                "Authorization": f"Bearer {ctok}",
                "Accept": "application/json",
            }
            if corg:
                c_url = f"https://api.platform.censys.io/v3/accounts/organizations/{corg}/credits"
                c_headers["X-Organization-ID"] = corg
            else:
                c_url = "https://api.platform.censys.io/v3/accounts/users/credits"
            code, body, err = probe("GET", c_url, headers=c_headers, timeout=timeout)
            status, detail, keep_enabled = _classify_http_auth_response(code, body, err)
            if not keep_enabled:
                effective_keys["censys_token"] = ""
            results.append(ApiPreflightResult(
                key_name="censys",
                service="Censys Platform (PAT)",
                env_var="CENSYS_API_TOKEN" + (" / CENSYS_ORG_ID" if corg else ""),
                masked_key=mask_secret(ctok),
                status=status,
                detail=detail,
                enabled_for_scan=keep_enabled,
            ))
    elif not cid and not csec:
        results.append(ApiPreflightResult(
            key_name="censys",
            service="Censys Platform (PAT)",
            env_var="CENSYS_API_TOKEN",
            masked_key="",
            status="Missing",
            detail="not configured (CENSYS_API_TOKEN)",
            enabled_for_scan=False,
        ))
    elif bool(cid) != bool(csec):
        missing_part = "CENSYS_API_SECRET" if cid else "CENSYS_API_ID"
        results.append(ApiPreflightResult(
            key_name="censys",
            service="Censys (legacy v2)",
            env_var="CENSYS_API_ID / CENSYS_API_SECRET",
            masked_key=mask_secret(cid or csec),
            status="Invalid",
            detail=f"incomplete legacy Censys credentials ({missing_part} missing; prefer CENSYS_API_TOKEN PAT)",
            enabled_for_scan=False,
        ))
        effective_keys["censys_id"] = ""
        effective_keys["censys_secret"] = ""
    elif not (_is_plausible_key_format(cid) and _is_plausible_key_format(csec)):
        results.append(ApiPreflightResult(
            key_name="censys",
            service="Censys (legacy v2)",
            env_var="CENSYS_API_ID / CENSYS_API_SECRET",
            masked_key=mask_secret(cid),
            status="Invalid",
            detail="legacy Censys ID or secret format is invalid (prefer CENSYS_API_TOKEN PAT)",
            enabled_for_scan=False,
        ))
        effective_keys["censys_id"] = ""
        effective_keys["censys_secret"] = ""
    elif offline:
        results.append(ApiPreflightResult(
            key_name="censys",
            service="Censys (legacy v2)",
            env_var="CENSYS_API_ID / CENSYS_API_SECRET",
            masked_key=mask_secret(cid),
            status="Unable to verify",
            detail="skipped remote verification (--offline); format looks plausible",
            enabled_for_scan=True,
        ))
    else:
        code, body, err = probe(
            "GET",
            "https://search.censys.io/api/v1/account",
            headers={"User-Agent": "EndpointGalaxy-Preflight/4.11"},
            auth=(cid, csec),
            timeout=timeout,
        )
        status, detail, keep_enabled = _classify_http_auth_response(code, body, err)
        if not keep_enabled:
            effective_keys["censys_id"] = ""
            effective_keys["censys_secret"] = ""
        results.append(ApiPreflightResult(
            key_name="censys",
            service="Censys (legacy v2)",
            env_var="CENSYS_API_ID / CENSYS_API_SECRET",
            masked_key=mask_secret(cid),
            status=status,
            detail=f"{detail} (legacy v2; migrate to CENSYS_API_TOKEN PAT)",
            enabled_for_scan=keep_enabled,
        ))

    if logger:
        for r in results:
            if r.status != "Missing":
                logger.debug(f"[preflight] {r.service}: {r.status} ({r.detail})")

    return results, effective_keys


def print_preflight_summary(
    results: List[ApiPreflightResult],
    *,
    show_missing: bool = True,
    json_output: bool = False,
) -> None:
    """Render preflight API validation report safely with masked keys."""
    if json_output:
        safe_print(json.dumps([r.to_dict() for r in results], indent=2))
        return

    c_hdr = COLORS.Style.BRIGHT + COLORS.Fore.CYAN
    c_ok = COLORS.Fore.GREEN
    c_warn = COLORS.Fore.YELLOW
    c_err = COLORS.Fore.RED
    c_rst = COLORS.Style.RESET_ALL

    safe_print(f"{c_hdr}[API Credential Preflight]{c_rst}")
    for r in results:
        if not show_missing and r.status == "Missing":
            continue
        if r.status == "Valid":
            color = c_ok
        elif r.status in ("Invalid", "Authentication rejected", "Quota exceeded"):
            color = c_err
        else:
            color = c_warn
        key_disp = r.masked_key or "--"
        safe_print(f"  {color}[{r.status:<23}]{c_rst} {r.service:<24} key={key_disp:<16} {r.detail}")
