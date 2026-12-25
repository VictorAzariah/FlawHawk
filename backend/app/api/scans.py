"""
Validation, Scan Launch (Modes 1-3, Network Audit, Brute Force / Content Discovery,
Subdomain, Cloud, Red Team 9-Stage, Auth Posture), Pre-Scan Checklist & Live SSE Stream API.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse

from app.core.risk_profiles import RISK_PROFILES, summarize_risk_plan
from app.models.schemas import (
    ApiAssessmentRequest,
    AuthPostureRequest,
    BloodHoundCollectionRequest,
    BruteForceModuleRequest,
    CloudScanRequest,
    IPValidationRequest,
    ImportScanLaunchRequest,
    ImportScanPreviewRequest,
    KatanaCrawlRequest,
    Mode1ScanRequest,
    Mode2ScanRequest,
    Mode3ScanRequest,
    NetworkAuditRequest,
    OffatScanRequest,
    ParamMiningRequest,
    PortListValidationRequest,
    PortWebVerifyRequest,
    RedTeamReconRequest,
    SubdomainScanRequest,
    SurfaceIpInventoryRequest,
    URLValidationRequest,
    WapitiScanRequest,
)
from app.services.import_parsers import parse_imported_scan
from app.services.validators import validate_ip_list, validate_port_records, validate_url_list

router = APIRouter(prefix="/api", tags=["scans"])


@router.get("/checklist")
async def api_prescan_checklist(request: Request) -> Dict[str, Any]:
    """Return Pre-Scan Checklist showing tools, availability, versions, impact, and safe defaults."""
    c = request.app.state.container
    tools_data = await c.tool_manager.check_all()
    by_name = {t["name"]: t for t in tools_data["tools"]}

    items = [
        {
            "id": "nmap_tcp",
            "tool": "nmap",
            "name": "Nmap TCP & Service Discovery (-sV -sC)",
            "purpose": "Identify open TCP ports and services conservatively without intrusive scripts.",
            "available": by_name["nmap"]["installed"],
            "installed_version": by_name["nmap"]["version"] or "Not installed",
            "latest_known_version": by_name["nmap"]["latest_known_version"],
            "expected_impact": "Low (conservative --max-rate 10 pps)",
            "execution_mode": "Active (Safe)",
            "default_enabled": True,
            "requires_separate_approval": False,
        },
        {
            "id": "katana_crawl",
            "tool": "katana",
            "name": "Katana Web & JS Endpoint Crawler",
            "purpose": "Extract endpoints, parameters, forms, and API specs inside scope boundaries.",
            "available": True,
            "installed_version": by_name["katana"]["version"] or "Built-in fallback active",
            "latest_known_version": by_name["katana"]["latest_known_version"],
            "expected_impact": "Low (scope-locked -fs fqdn)",
            "execution_mode": "Active (Safe)",
            "default_enabled": True,
            "requires_separate_approval": False,
        },
        {
            "id": "offat_spec",
            "tool": "offat",
            "name": "OWASP OFFAT OpenAPI Spec Analysis",
            "purpose": "Inspect discovered OpenAPI/Swagger specs statically (live probing requires approval).",
            "available": True,
            "installed_version": by_name["offat"]["version"] or "Spec analyzer active",
            "latest_known_version": by_name["offat"]["latest_known_version"],
            "expected_impact": "None (Static spec analysis)",
            "execution_mode": "Passive / Approval-Gated Live",
            "default_enabled": True,
            "requires_separate_approval": False,
        },
        {
            "id": "wapiti_safe",
            "tool": "wapiti",
            "name": "Wapiti Safe Web Misconfig Profile",
            "purpose": "Run low-impact Wapiti modules (http_headers, cookieflags, csp, htaccess, backup).",
            "available": by_name["wapiti"]["installed"],
            "installed_version": by_name["wapiti"]["version"] or "Not installed",
            "latest_known_version": by_name["wapiti"]["latest_known_version"],
            "expected_impact": "Low (safe modules only)",
            "execution_mode": "Active (Safe)",
            "default_enabled": False,
            "requires_separate_approval": False,
        },
        {
            "id": "network_misconfig",
            "tool": "flawhawk_network_assessor",
            "name": "Network Service Posture (SSH / SMB / LDAP / FTP / SNMP / NFS / DNS)",
            "purpose": "Non-destructive protocol handshake & configuration checks across discovered ports.",
            "available": True,
            "installed_version": "1.0 (Built-in)",
            "latest_known_version": "1.0",
            "expected_impact": "Low (single handshake per port)",
            "execution_mode": "Active (Non-Destructive)",
            "default_enabled": True,
            "requires_separate_approval": False,
        },
        {
            "id": "web_tls_assessor",
            "tool": "flawhawk_web_assessor",
            "name": "HTTP / TLS / Security Headers / CORS / CMS Hygiene",
            "purpose": "Inspect TLS ciphers/certs, HSTS/CSP, HTTP methods, cookies, and WordPress/Drupal exposure.",
            "available": True,
            "installed_version": "1.0 (Built-in)",
            "latest_known_version": "1.0",
            "expected_impact": "Low",
            "execution_mode": "Active (Safe)",
            "default_enabled": True,
            "requires_separate_approval": False,
        },
        {
            "id": "pathplunderer_dir",
            "tool": "pathplunderer",
            "name": "PathPlunderer Directory Discovery (common.txt)",
            "purpose": "Rate-limited directory & configuration discovery with Gobuster/Feroxbuster fallback.",
            "available": by_name["pathplunderer"]["installed"],
            "installed_version": by_name["pathplunderer"]["version"] or "4.3",
            "latest_known_version": "4.3",
            "expected_impact": "Low-Medium (auto-throttled)",
            "execution_mode": "Active (Rate-Limited)",
            "default_enabled": True,
            "requires_separate_approval": False,
        },
        {
            "id": "nuclei_safe",
            "tool": "nuclei",
            "name": "Nuclei Safe Templates (misconfig, exposure, ssl, tls, tech)",
            "purpose": "Run strictly allowlisted non-intrusive Nuclei checks at 1 req/s.",
            "available": by_name["nuclei"]["installed"],
            "installed_version": by_name["nuclei"]["version"] or "Not installed",
            "latest_known_version": by_name["nuclei"]["latest_known_version"],
            "expected_impact": "Low (1 req/s, exploit/dos/fuzz excluded)",
            "execution_mode": "Active (Allowlisted)",
            "default_enabled": by_name["nuclei"]["installed"],
            "requires_separate_approval": False,
        },
        {
            "id": "endpoint_galaxy_passive",
            "tool": "endpoint_galaxy",
            "name": "EndpointGalaxy Passive Reconnaissance",
            "purpose": "Gather passive CT, DNS, and historical endpoint intelligence.",
            "available": by_name["endpoint_galaxy"]["installed"],
            "installed_version": by_name["endpoint_galaxy"]["version"] or "4.12.0",
            "latest_known_version": "4.12.0",
            "expected_impact": "None (Passive)",
            "execution_mode": "Passive",
            "default_enabled": True,
            "requires_separate_approval": False,
        },
        {
            "id": "trivy_scan",
            "tool": "trivy",
            "name": "Trivy Container & IaC Scanner",
            "purpose": "Scan local repositories, Dockerfiles, and images for known CVEs and misconfigurations.",
            "available": by_name["trivy"]["installed"],
            "installed_version": by_name["trivy"]["version"] or "Not installed",
            "latest_known_version": by_name["trivy"]["latest_known_version"],
            "expected_impact": "None (Local)",
            "execution_mode": "Local Static Scan",
            "default_enabled": False,
            "requires_separate_approval": False,
        },
        {
            "id": "subdomain_wordlist",
            "tool": "pathplunderer",
            "name": "Subdomain Wordlist Enumeration",
            "purpose": "Active DNS resolution against bundled PathPlunderer subdomain wordlist.",
            "available": True,
            "installed_version": "4.3",
            "latest_known_version": "4.3",
            "expected_impact": "Medium (DNS queries)",
            "execution_mode": "Active (Approval Required)",
            "default_enabled": False,
            "requires_separate_approval": True,
        },
        {
            "id": "auth_posture",
            "tool": "flawhawk_auth_posture",
            "name": "Authentication & XML-RPC Posture Check (No Password Brute-Force)",
            "purpose": "Check XML-RPC exposure and transport/cookie auth posture. Hydra/Medusa brute-forcing disabled.",
            "available": True,
            "installed_version": "1.0",
            "latest_known_version": "1.0",
            "expected_impact": "Low (Configuration Only)",
            "execution_mode": "Active (Approval Required)",
            "default_enabled": False,
            "requires_separate_approval": True,
        },
    ]
    return {"checklist": items}


@router.post("/validate/ips")
async def api_validate_ips(payload: IPValidationRequest, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    try:
        return validate_ip_list(
            payload.raw_input,
            scope_engine=c.scope_engine if payload.project_id else None,
            project_id=payload.project_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/validate/ips/download")
async def api_download_ip_validation(payload: IPValidationRequest, request: Request) -> JSONResponse:
    c = request.app.state.container
    try:
        res = validate_ip_list(
            payload.raw_input,
            scope_engine=c.scope_engine if payload.project_id else None,
            project_id=payload.project_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return JSONResponse(
        content=res,
        headers={"Content-Disposition": 'attachment; filename="flawhawk_ip_validation.json"'},
    )


@router.post("/validate/ports")
async def api_validate_ports(payload: PortListValidationRequest, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    try:
        return validate_port_records(
            payload.raw_input,
            scope_engine=c.scope_engine if payload.project_id else None,
            project_id=payload.project_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/validate/urls")
async def api_validate_urls(payload: URLValidationRequest, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    try:
        return validate_url_list(
            payload.raw_input,
            scope_engine=c.scope_engine if payload.project_id else None,
            project_id=payload.project_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/scans/import/preview")
async def api_preview_imported_scan(payload: ImportScanPreviewRequest, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    try:
        c.orchestrator._require_valid_project(payload.project_id)
        return parse_imported_scan(
            payload.raw_content,
            fmt=payload.format,
            scope_engine=c.scope_engine,
            project_id=payload.project_id,
        )
    except (ValueError, KeyError, LookupError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/scans/import/launch")
async def api_launch_imported_scan(payload: ImportScanLaunchRequest, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    try:
        return c.orchestrator.launch_imported_scan_followup(payload)
    except (ValueError, KeyError, LookupError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/scans/mode1")
async def api_launch_mode1(payload: Mode1ScanRequest, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    try:
        return c.orchestrator.launch_mode1(payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/scans/mode2")
async def api_launch_mode2(payload: Mode2ScanRequest, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    try:
        return c.orchestrator.launch_mode2(payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/scans/mode3")
async def api_launch_mode3(payload: Mode3ScanRequest, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    try:
        return c.orchestrator.launch_mode3(payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/scans/network-audit")
async def api_launch_network_audit(payload: NetworkAuditRequest, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    try:
        return c.orchestrator.launch_network_audit(payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/scans/bruteforce")
async def api_launch_bruteforce(payload: BruteForceModuleRequest, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    try:
        return c.orchestrator.launch_bruteforce_module(payload)
    except (ValueError, FileNotFoundError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/scans/bruteforce/policy")
async def api_bruteforce_policy(request: Request) -> Dict[str, Any]:
    return request.app.state.container.orchestrator.auth_posture.get_module_policy_status()


@router.post("/scans/subdomain")
async def api_launch_subdomain(payload: SubdomainScanRequest, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    try:
        return c.orchestrator.launch_subdomain_discovery(payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/scans/cloud")
async def api_launch_cloud(payload: CloudScanRequest, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    try:
        return c.orchestrator.launch_cloud_assessment(payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/scans/redteam")
@router.post("/scans/enterprise")
async def api_launch_redteam(payload: RedTeamReconRequest, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    try:
        return c.orchestrator.launch_redteam_recon(payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/scans/auth-posture")
async def api_launch_auth_posture(payload: AuthPostureRequest, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    try:
        return c.orchestrator.launch_auth_posture(payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/scans/auth-posture/policy")
async def api_auth_posture_policy(request: Request) -> Dict[str, Any]:
    return request.app.state.container.orchestrator.auth_posture.get_module_policy_status()


@router.post("/scans/offat")
async def api_launch_offat(payload: OffatScanRequest, request: Request) -> Dict[str, Any]:
    try:
        return request.app.state.container.orchestrator.launch_offat_assessment(payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/scans/wapiti")
async def api_launch_wapiti(payload: WapitiScanRequest, request: Request) -> Dict[str, Any]:
    try:
        return request.app.state.container.orchestrator.launch_wapiti_scan(payload)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/scans/katana")
async def api_launch_katana(payload: KatanaCrawlRequest, request: Request) -> Dict[str, Any]:
    try:
        return request.app.state.container.orchestrator.launch_katana_crawl(payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/risk-profiles")
async def api_list_risk_profiles() -> Dict[str, Any]:
    return {"profiles": {k: v.to_dict() for k, v in RISK_PROFILES.items()}}


@router.get("/risk-profiles/{module}")
async def api_get_risk_module_plan(module: str, risk_level: str = "medium") -> Dict[str, Any]:
    return summarize_risk_plan(module, risk_level)


@router.post("/scans/api-assessment")
async def api_launch_api_assessment(payload: ApiAssessmentRequest, request: Request) -> Dict[str, Any]:
    try:
        return request.app.state.container.orchestrator.launch_api_assessment(payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/projects/{project_id}/api-assessments")
async def api_list_project_api_assessments(project_id: str, request: Request) -> List[Dict[str, Any]]:
    return request.app.state.container.db.list_api_assessments(project_id)


@router.post("/scans/bloodhound")
async def api_launch_bloodhound(payload: BloodHoundCollectionRequest, request: Request) -> Dict[str, Any]:
    try:
        return request.app.state.container.orchestrator.launch_bloodhound_collection(payload)
    except (ValueError, FileNotFoundError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/tools/bloodhound/status")
async def api_bloodhound_status(request: Request) -> Dict[str, Any]:
    return await request.app.state.container.orchestrator.bloodhound.status()


@router.get("/tools/sqli/versions")
async def api_sqli_versions(request: Request) -> Dict[str, Any]:
    return await request.app.state.container.orchestrator.sqli.get_versions()


@router.post("/intel/cve-lookup")
async def api_cve_version_lookup(payload: Dict[str, Any], request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    return await c.orchestrator.version_intel.lookup_software(
        product=str(payload.get("product") or ""),
        version=str(payload.get("version") or ""),
        extrainfo=str(payload.get("extrainfo") or ""),
        cpe=str(payload.get("cpe") or ""),
        allow_network=bool(payload.get("allow_network", False)),
    )


@router.get("/projects/{project_id}/ports")
async def api_list_project_ports(project_id: str, request: Request, filter: str = "all") -> List[Dict[str, Any]]:
    return request.app.state.container.db.list_discovered_ports(project_id, filter_mode=filter)


@router.get("/projects/{project_id}/endpoints")
async def api_list_project_endpoints(
    project_id: str,
    request: Request,
    source: str = "",
    category: str = "",
    q: str = "",
) -> List[Dict[str, Any]]:
    return request.app.state.container.db.list_discovered_endpoints(project_id, source=source, category=category, q=q)


@router.delete("/projects/{project_id}/endpoints")
async def api_clear_project_endpoints(project_id: str, request: Request) -> Dict[str, Any]:
    count = request.app.state.container.db.clear_discovered_endpoints(project_id)
    return {"deleted_count": count}


@router.post("/scans/param-mine")
async def api_launch_param_mining(payload: ParamMiningRequest, request: Request) -> Dict[str, Any]:
    try:
        return request.app.state.container.orchestrator.launch_param_mining(payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/tools/surface-ip-inventory/status")
async def api_surface_ip_status() -> Dict[str, Any]:
    from app.adapters.surface_ip_adapter import SurfaceIpInventoryAdapter
    return await SurfaceIpInventoryAdapter().status()


@router.post("/scans/surface-ip-inventory")
async def api_launch_surface_ip_inventory(payload: SurfaceIpInventoryRequest, request: Request) -> Dict[str, Any]:
    try:
        return request.app.state.container.orchestrator.launch_surface_ip_inventory(payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/projects/{project_id}/ports/{port_id}/verify-web")
async def api_verify_port_as_web(project_id: str, port_id: str, payload: PortWebVerifyRequest, request: Request) -> Dict[str, Any]:
    try:
        return request.app.state.container.orchestrator.verify_discovered_port_as_web(
            project_id, port_id, is_web=payload.is_web, scheme=payload.scheme, run_pipeline=payload.run_web_pipeline
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/tasks")
async def api_list_tasks(request: Request, project_id: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
    return request.app.state.container.task_engine.list_tasks(project_id=project_id, limit=limit)


@router.get("/tasks/stream")
async def api_stream_tasks(request: Request) -> StreamingResponse:
    c = request.app.state.container

    async def _gen():
        async for event in c.task_engine.subscribe():
            if await request.is_disconnected():
                break
            yield f"data: {json.dumps(event)}\n\n"

    return StreamingResponse(_gen(), media_type="text/event-stream")


@router.get("/tasks/{task_id}")
async def api_get_task(task_id: str, request: Request) -> Dict[str, Any]:
    t = request.app.state.container.task_engine.get_task(task_id)
    if not t:
        raise HTTPException(status_code=404, detail="Task not found")
    return t


@router.get("/tasks/{task_id}/logs")
async def api_get_task_logs(task_id: str, request: Request, limit: int = 200) -> List[Dict[str, Any]]:
    return request.app.state.container.task_engine.get_task_logs(task_id, limit=limit)


@router.post("/tasks/{task_id}/pause")
async def api_pause_task(task_id: str, request: Request) -> Dict[str, Any]:
    return {"task_id": task_id, "paused": request.app.state.container.task_engine.pause_task(task_id)}


@router.post("/tasks/{task_id}/resume")
async def api_resume_task(task_id: str, request: Request) -> Dict[str, Any]:
    return {"task_id": task_id, "resumed": request.app.state.container.task_engine.resume_task(task_id)}


@router.post("/tasks/{task_id}/cancel")
async def api_cancel_task(task_id: str, request: Request) -> Dict[str, Any]:
    return {"task_id": task_id, "cancelled": await request.app.state.container.task_engine.cancel_task(task_id)}


@router.post("/tasks/{task_id}/cancel-process")
async def api_cancel_task_process(task_id: str, request: Request) -> Dict[str, Any]:
    return await request.app.state.container.task_engine.cancel_current_process(task_id)


@router.post("/tasks/{task_id}/restart")
async def api_restart_task(task_id: str, request: Request) -> Dict[str, Any]:
    try:
        return request.app.state.container.orchestrator.restart_task(task_id)
    except ValueError as exc:
        msg = str(exc)
        status = 404 if "not found" in msg.lower() else 400
        raise HTTPException(status_code=status, detail=msg)


@router.post("/tasks/global/pause")
async def api_global_pause(request: Request) -> Dict[str, Any]:
    count = request.app.state.container.task_engine.global_pause()
    return {"global_paused": True, "affected_tasks": count}


@router.post("/tasks/global/resume")
async def api_global_resume(request: Request) -> Dict[str, Any]:
    count = request.app.state.container.task_engine.global_resume()
    return {"global_paused": False, "affected_tasks": count}


@router.post("/tasks/global/emergency-stop")
async def api_emergency_stop(request: Request) -> Dict[str, Any]:
    count = await request.app.state.container.task_engine.emergency_stop()
    return {"emergency_stopped": True, "stopped_tasks": count}
