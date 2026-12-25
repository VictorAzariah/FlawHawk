"""Tool Manager, Custom Command Builder, Docker Health/Logs, Reports, AI & Updater API routers."""

from __future__ import annotations

import asyncio
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Body, HTTPException, Request
from fastapi.responses import FileResponse

from app.adapters.base import UnsafeArgumentError
from app.adapters.web_tools import build_validated_custom_command, get_tool_presets_catalog
from app.core.database import row_to_dict
from app.models.schemas import (
    AIAnalyzeRequest,
    AIChatSessionCreate,
    AIConfigUpdate,
    CustomCommandPreviewRequest,
    EmailConfigUpdate,
    EmailSendRequest,
    GCloudConfigUpdate,
    GCloudExportRequest,
    GlobalSettingsUpdate,
)

tools_router = APIRouter(prefix="/api/tools", tags=["tools"])
docker_router = APIRouter(prefix="/api/docker", tags=["docker"])
reports_router = APIRouter(prefix="/api", tags=["reports"])
ai_router = APIRouter(prefix="/api/ai", tags=["ai"])
settings_router = APIRouter(prefix="/api", tags=["settings"])


@tools_router.get("")
async def api_check_all_tools(request: Request, include_env_probes: bool = False) -> Dict[str, Any]:
    c = request.app.state.container
    settings = c.db.get_setting("global_settings", {}) or {}
    custom_paths = dict(settings.get("tool_paths") or {})
    if settings.get("custom_wordlist_path"):
        custom_paths["wordlist"] = settings["custom_wordlist_path"]
    return await c.tool_manager.check_all(custom_paths, include_env_probes=include_env_probes)


@tools_router.post("/update")
async def api_update_tools(
    request: Request,
    payload: Dict[str, Any] = Body(default={}),
) -> Dict[str, Any]:
    c = request.app.state.container
    settings = c.db.get_setting("global_settings", {}) or {}
    custom_paths = dict(settings.get("tool_paths") or {})
    tools = payload.get("tools")
    docker = bool(payload.get("docker", False))
    return await c.tool_manager.update_tools(tools=tools, docker=docker, custom_paths=custom_paths)


@tools_router.post("/{tool_name}/install")
async def api_install_single_tool(tool_name: str, request: Request) -> Dict[str, Any]:
    from app.adapters.tool_registry import TOOL_BY_NAME
    if tool_name not in TOOL_BY_NAME:
        raise HTTPException(status_code=404, detail=f"Unknown tool: {tool_name}")
    c = request.app.state.container
    settings = c.db.get_setting("global_settings", {}) or {}
    custom_paths = dict(settings.get("tool_paths") or {})
    return await c.tool_manager.manage_single_tool(tool_name, action="install", custom_paths=custom_paths)


@tools_router.post("/{tool_name}/update")
async def api_update_single_tool(tool_name: str, request: Request) -> Dict[str, Any]:
    from app.adapters.tool_registry import TOOL_BY_NAME
    if tool_name not in TOOL_BY_NAME:
        raise HTTPException(status_code=404, detail=f"Unknown tool: {tool_name}")
    c = request.app.state.container
    settings = c.db.get_setting("global_settings", {}) or {}
    custom_paths = dict(settings.get("tool_paths") or {})
    return await c.tool_manager.manage_single_tool(tool_name, action="update", custom_paths=custom_paths)


@tools_router.get("/presets")
async def api_get_tool_presets() -> Dict[str, Any]:
    return {"presets": get_tool_presets_catalog()}


@tools_router.post("/preview-command")
async def api_preview_custom_command(payload: CustomCommandPreviewRequest, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    if payload.project_id:
        cat = "port_scan" if payload.tool in ("nmap", "ssh_audit", "sslscan") else "web_assessment"
        chk = c.scope_engine.check_target(payload.project_id, payload.target, cat)
        if not chk.allowed:
            raise HTTPException(status_code=400, detail=f"Scope violation: {chk.reason}")
    try:
        opts = dict(payload.options)
        opts.setdefault("preset", payload.preset)
        if payload.custom_args.strip():
            opts["custom_args"] = payload.custom_args
        return build_validated_custom_command(payload.tool, payload.target, opts)
    except (UnsafeArgumentError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@tools_router.get("/help")
async def api_list_help_catalog(request: Request) -> Dict[str, Any]:
    return {"tools": request.app.state.container.tool_help.list_help_catalog()}


@tools_router.get("/{tool_name}/help")
async def api_get_tool_help(
    tool_name: str,
    request: Request,
    subcommand: str = "",
    refresh: bool = False,
) -> Dict[str, Any]:
    c = request.app.state.container
    settings = c.db.get_setting("global_settings", {}) or {}
    custom_paths = dict(settings.get("tool_paths") or {})
    try:
        return await c.tool_help.get_tool_help(
            tool_name,
            subcommand=subcommand,
            refresh=refresh,
            custom_paths=custom_paths,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@tools_router.post("/{tool_name}/toggle")
async def api_toggle_tool_enabled(
    tool_name: str,
    request: Request,
    payload: Dict[str, Any] = Body(...),
) -> Dict[str, Any]:
    c = request.app.state.container
    from app.adapters.tool_registry import TOOL_BY_NAME
    if tool_name not in TOOL_BY_NAME:
        raise HTTPException(status_code=404, detail=f"Unknown tool: {tool_name}")
    enabled = bool(payload.get("enabled", True))
    c.db.set_tool_enabled(tool_name, enabled)
    return {"tool": tool_name, "enabled": enabled}


@tools_router.get("/wpscan/key")
async def api_get_wpscan_key_status(request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    has_key = c.vault.has_secret("wpscan_api_key")
    status_meta = c.db.get_setting("wpscan_key_status", {}) or {}
    return {
        "configured": has_key,
        "masked_key": c.vault.mask_secret("wpscan_api_key") if has_key else None,
        "valid": status_meta.get("valid"),
        "plan": status_meta.get("plan", ""),
        "requests_remaining": status_meta.get("requests_remaining"),
        "checked_at": status_meta.get("checked_at", ""),
    }


@tools_router.put("/wpscan/key")
async def api_set_wpscan_key(request: Request, payload: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    c = request.app.state.container
    key_val = str(payload.get("api_key") or "").strip()
    if not key_val or len(key_val) < 12:
        raise HTTPException(status_code=400, detail="A valid WPScan API token (>= 12 chars) is required.")
    c.vault.set_secret("wpscan_api_key", key_val)
    c.db.set_setting("wpscan_key_status", {"valid": None, "plan": "", "requests_remaining": None, "checked_at": ""})
    c.db.log_activity("wpscan_key_updated", "WPScan API key updated inside SecretVault (value masked).", actor="user")
    return await api_get_wpscan_key_status(request)


@tools_router.delete("/wpscan/key")
async def api_delete_wpscan_key(request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    c.vault.delete_secret("wpscan_api_key")
    c.db.set_setting("wpscan_key_status", {})
    c.db.log_activity("wpscan_key_deleted", "WPScan API key removed from SecretVault.", actor="user")
    return await api_get_wpscan_key_status(request)


@tools_router.post("/wpscan/key/test")
async def api_test_wpscan_key(request: Request) -> Dict[str, Any]:
    import httpx
    from app.core.database import utcnow_iso
    from app.core.security import redact_secrets

    c = request.app.state.container
    key_val = c.vault.get_secret("wpscan_api_key")
    if not key_val:
        raise HTTPException(status_code=400, detail="WPScan API key is not configured.")
    now = utcnow_iso()
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.get(
                "https://wpscan.com/api/v3/status",
                headers={"Authorization": f"Token token={key_val}"},
            )
        if resp.status_code == 200:
            data = resp.json() if resp.text else {}
            status_obj = {
                "valid": True,
                "plan": str(data.get("plan", "configured")),
                "requests_remaining": data.get("requests_remaining"),
                "checked_at": now,
            }
            c.db.set_setting("wpscan_key_status", status_obj)
            return {**(await api_get_wpscan_key_status(request)), "error": None}
        status_obj = {"valid": False, "plan": "", "requests_remaining": 0, "checked_at": now}
        c.db.set_setting("wpscan_key_status", status_obj)
        return {**(await api_get_wpscan_key_status(request)), "error": f"WPScan API returned HTTP {resp.status_code}"}
    except Exception as exc:
        err = redact_secrets(str(exc), [key_val])
        return {**(await api_get_wpscan_key_status(request)), "valid": False, "error": err}


@tools_router.get("/{tool_name}")
async def api_check_single_tool(tool_name: str, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    settings = c.db.get_setting("global_settings", {}) or {}
    custom_paths = dict(settings.get("tool_paths") or {})
    try:
        return await c.tool_manager.check_tool(tool_name, custom_paths)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@docker_router.get("/status")
async def api_docker_status(request: Request) -> Dict[str, Any]:
    return await asyncio.to_thread(request.app.state.container.docker.get_status)


@docker_router.get("/logs/{container_name}")
async def api_docker_logs(container_name: str, request: Request, tail: int = 120) -> Dict[str, Any]:
    return await asyncio.to_thread(request.app.state.container.docker.get_logs, container_name, tail=tail)


@docker_router.post("/restart/{container_name}")
async def api_docker_restart(container_name: str, request: Request) -> Dict[str, Any]:
    return await asyncio.to_thread(request.app.state.container.docker.restart_container, container_name)


@reports_router.get("/projects/{project_id}/reports/{fmt}")
async def api_download_report(
    project_id: str,
    fmt: str,
    request: Request,
    run_id: Optional[str] = None,
    module: Optional[str] = None,
) -> FileResponse:
    c = request.app.state.container
    fmt_l = fmt.lower().strip()
    try:
        if fmt_l == "html":
            path = c.reports.generate_html(project_id, run_id=run_id, module=module)
            media = "text/html"
        elif fmt_l == "docx":
            path = c.reports.generate_docx(project_id, run_id=run_id, module=module)
            media = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        elif fmt_l == "pdf":
            path = c.reports.generate_pdf(project_id, run_id=run_id, module=module)
            media = "application/pdf"
        else:
            raise HTTPException(status_code=400, detail="Unsupported format. Choose html, docx, or pdf.")
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    return FileResponse(path=str(path), filename=path.name, media_type=media)


@reports_router.post("/projects/{project_id}/capture-screenshot")
async def api_capture_endpoint_screenshot(project_id: str, request: Request, payload: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    c = request.app.state.container
    target_url = str(payload.get("url") or "").strip()
    finding_id = str(payload.get("finding_id") or "").strip()
    if not target_url:
        raise HTTPException(status_code=400, detail="Target URL is required for screenshot capture.")
    chk = c.scope_engine.check_target(project_id, target_url, "web_assessment")
    if not chk.allowed:
        raise HTTPException(status_code=400, detail=chk.reason)
    res = await c.reports.capture_authorized_screenshot(project_id, target_url, finding_id=finding_id)
    return res


@ai_router.get("/status")
async def api_get_ai_privacy_status(request: Request) -> Dict[str, Any]:
    return await request.app.state.container.ai.get_privacy_status()


@ai_router.get("/config")
async def api_get_ai_config(request: Request) -> Dict[str, Any]:
    return request.app.state.container.ai.get_config_public()


@ai_router.put("/config")
async def api_update_ai_config(payload: AIConfigUpdate, request: Request) -> Dict[str, Any]:
    return request.app.state.container.ai.update_config(payload)


@ai_router.delete("/credentials")
async def api_clear_ai_credentials(request: Request) -> Dict[str, Any]:
    return request.app.state.container.ai.clear_credentials()


@ai_router.post("/test/ollama")
async def api_test_ollama(request: Request, url: str = "") -> Dict[str, Any]:
    return await request.app.state.container.ai.test_ollama(url or None)


@ai_router.post("/builtin-qwen/pull")
@ai_router.post("/pull")
async def api_pull_builtin_qwen(request: Request, endpoint: str = "", model_name: str = "") -> Dict[str, Any]:
    return await request.app.state.container.ai.pull_builtin_qwen(endpoint or None, model_name or None)


@ai_router.post("/test/openrouter")
async def api_test_openrouter(request: Request) -> Dict[str, Any]:
    return await request.app.state.container.ai.test_openrouter()


def _make_chat_title(question: Optional[str], task_type: str) -> str:
    raw = (question or "").strip() or f"{task_type.replace('_', ' ').title()} Analysis"
    single_line = " ".join(raw.split())
    return (single_line[:69] + "...") if len(single_line) > 72 else single_line


@ai_router.get("/sessions")
async def api_list_ai_sessions(request: Request, project_id: str = "") -> list[Dict[str, Any]]:
    return request.app.state.container.db.list_ai_chat_sessions(project_id=project_id.strip() or None)


@ai_router.post("/sessions")
async def api_create_ai_session(payload: AIChatSessionCreate, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    safe_title = c.ai.sanitize_text(payload.title.strip() or "New Chat")[:80] or "New Chat"
    return c.db.create_ai_chat_session(
        title=safe_title,
        project_id=(payload.project_id or "").strip(),
        task_type=payload.task_type or "chat",
    )


@ai_router.get("/sessions/{session_id}")
async def api_get_ai_session(session_id: str, request: Request) -> Dict[str, Any]:
    session = request.app.state.container.db.get_ai_chat_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail="AI chat session not found.")
    return session


@ai_router.delete("/sessions/{session_id}")
async def api_delete_ai_session(session_id: str, request: Request) -> Dict[str, Any]:
    deleted = request.app.state.container.db.delete_ai_chat_session(session_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="AI chat session not found.")
    return {"deleted": True, "id": session_id}


@ai_router.delete("/sessions")
async def api_clear_ai_sessions(request: Request, project_id: str = "") -> Dict[str, Any]:
    count = request.app.state.container.db.clear_ai_chat_sessions(project_id=project_id.strip() or None)
    return {"deleted_count": count}


@ai_router.post("/analyze")
@ai_router.post("/chat")
async def api_ai_analyze(payload: AIAnalyzeRequest, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    context_parts = []
    if payload.finding_id:
        with c.db.connection() as conn:
            fnd = row_to_dict(conn.execute("SELECT * FROM findings WHERE id = ?", (payload.finding_id,)).fetchone())
        if fnd:
            context_parts.append(
                f"Finding: {fnd['title']}\nSeverity: {fnd['severity']}\nEndpoint: {fnd['affected_endpoint']}\n"
                f"Evidence: {fnd['evidence']}\nDescription: {fnd['description']}"
            )
    if payload.task_id:
        task = c.task_engine.get_task(payload.task_id)
        if task:
            context_parts.append(f"Task: {task['operation']} on {task['target']}\nCommand: {task['executed_command']}\nOutput Tail:\n{task['stdout_tail']}")
    if payload.project_id:
        findings = c.findings_service.list_findings(project_id=payload.project_id)[:25]
        summary_lines = [f"- [{f['severity'].upper()}] {f['title']} ({f['asset']})" for f in findings]
        context_parts.append("Project Findings Summary:\n" + "\n".join(summary_lines))
    if payload.raw_text:
        context_parts.append(payload.raw_text)
    if payload.question and not context_parts:
        context_parts.append("General FlawHawk defensive security query.")

    if not context_parts:
        raise HTTPException(status_code=400, detail="Provide finding_id, task_id, project_id, raw_text, or question.")

    cfg = c.ai.get_config_public()
    if cfg["master_ai_disabled"] or cfg["provider"] == "none":
        raise HTTPException(status_code=400, detail="AI features are currently disabled. FlawHawk operates deterministically without AI.")
    if cfg["local_ai_only"] and cfg["provider"] == "openrouter":
        raise HTTPException(status_code=400, detail="Local AI Only Privacy Mode is enabled. External cloud AI (OpenRouter) is blocked.")
    if cfg["provider"] == "openrouter" and not cfg["openrouter_disclosure_accepted"] and not payload.confirm_external_transmission:
        raise HTTPException(
            status_code=400,
            detail="OpenRouter external data transmission disclosure has not been acknowledged. Confirm external transmission before sending target context.",
        )

    user_text = c.ai.sanitize_text(
        (payload.question or "").strip() or f"Run {payload.task_type.replace('_', ' ')} analysis"
    )
    existing = c.db.get_ai_chat_session(payload.session_id) if payload.session_id else None
    if existing:
        session_id = existing["id"]
        session_title = existing["title"]
        history = existing.get("messages") or []
    else:
        session_title = c.ai.sanitize_text(_make_chat_title(payload.question, payload.task_type))
        created = c.db.create_ai_chat_session(
            title=session_title,
            project_id=(payload.project_id or "").strip(),
            task_type=payload.task_type,
        )
        session_id = created["id"]
        history = []

    c.db.append_ai_chat_message(
        session_id=session_id,
        role="user",
        content=user_text,
        task_type=payload.task_type,
    )
    try:
        res = await c.ai.analyze(payload, "\n\n".join(context_parts), history=history)
        safe_reply = c.ai.sanitize_text(res.get("response") or "")
        c.db.append_ai_chat_message(
            session_id=session_id,
            role="assistant",
            content=safe_reply,
            provider=str(res.get("provider") or ""),
            model=str(res.get("model") or ""),
            task_type=payload.task_type,
        )
        res["response"] = safe_reply
        res["session_id"] = session_id
        res["session_title"] = session_title
        res["message_count"] = len(history) + 2
        return res
    except ValueError as exc:
        c.db.append_ai_chat_message(
            session_id=session_id,
            role="assistant",
            content=f"Error: {c.ai.sanitize_text(str(exc))}",
            provider="error",
            task_type=payload.task_type,
        )
        raise HTTPException(status_code=400, detail=str(exc), headers={"X-FlawHawk-Session-Id": session_id})
    except RuntimeError as exc:
        c.db.append_ai_chat_message(
            session_id=session_id,
            role="assistant",
            content=f"Error: {c.ai.sanitize_text(str(exc))}",
            provider="error",
            task_type=payload.task_type,
        )
        raise HTTPException(status_code=400, detail=str(exc), headers={"X-FlawHawk-Session-Id": session_id})


@settings_router.get("/settings")
async def api_get_settings(request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    defaults = GlobalSettingsUpdate().model_dump()
    saved = c.db.get_setting("global_settings", {}) or {}
    defaults.update(saved)
    return defaults


@settings_router.put("/settings")
async def api_update_settings(payload: GlobalSettingsUpdate, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    data = payload.model_dump()
    c.db.set_setting("global_settings", data)
    c.rate_governor.configure(global_rps=payload.global_rate_limit_rps)
    c.task_engine.set_max_concurrency(payload.max_concurrent_tasks)
    c.task_engine.set_max_ram_threshold(payload.max_ram_percent_threshold)
    return data


@settings_router.get("/updater/check")
async def api_check_updates(request: Request, repo: str = "") -> Dict[str, Any]:
    return await request.app.state.container.updater.check_for_updates(repo or None)


@settings_router.post("/updater/apply")
async def api_apply_updates(request: Request) -> Dict[str, Any]:
    return await request.app.state.container.updater.apply_git_update()


@settings_router.post("/updater/backup")
async def api_create_backup(request: Request) -> Dict[str, Any]:
    return request.app.state.container.updater.create_backup()


@settings_router.get("/updater/backups")
async def api_list_backups(request: Request) -> list[Dict[str, Any]]:
    return request.app.state.container.updater.list_backups()


@settings_router.post("/updater/restore")
async def api_restore_backup(filename: str, request: Request) -> Dict[str, Any]:
    try:
        return request.app.state.container.updater.restore_backup(filename)
    except (FileNotFoundError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@settings_router.get("/integrations/gcloud/status")
async def api_gcloud_status(request: Request) -> Dict[str, Any]:
    return await asyncio.to_thread(request.app.state.container.gcloud.get_status)


@settings_router.put("/integrations/gcloud/config")
async def api_gcloud_update_config(payload: GCloudConfigUpdate, request: Request) -> Dict[str, Any]:
    try:
        return request.app.state.container.gcloud.update_config(payload.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@settings_router.post("/integrations/gcloud/export")
async def api_gcloud_export(payload: GCloudExportRequest, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    try:
        c.orchestrator._require_valid_project(payload.project_id)
        if payload.format == "html":
            fp = c.reports.generate_html(payload.project_id, run_id=payload.run_id, module=payload.module)
        elif payload.format == "docx":
            fp = c.reports.generate_docx(payload.project_id, run_id=payload.run_id, module=payload.module)
        elif payload.format == "pdf":
            fp = c.reports.generate_pdf(payload.project_id, run_id=payload.run_id, module=payload.module)
        else:
            import json as _json
            from app.config import REPORTS_DIR, ensure_data_directories
            ensure_data_directories()
            bundle = c.reports.build_project_bundle(payload.project_id, run_id=payload.run_id, module=payload.module)
            fp = REPORTS_DIR / f"flawhawk_{payload.project_id}.json"
            fp.write_text(_json.dumps(bundle, indent=2), encoding="utf-8")
        return await asyncio.to_thread(
            lambda: c.gcloud.upload_file(fp, project_id=payload.project_id, bucket_uri=payload.bucket_uri or None)
        )
    except (ValueError, FileNotFoundError, RuntimeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@settings_router.get("/integrations/gcloud/objects")
async def api_gcloud_list_objects(request: Request, bucket_uri: str = "") -> Dict[str, Any]:
    try:
        return await asyncio.to_thread(
            lambda: request.app.state.container.gcloud.list_remote_objects(bucket_uri or None)
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@settings_router.post("/integrations/gcloud/fetch")
async def api_gcloud_fetch_object(request: Request, gs_uri: str) -> Dict[str, Any]:
    try:
        return await asyncio.to_thread(
            lambda: request.app.state.container.gcloud.download_remote_object(gs_uri)
        )
    except (ValueError, FileNotFoundError, RuntimeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@settings_router.get("/integrations/email/status")
async def api_email_status(request: Request) -> Dict[str, Any]:
    return request.app.state.container.email.get_config_public()


@settings_router.put("/integrations/email/config")
async def api_email_update_config(payload: EmailConfigUpdate, request: Request) -> Dict[str, Any]:
    try:
        return request.app.state.container.email.update_config(payload.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@settings_router.delete("/integrations/email/password")
async def api_email_clear_password(request: Request) -> Dict[str, Any]:
    return request.app.state.container.email.clear_password()


@settings_router.post("/integrations/email/test")
async def api_email_test(request: Request) -> Dict[str, Any]:
    return await asyncio.to_thread(request.app.state.container.email.test_connection)


@settings_router.post("/integrations/email/send")
async def api_email_send_report(payload: EmailSendRequest, request: Request) -> Dict[str, Any]:
    c = request.app.state.container
    try:
        c.orchestrator._require_valid_project(payload.project_id)
        if payload.format == "html":
            fp = c.reports.generate_html(payload.project_id, run_id=payload.run_id, module=payload.module)
        elif payload.format == "docx":
            fp = c.reports.generate_docx(payload.project_id, run_id=payload.run_id, module=payload.module)
        elif payload.format == "pdf":
            fp = c.reports.generate_pdf(payload.project_id, run_id=payload.run_id, module=payload.module)
        else:
            import json as _json
            from app.config import REPORTS_DIR, ensure_data_directories
            ensure_data_directories()
            bundle = c.reports.build_project_bundle(payload.project_id, run_id=payload.run_id, module=payload.module)
            fp = REPORTS_DIR / f"flawhawk_{payload.project_id}.json"
            fp.write_text(_json.dumps(bundle, indent=2), encoding="utf-8")
        return await asyncio.to_thread(
            lambda: c.email.send_report_file(
                project_id=payload.project_id,
                report_path=fp,
                recipients=payload.recipients,
                subject=payload.subject,
                note=payload.note,
                module=payload.module or "combined",
                require_enabled=True,
            )
        )
    except (ValueError, FileNotFoundError, RuntimeError, OSError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))
