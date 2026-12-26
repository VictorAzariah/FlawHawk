"""
Celery task queue configuration for Docker Compose modular workers
(worker-orchestrator, worker-network, worker-web, worker-cloud).
Falls back cleanly to in-process TaskEngine when FLAWHAWK_REDIS_URL is unset.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any, Dict

from celery import Celery

from app.config import REDIS_URL

celery_app = Celery(
    "flawhawk",
    broker=REDIS_URL or "memory://",
    backend=REDIS_URL or "cache+memory://",
)

celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    task_track_started=True,
    task_routes={
        "flawhawk.network.*": {"queue": "network"},
        "flawhawk.web.*": {"queue": "web"},
        "flawhawk.cloud.*": {"queue": "cloud"},
        "flawhawk.orchestrator.*": {"queue": "orchestrator"},
    },
)


@celery_app.task(name="flawhawk.orchestrator.health_ping")
def worker_health_ping(worker_name: str = "orchestrator") -> Dict[str, Any]:
    return {"status": "ok", "worker": worker_name}


@celery_app.task(name="flawhawk.network.run_network_audit")
def celery_network_audit(project_id: str, targets: list[str], ports: list[int] | None = None) -> Dict[str, Any]:
    from app.container import AppContainer
    from app.services.network_assessor import NetworkAssessor

    container = AppContainer(recover_stale=False)
    assessor = NetworkAssessor(container.scope_engine, container.rate_governor)
    results = asyncio.run(assessor.audit_targets(None, project_id, targets, ports=ports))
    return {"project_id": project_id, "audited_count": len(results)}


@celery_app.task(name="flawhawk.web.run_web_assessment")
def celery_web_assessment(project_id: str, urls: list[str]) -> Dict[str, Any]:
    from app.container import AppContainer

    container = AppContainer(recover_stale=False)
    results = []
    for url in urls:
        chk = container.scope_engine.check_target(project_id, url, "web_assessment")
        if chk.allowed:
            res = asyncio.run(container.orchestrator.web_assessor.assess_web_target(None, url))
            results.append({"url": url, "findings": len(res.get("findings", []))})
    return {"project_id": project_id, "results": results}


@celery_app.task(bind=True, name="flawhawk.network.run_nmap_scan")
def celery_nmap_scan(
    self,
    scan_kind: str,
    target_ip: str,
    *,
    profile: str = "default_ports",
    rate_pps: float = 10.0,
    ports: list[int] | None = None,
    udp_ports: list[int] | None = None,
    risk_level: str = "medium",
) -> Dict[str, Any]:
    from app.adapters.nmap_adapter import (
        NmapAdapter,
        build_service_enum_command,
        build_tcp_profile_command,
        build_udp_important_command,
    )
    from app.core.worker_bridge import RemoteTaskContext, clear_cancel_step

    task_id = str(getattr(self.request, "id", "") or "")
    rctx = RemoteTaskContext(task_id, f"nmap ({scan_kind})")
    nmap = NmapAdapter()
    if not nmap.is_available():
        return {"installed": False, "error": "Nmap not installed in network worker.", "hosts": []}

    if scan_kind == "tcp":
        args = build_tcp_profile_command(nmap.binary, [target_ip], profile=profile, rate_pps=rate_pps, risk_level=risk_level)  # type: ignore[arg-type]
    elif scan_kind == "udp":
        args = build_udp_important_command(nmap.binary, [target_ip], udp_ports=udp_ports, rate_pps=min(rate_pps, 10.0))  # type: ignore[arg-type]
    elif scan_kind == "service":
        args = build_service_enum_command(nmap.binary, target_ip, ports or [], rate_pps=min(rate_pps, 25.0), risk_level=risk_level)  # type: ignore[arg-type]
    else:
        raise ValueError(f"Unsupported nmap scan_kind: {scan_kind}")

    try:
        res, hosts = asyncio.run(nmap.run_scan(rctx, args, timeout_sec=None))  # type: ignore[arg-type]
    finally:
        clear_cancel_step(task_id)
    return {
        "installed": True,
        "cancelled_by_user": bool(res.cancelled_by_user),
        "exit_code": res.exit_code,
        "tool_version": res.tool_version,
        "command_str": res.command_str,
        "raw_output": (res.stdout or "") + (f"\n--- STDERR ---\n{res.stderr}" if res.stderr else ""),
        "hosts": [
            {
                "ip": h.ip,
                "ports": [
                    {
                        "port": p.port,
                        "protocol": p.protocol,
                        "state": p.state,
                        "service_name": p.service_name,
                        "product": p.product,
                        "version": p.version,
                        "extrainfo": p.extrainfo,
                        "cpes": p.cpes,
                        "scripts": p.scripts,
                    }
                    for p in h.ports
                ],
            }
            for h in hosts
        ],
    }


@celery_app.task(name="flawhawk.cloud.run_trivy_scan")
def celery_cloud_trivy(project_id: str, target_type: str, target: str, extra_args: list[str] | None = None) -> Dict[str, Any]:
    from app.container import AppContainer

    container = AppContainer(recover_stale=False)
    res = asyncio.run(container.orchestrator.cloud_assessor.run_trivy_assessment(None, target_type, target, extra_args=extra_args))
    recs = []
    for r in res.get("records") or []:
        recs.append({
            "target": r.target,
            "kind": r.kind,
            "vuln_id": r.vuln_id,
            "title": r.title,
            "severity": r.severity,
            "description": r.description,
            "package_name": r.package_name,
            "installed_version": r.installed_version,
            "fixed_version": r.fixed_version,
        })
    return {"project_id": project_id, "target": target, "installed": res.get("installed"), "error": res.get("error"), "records": recs}


@celery_app.task(name="flawhawk.cloud.run_prowler_scan")
def celery_cloud_prowler(
    provider: str = "iac",
    *,
    target_path: str = "",
    services: list[str] | None = None,
    compliance: str = "",
    aws_profile: str = "",
    gcp_project_id: str = "",
    extra_args: list[str] | None = None,
) -> Dict[str, Any]:
    from app.adapters.prowler_adapter import ProwlerAdapter

    adapter = ProwlerAdapter()
    if not adapter.is_available():
        return {"installed": False, "error": "Prowler is not installed in worker-cloud.", "records": [], "exit_code": 1}

    res, records = asyncio.run(
        adapter.scan(
            None,
            provider,
            target_path=target_path,
            services=services,
            compliance=compliance,
            aws_profile=aws_profile,
            gcp_project_id=gcp_project_id,
            extra_args=extra_args,
        )
    )
    return {
        "installed": True,
        "provider": provider,
        "exit_code": res.exit_code,
        "tool_version": res.tool_version,
        "command_str": res.command_str,
        "stderr": (res.stderr or "")[-600:],
        "raw_output": (res.stdout or "") + (f"\n--- STDERR ---\n{res.stderr}" if res.stderr else ""),
        "records": [
            {
                "finding_id": r.finding_id,
                "title": r.title,
                "severity": r.severity,
                "status": r.status,
                "provider": r.provider,
                "service": r.service,
                "region": r.region,
                "resource_uid": r.resource_uid,
                "description": r.description,
                "remediation": r.remediation,
                "risk_details": r.risk_details,
                "compliance": r.compliance,
            }
            for r in records
        ],
    }


@celery_app.task(bind=True, name="flawhawk.web.exec_tool")
def celery_web_exec_tool(self, tool_name: str, target: str, kwargs: dict[str, Any] | None = None) -> Dict[str, Any]:
    """Execute approved web/API/recon CLI adapters inside Docker worker-web with live telemetry & cancel support."""
    from app.core.worker_bridge import RemoteTaskContext, clear_cancel_step

    kw = dict(kwargs or {})
    task_id = str(getattr(self.request, "id", "") or "")
    rctx = RemoteTaskContext(task_id, tool_name)
    try:
        if tool_name == "nuclei":
            from app.adapters.nuclei_adapter import NucleiAdapter

            ad = NucleiAdapter()
            if not ad.is_available():
                return {"installed": False, "findings": []}
            raw_rl = kw.get("rate_limit_rps")
            raw_to = kw.get("timeout_sec")
            res, nf = asyncio.run(
                ad.scan_target(
                    rctx,  # type: ignore[arg-type]
                    target,
                    rate_limit_rps=float(raw_rl) if raw_rl is not None else None,
                    risk_level=str(kw.get("risk_level", "medium")),
                    timeout_sec=float(raw_to) if raw_to else None,
                    extra_args=kw.get("extra_args"),
                )
            )
            return {
                "installed": True,
                "cancelled_by_user": bool(res.cancelled_by_user),
                "exit_code": res.exit_code,
                "tool_version": res.tool_version,
                "command_str": res.command_str,
                "stderr": (res.stderr or "")[-300:],
                "raw_output": (res.stdout or "") + (f"\n--- STDERR ---\n{res.stderr}" if res.stderr else ""),
                "findings": [f.__dict__ for f in nf],
            }

        if tool_name == "nuclei_cve":
            from app.adapters.nuclei_adapter import NucleiAdapter

            ad = NucleiAdapter()
            if not ad.is_available():
                return {"installed": False, "findings": []}
            res, nf = asyncio.run(ad.scan_specific_cve(rctx, target, str(kw.get("cve_ids", "")), timeout_sec=None))  # type: ignore[arg-type]
            return {
                "installed": True,
                "cancelled_by_user": bool(res.cancelled_by_user),
                "exit_code": res.exit_code,
                "tool_version": res.tool_version,
                "command_str": res.command_str,
                "raw_output": (res.stdout or "") + (f"\n--- STDERR ---\n{res.stderr}" if res.stderr else ""),
                "findings": [f.__dict__ for f in nf],
            }

        if tool_name == "katana":
            from app.adapters.katana_adapter import KatanaAdapter
            from app.core.rate_limiter import HostRateGovernor

            ad = KatanaAdapter()
            if not ad.is_available():
                return {"installed": False, "tool_used": "missing"}
            out = asyncio.run(
                ad.crawl(
                    rctx,  # type: ignore[arg-type]
                    HostRateGovernor(global_rps=2.0),
                    target,
                    depth=int(kw.get("depth", 2)),
                    rate_limit_rps=float(kw.get("rate_limit_rps", 2.0)),
                    timeout_sec=None,
                    extra_args=kw.get("extra_args"),
                )
            )
            ex = out.pop("execution", None)
            out["installed"] = True
            if ex:
                out["cancelled_by_user"] = bool(ex.cancelled_by_user)
                out["execution_meta"] = {"tool_version": ex.tool_version, "command_str": ex.command_str, "exit_code": ex.exit_code}
                out["raw_output"] = (ex.stdout or "") + (f"\n--- STDERR ---\n{ex.stderr}" if ex.stderr else "")
            return out

        if tool_name == "wapiti":
            from app.adapters.wapiti_adapter import WapitiAdapter

            ad = WapitiAdapter()
            if not ad.is_available():
                return {"installed": False, "findings": []}
            res, wf = asyncio.run(
                ad.scan_target(
                    rctx,  # type: ignore[arg-type]
                    target,
                    modules=kw.get("modules"),
                    approve_intrusive=bool(kw.get("approve_intrusive", False)),
                    risk_level=str(kw.get("risk_level", "medium")),
                    timeout_sec=None,
                    extra_args=kw.get("extra_args"),
                )
            )
            return {
                "installed": True,
                "cancelled_by_user": bool(res.cancelled_by_user),
                "exit_code": res.exit_code,
                "tool_version": res.tool_version,
                "command_str": res.command_str,
                "stderr": (res.stderr or "")[-300:],
                "raw_output": (res.stdout or "") + (f"\n--- STDERR ---\n{res.stderr}" if res.stderr else ""),
                "findings": wf,
            }

        if tool_name == "arjun":
            from app.adapters.additional_tools import _find, run_arjun_discovery

            bin_p = _find(["arjun"])
            if not bin_p:
                return {"installed": False, "parameters": []}
            raw_to = kw.get("timeout_sec")
            out = asyncio.run(
                run_arjun_discovery(
                    rctx,  # type: ignore[arg-type]
                    bin_p,
                    target,
                    rate_limit_rps=float(kw.get("rate_limit_rps", 3.0)),
                    timeout_sec=float(raw_to) if raw_to else None,
                )
            )
            ex = out["execution"]
            return {
                "installed": True,
                "cancelled_by_user": bool(ex.cancelled_by_user),
                "exit_code": ex.exit_code,
                "tool_version": ex.tool_version,
                "command_str": ex.command_str,
                "raw_output": (ex.stdout or "") + (f"\n--- STDERR ---\n{ex.stderr}" if ex.stderr else ""),
                "parameters": out["parameters"],
            }

        if tool_name == "nikto":
            from app.adapters.additional_tools import _find, run_nikto_safe

            bin_p = _find(["nikto"])
            if not bin_p:
                return {"installed": False, "findings": []}
            raw_to = kw.get("timeout_sec")
            res, nf = asyncio.run(
                run_nikto_safe(
                    rctx,  # type: ignore[arg-type]
                    bin_p,
                    target,
                    risk_level=str(kw.get("risk_level", "medium")),
                    timeout_sec=float(raw_to) if raw_to else 900.0,
                )
            )
            return {
                "installed": True,
                "cancelled_by_user": bool(res.cancelled_by_user),
                "exit_code": res.exit_code,
                "tool_version": res.tool_version,
                "command_str": res.command_str,
                "timed_out": bool(res.timed_out),
                "raw_output": (res.stdout or "") + (f"\n--- STDERR ---\n{res.stderr}" if res.stderr else ""),
                "findings": nf,
            }

        if tool_name == "whatweb":
            from app.adapters.additional_tools import _find, run_whatweb_fingerprint

            b = _find(["whatweb"])
            if not b:
                return {"installed": False, "tech": []}
            res, tech = asyncio.run(run_whatweb_fingerprint(rctx, b, target))  # type: ignore[arg-type]
            return {"installed": True, "cancelled_by_user": bool(res.cancelled_by_user), "exit_code": res.exit_code, "raw_output": (res.stdout or ""), "tech": tech}

        if tool_name == "subfinder":
            from app.adapters.additional_tools import _find, run_subfinder_passive

            b = _find(["subfinder"])
            if not b:
                return {"installed": False, "subdomains": []}
            res, subs = asyncio.run(run_subfinder_passive(rctx, b, target))  # type: ignore[arg-type]
            return {
                "installed": True,
                "cancelled_by_user": bool(res.cancelled_by_user),
                "exit_code": res.exit_code,
                "tool_version": res.tool_version,
                "command_str": res.command_str,
                "raw_output": (res.stdout or "") + (f"\n--- STDERR ---\n{res.stderr}" if res.stderr else ""),
                "subdomains": subs,
            }

        if tool_name == "dnsx":
            from app.adapters.additional_tools import _find, run_dnsx_records

            b = _find(["dnsx"])
            if not b:
                return {"installed": False, "records": []}
            res, recs = asyncio.run(run_dnsx_records(rctx, b, target))  # type: ignore[arg-type]
            return {
                "installed": True,
                "cancelled_by_user": bool(res.cancelled_by_user),
                "exit_code": res.exit_code,
                "tool_version": res.tool_version,
                "command_str": res.command_str,
                "raw_output": (res.stdout or "") + (f"\n--- STDERR ---\n{res.stderr}" if res.stderr else ""),
                "records": recs,
            }

        if tool_name == "sqlmap":
            from app.adapters.sqli_adapter import SQLiAssessmentAdapter

            ad = SQLiAssessmentAdapter()
            if not ad.sqlmap_bin:
                return {"installed": False, "findings": []}
            res = asyncio.run(
                ad.assess_target(
                    rctx,  # type: ignore[arg-type]
                    target,
                    parameter=str(kw.get("parameter", "")),
                    preferred_engine="sqlmap",
                    allow_fallback=bool(kw.get("allow_fallback", True)),
                )
            )
            res["findings"] = [f.__dict__ if hasattr(f, "__dict__") else f for f in (res.get("findings") or [])]
            return {"installed": True, **res}

        raise ValueError(f"Unsupported worker-web tool: {tool_name}")
    finally:
        clear_cancel_step(task_id)


@celery_app.task(name="flawhawk.network.exec_probe")
def celery_network_exec_probe(tool_name: str, host: str, port: int = 0, kwargs: dict[str, Any] | None = None) -> Dict[str, Any]:
    """Execute non-destructive network CLI probes inside Docker worker-network."""
    from app.adapters.additional_tools import (
        _find,
        run_enum4linux_ng_safe,
        run_ldapsearch_rootdse,
        run_netexec_smb_audit,
        run_rpcclient_null_check,
        run_rpcinfo_probe,
        run_showmount_exports,
        run_smbclient_anon_shares,
        run_snmpwalk_explicit,
        run_ssh_audit,
        run_sslscan_audit,
    )

    kw = dict(kwargs or {})
    if tool_name == "ssh_audit":
        b = _find(["ssh-audit"])
        if not b:
            return {"installed": False, "findings": []}
        ex, fnds = asyncio.run(run_ssh_audit(None, b, host, int(port or 22)))
        return {"installed": True, "command_str": ex.command_str, "tool_version": ex.tool_version, "raw_output": (ex.stdout or "") + (f"\n--- STDERR ---\n{ex.stderr}" if ex.stderr else ""), "findings": fnds}
    if tool_name == "sslscan":
        b = _find(["sslscan"])
        if not b:
            return {"installed": False, "findings": []}
        ex, fnds = asyncio.run(run_sslscan_audit(None, b, host, int(port or 443)))
        return {"installed": True, "command_str": ex.command_str, "tool_version": ex.tool_version, "raw_output": (ex.stdout or "") + (f"\n--- STDERR ---\n{ex.stderr}" if ex.stderr else ""), "findings": fnds}
    if tool_name == "smbclient":
        b = _find(["smbclient"])
        if not b:
            return {"installed": False, "shares": [], "anonymous_listed": False}
        out = asyncio.run(run_smbclient_anon_shares(None, b, host, int(port or 445)))
        ex = out.pop("execution", None)
        return {"installed": True, "command_str": ex.command_str if ex else "", "raw_output": ((ex.stdout or "") + (f"\n--- STDERR ---\n{ex.stderr}" if ex.stderr else "")) if ex else "", **out}
    if tool_name == "rpcclient":
        b = _find(["rpcclient"])
        if not b:
            return {"installed": False, "null_session_allowed": False}
        out = asyncio.run(run_rpcclient_null_check(None, b, host))
        ex = out.pop("execution", None)
        return {"installed": True, "command_str": ex.command_str if ex else "", "raw_output": ((ex.stdout or "") + (f"\n--- STDERR ---\n{ex.stderr}" if ex.stderr else "")) if ex else "", **out}
    if tool_name == "netexec":
        b = _find(["nxc", "netexec"])
        if not b:
            return {"installed": False, "null_auth_allowed": False, "guest_login_allowed": False, "shares": [], "open_shares": []}
        out = asyncio.run(run_netexec_smb_audit(None, b, host, int(port or 445)))
        ex = out.pop("execution", None)
        return {"installed": True, "command_str": ex.command_str if ex else "", "tool_version": ex.tool_version if ex else "nxc", **out}
    if tool_name == "enum4linux_ng":
        b = _find(["enum4linux-ng"])
        if not b:
            return {"installed": False, "shares": [], "os_info": {}}
        out = asyncio.run(run_enum4linux_ng_safe(None, b, host))
        ex = out.pop("execution", None)
        return {"installed": True, "command_str": ex.command_str if ex else "", "raw_output": ((ex.stdout or "") + (f"\n--- STDERR ---\n{ex.stderr}" if ex.stderr else "")) if ex else "", **out}
    if tool_name == "ldapsearch":
        b = _find(["ldapsearch"])
        if not b:
            return {"installed": False, "anonymous_rootdse": False, "base_read_allowed": False, "naming_contexts": []}
        out = asyncio.run(run_ldapsearch_rootdse(None, b, host, int(port or 389), use_tls=bool(kw.get("use_tls"))))
        ex = out.pop("execution", None)
        raw_out = out.pop("raw_output", "") or (((ex.stdout or "") + (f"\n--- STDERR ---\n{ex.stderr}" if ex.stderr else "")) if ex else "")
        return {"installed": True, "command_str": ex.command_str if ex else "", "raw_output": raw_out, **out}
    if tool_name == "showmount":
        b = _find(["showmount"])
        if not b:
            return {"installed": False, "exports": []}
        out = asyncio.run(run_showmount_exports(None, b, host))
        ex = out.pop("execution", None)
        return {"installed": True, "command_str": ex.command_str if ex else "", "raw_output": ((ex.stdout or "") + (f"\n--- STDERR ---\n{ex.stderr}" if ex.stderr else "")) if ex else "", **out}
    if tool_name == "rpcinfo":
        b = _find(["rpcinfo"])
        if not b:
            return {"installed": False, "services": []}
        out = asyncio.run(run_rpcinfo_probe(None, b, host))
        ex = out.pop("execution", None)
        return {"installed": True, "command_str": ex.command_str if ex else "", "raw_output": ((ex.stdout or "") + (f"\n--- STDERR ---\n{ex.stderr}" if ex.stderr else "")) if ex else "", **out}
    if tool_name == "snmpwalk":
        b = _find(["snmpwalk"])
        if not b:
            return {"installed": False, "responded": False}
        out = asyncio.run(run_snmpwalk_explicit(None, b, host, int(port or 161), str(kw.get("community", ""))))
        ex = out.pop("execution", None)
        return {"installed": True, "command_str": ex.command_str if ex else "", "raw_output": ((ex.stdout or "") + (f"\n--- STDERR ---\n{ex.stderr}" if ex.stderr else "")) if ex else "", **out}
    raise ValueError(f"Unsupported worker-network probe: {tool_name}")
