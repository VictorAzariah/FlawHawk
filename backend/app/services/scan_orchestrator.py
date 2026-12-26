"""
Scan Orchestrator coordinating Modes 1-3, Brute Force / Content Discovery module,
Network Service Misconfiguration Assessment, Subdomain/DNS, Cloud/Trivy,
9-stage Red Team Reconnaissance (with EndpointGalaxy), and Auth Posture checks.
"""

from __future__ import annotations

import asyncio
import json
import re
import tempfile
import time
import uuid
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from app.adapters.additional_tools import _find, run_arjun_discovery, run_httpx_probe, run_nikto_safe, run_whatweb_fingerprint
from app.adapters.base import ExecutionResult, probe_version, run_managed_subprocess
from app.adapters.bloodhound_adapter import BloodHoundAdapter
from app.adapters.endpoint_galaxy import EndpointGalaxyAdapter
from app.adapters.katana_adapter import KatanaAdapter
from app.adapters.nmap_adapter import (
    NmapAdapter,
    NmapHostResult,
    NmapPortRecord,
    build_service_enum_command,
    build_tcp_profile_command,
    build_udp_important_command,
)
from app.adapters.nuclei_adapter import NucleiAdapter
from app.adapters.offat_adapter import OffatAdapter, scan_source_routes_static
from app.adapters.path_discovery import DirectoryDiscoveryService
from app.adapters.sqli_adapter import SQLiAssessmentAdapter
from app.adapters.surface_ip_adapter import SurfaceIpInventoryAdapter
from app.adapters.wapiti_adapter import WapitiAdapter
from app.adapters.web_tools import find_httpx_bin, find_wpscan_bin, split_safe_custom_args
from app.config import DATA_DIR, REDIS_URL, detect_subdomain_wordlist
from app.core.database import Database, row_to_dict, utcnow_iso
from app.core.rate_limiter import HostRateGovernor
from app.core.risk_profiles import get_risk_profile, validate_cve_ids, validate_risk_request
from app.core.scope_engine import ScopeEngine
from app.core.security import SecretVault, redact_secrets
from app.core.task_engine import TaskContext, TaskEngine
from app.core.worker_bridge import drain_worker_logs, read_worker_telemetry, set_cancel_step
from app.models.schemas import (
    ApiAssessmentRequest,
    AuthPostureRequest,
    BloodHoundCollectionRequest,
    BruteForceModuleRequest,
    CloudScanRequest,
    ImportScanLaunchRequest,
    KatanaCrawlRequest,
    Mode1ScanRequest,
    Mode2ScanRequest,
    Mode3ScanRequest,
    NetworkAuditRequest,
    OffatScanRequest,
    ParamMiningRequest,
    RedTeamReconRequest,
    SubdomainScanRequest,
    SurfaceIpInventoryRequest,
    WapitiScanRequest,
)
from app.services.param_classifier import classify_parameters, extract_url_params
from app.services.passive_url_intel import (
    check_urls_liveness,
    fetch_urlscan_endpoints,
    fetch_wayback_cdx_endpoints,
    is_public_domain,
)
from app.services.api_assessor import ApiAssessor
from app.services.auth_posture import AuthPostureService
from app.services.cloud_assessor import CloudAssessor
from app.services.discovery import run_passive_subdomain_discovery
from app.services.enterprise_intel import AssetRepository
from app.services.findings_service import FindingsService
from app.services.import_parsers import parse_imported_scan
from app.services.js_analyzer import analyze_target_js_assets
from app.services.network_assessor import NetworkAssessor, check_dns_zone_transfer
from app.services.validators import validate_ip_list, validate_port_records, validate_url_list
from app.services.version_intel import VersionIntelService, extract_product_version_candidates
from app.services.web_assessor import WebAssessor


class ScanOrchestrator:
    """High-level coordinator translating validated assessment requests into tracked background jobs."""

    def __init__(
        self,
        db: Database,
        scope_engine: ScopeEngine,
        rate_governor: HostRateGovernor,
        task_engine: TaskEngine,
        findings_service: FindingsService,
        asset_repo: AssetRepository,
        burp_service: Optional[Any] = None,
        email_service: Optional[Any] = None,
    ) -> None:
        self.db = db
        self.scope_engine = scope_engine
        self.rate_governor = rate_governor
        self.task_engine = task_engine
        self.findings = findings_service
        self.assets = asset_repo
        self.burp = burp_service
        self.email = email_service
        self.web_assessor = WebAssessor(rate_governor)
        self.dir_service = DirectoryDiscoveryService(rate_governor)
        self.cloud_assessor = CloudAssessor(scope_engine, rate_governor)
        self.network_assessor = NetworkAssessor(scope_engine, rate_governor)
        self.auth_posture = AuthPostureService(rate_governor)
        self.version_intel = VersionIntelService(db)
        self.api_assessor = ApiAssessor(rate_governor)
        self.sqli = SQLiAssessmentAdapter()
        self.bloodhound = BloodHoundAdapter()

    def _get_global_settings(self) -> Dict[str, Any]:
        return self.db.get_setting("global_settings", {}) or {}

    def _get_custom_tool_paths(self) -> Dict[str, str]:
        return dict(self._get_global_settings().get("tool_paths") or {})

    async def _dispatch_remote_celery(
        self,
        ctx: TaskContext,
        celery_task: Any,
        *,
        args: tuple[Any, ...],
        kwargs: Optional[Dict[str, Any]] = None,
        queue: str,
        tool_label: str,
        project_id: str = "",
        run_id: str = "",
    ) -> Dict[str, Any]:
        """
        Dispatch a Celery worker task and poll cooperatively with NO premature timeout:
          - Streams real worker logs & telemetry (RPS, %, PID, live ports/URLs/findings)
          - Honors per-process `Cancel Process` without aborting the parent assessment
          - Honors full task `Cancel` / `Emergency Stop` and kills the remote subprocess cleanly
        """
        async_res = celery_task.apply_async(args=args, kwargs=kwargs or {}, queue=queue)
        remote_id = str(async_res.id or "")
        ctx.begin_step(tool_label, celery_task_id=remote_id)
        log_off = 0
        started = time.monotonic()
        last_hb = started
        base_ports = 0
        try:
            cur_t = self.task_engine.get_task(ctx.task_id)
            if cur_t:
                base_ports = int(cur_t.get("ports_discovered") or 0)
            while True:
                if ctx.cancelled or self.task_engine.emergency_stopped:
                    set_cancel_step(remote_id)
                    raise asyncio.CancelledError("Task cancelled during remote worker execution.")
                if ctx.step_cancelled:
                    set_cancel_step(remote_id)
                    # Give worker up to 8s to terminate child process cleanly and return
                    for _ in range(16):
                        if await asyncio.to_thread(async_res.ready):
                            break
                        await asyncio.sleep(0.5)
                    return {"installed": True, "cancelled_by_user": True, "exit_code": -15}
                while not ctx.pause_event.is_set() or self.task_engine.global_paused:
                    if ctx.cancelled or self.task_engine.emergency_stopped:
                        set_cancel_step(remote_id)
                        raise asyncio.CancelledError("Task cancelled while paused.")
                    await asyncio.sleep(0.5)

                new_logs, log_off = await asyncio.to_thread(drain_worker_logs, remote_id, log_off)
                for entry in new_logs:
                    ctx.log(entry["message"], level=entry["level"])

                tel = await asyncio.to_thread(read_worker_telemetry, remote_id)
                if tel:
                    upd: Dict[str, Any] = {}
                    for k in ("pid", "current_rate", "progress", "progress_indeterminate", "executed_command", "tool_version"):
                        if k in tel and tel[k] is not None:
                            upd[k] = tel[k]
                    if tel.get("live_ports_hint"):
                        upd["ports_discovered"] = max(base_ports, int(tel["live_ports_hint"]))
                    if upd:
                        ctx.update(**upd)
                    if project_id and run_id:
                        self._sync_run_metrics(
                            ctx,
                            project_id,
                            run_id,
                            extra_urls=int(tel.get("live_urls_hint") or 0),
                            extra_findings=int(tel.get("live_findings_hint") or 0),
                        )

                if await asyncio.to_thread(async_res.ready):
                    # Drain any trailing logs/telemetry before returning
                    tail_logs, log_off = await asyncio.to_thread(drain_worker_logs, remote_id, log_off)
                    for entry in tail_logs:
                        ctx.log(entry["message"], level=entry["level"])
                    res_data = await asyncio.to_thread(async_res.get, timeout=15)
                    return dict(res_data or {})

                now = time.monotonic()
                if now - last_hb >= 120.0:
                    last_hb = now
                    mins = int((now - started) // 60)
                    ctx.log(f"[HEARTBEAT] '{tool_label}' still running ({mins}m elapsed). You can click 'Cancel Process' anytime to skip this step.")
                await asyncio.sleep(1.0)
        finally:
            ctx.end_step()
            ctx.update(progress=None, progress_indeterminate=1)

    def _sync_run_metrics(
        self,
        ctx: Optional[TaskContext],
        project_id: str,
        run_id: str,
        *,
        ports_discovered: Optional[int] = None,
        extra_urls: int = 0,
        extra_findings: int = 0,
        include_rate: bool = False,
    ) -> None:
        if not ctx or not project_id or not run_id:
            return
        try:
            with self.db.connection() as conn:
                f_row = conn.execute(
                    "SELECT COUNT(*) AS c FROM findings WHERE project_id = ? AND assessment_run_id = ?",
                    (project_id, run_id),
                ).fetchone()
                u_row = conn.execute(
                    "SELECT COUNT(*) AS c FROM discovered_endpoints WHERE project_id = ? AND assessment_run_id = ?",
                    (project_id, run_id),
                ).fetchone()
            upd: Dict[str, Any] = {
                "findings_discovered": int(f_row["c"] if f_row else 0) + max(0, extra_findings),
                "urls_discovered": int(u_row["c"] if u_row else 0) + max(0, extra_urls),
            }
            if ports_discovered is not None:
                upd["ports_discovered"] = max(0, int(ports_discovered))
            if include_rate:
                upd["current_rate"] = round(self.rate_governor.current_observed_rps(), 2)
            ctx.update(**upd)
        except Exception:
            pass

    async def _run_nmap_phase(
        self,
        ctx: TaskContext,
        nmap: NmapAdapter,
        scan_kind: str,
        target_ip: str,
        *,
        profile: str = "default_ports",
        rate_pps: float = 10.0,
        ports: Optional[List[int]] = None,
        udp_ports: Optional[List[int]] = None,
        timeout_sec: Optional[float] = None,
        risk_level: str = "medium",
        custom_nmap_args: Optional[List[str]] = None,
        project_id: str = "",
        run_id: str = "",
    ) -> Optional[tuple[ExecutionResult, List[NmapHostResult]]]:
        """Run Nmap locally or offload to Docker worker-network via Celery with live telemetry & cancel control."""
        from app.adapters.nmap_adapter import validate_nmap_args
        prof = get_risk_profile(risk_level)
        eff_rate = max(rate_pps, prof.nmap_rate_pps) if risk_level != "low" else rate_pps
        safe_extra = validate_nmap_args(list(custom_nmap_args or [])) if custom_nmap_args else []
        if nmap.is_available():
            if scan_kind == "tcp":
                args = build_tcp_profile_command(nmap.binary, [target_ip], profile=profile, rate_pps=eff_rate, risk_level=risk_level, extra_safe_args=safe_extra or None)  # type: ignore[arg-type]
            elif scan_kind == "udp":
                args = build_udp_important_command(nmap.binary, [target_ip], udp_ports=udp_ports, rate_pps=min(eff_rate, 15.0))  # type: ignore[arg-type]
            else:
                args = build_service_enum_command(nmap.binary, target_ip, ports or [], rate_pps=min(eff_rate, 25.0), risk_level=risk_level)  # type: ignore[arg-type]
                if safe_extra:
                    args = validate_nmap_args(args[:-1] + safe_extra + [args[-1]])
            ctx.begin_step(f"nmap ({scan_kind})")
            try:
                return await nmap.run_scan(ctx, args, timeout_sec=None)
            finally:
                ctx.end_step()

        if REDIS_URL:
            try:
                from app.core.celery_app import celery_nmap_scan

                ctx.log(f"Dispatching Nmap ({scan_kind}, risk={risk_level}) scan for {target_ip} to worker-network queue.")
                remote = await self._dispatch_remote_celery(
                    ctx,
                    celery_nmap_scan,
                    args=(scan_kind, target_ip),
                    kwargs={"profile": profile, "rate_pps": eff_rate, "ports": ports, "udp_ports": udp_ports, "risk_level": risk_level},
                    queue="network",
                    tool_label=f"nmap ({scan_kind})",
                    project_id=project_id,
                    run_id=run_id,
                )
                if remote.get("cancelled_by_user"):
                    ctx.log(f"Nmap ({scan_kind}) skipped by user; continuing remaining assessment stages.", level="WARN")
                    return None
                if not remote.get("installed"):
                    ctx.log(str(remote.get("error") or "worker-network Nmap unavailable."), level="WARN")
                    return None
                hosts = [
                    NmapHostResult(
                        ip=h["ip"],
                        status="up",
                        ports=[NmapPortRecord(**p) for p in (h.get("ports") or [])],
                    )
                    for h in (remote.get("hosts") or [])
                ]
                exec_res = ExecutionResult(
                    command=[remote.get("command_str", f"worker-network:nmap:{scan_kind}")],
                    command_str=remote.get("command_str", f"worker-network:nmap:{scan_kind}"),
                    working_directory="/app",
                    tool_version=str(remote.get("tool_version", "")),
                    exit_code=int(remote.get("exit_code", 0)),
                    stdout=str(remote.get("raw_output", "")),
                    stderr="",
                    cancelled_by_user=bool(remote.get("cancelled_by_user", False)),
                )
                return exec_res, hosts
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                ctx.log(f"worker-network Nmap dispatch failed ({exc}); continuing with built-in probes.", level="WARN")
                return None
        return None

    def _require_valid_project(self, project_id: str) -> str:
        pid = (project_id or "").strip()
        if not pid:
            raise ValueError("Please select or create an authorized project before launching a scan.")
        with self.db.connection() as conn:
            row = conn.execute("SELECT id FROM projects WHERE id = ?", (pid,)).fetchone()
        if not row:
            raise ValueError(f"Selected project '{pid}' does not exist. Create or select a valid project first.")
        self.scope_engine.get_scope(pid)
        return pid

    def _create_run(self, project_id: str, mode: str, targets_count: int, summary: str, risk_level: str = "medium") -> str:
        pid = self._require_valid_project(project_id)
        run_id = f"run-{uuid.uuid4().hex[:12]}"
        with self.db.connection() as conn:
            conn.execute(
                """
                INSERT INTO assessment_runs (id, project_id, mode, summary, status, targets_count, findings_count, risk_level, started_at)
                VALUES (?, ?, ?, ?, 'running', ?, 0, ?, ?)
                """,
                (run_id, pid, mode, summary, targets_count, risk_level or "medium", utcnow_iso()),
            )
        return run_id

    async def _run_dns_axfr_checks(
        self,
        ctx: TaskContext,
        project_id: str,
        run_id: str,
        domains: List[str],
        *,
        target_ips: Optional[List[str]] = None,
        dns_server_ips: Optional[List[str]] = None,
        category: str = "network",
    ) -> int:
        """Run in-scope DNS zone transfer (AXFR) checks with full raw evidence & findings."""
        import socket as _sock
        cand_domains: List[str] = []
        seen_d: set[str] = set()

        def _add_dom(raw: str) -> None:
            d = (raw or "").strip().lower().rstrip(".")
            if not d or "." not in d or d.replace(".", "").isdigit() or ":" in d:
                return
            if d not in seen_d:
                seen_d.add(d)
                cand_domains.append(d)

        for d in domains or []:
            _add_dom(d)
        try:
            scope = self.scope_engine.get_scope(project_id)
            for sd in scope.authorized_domains or []:
                _add_dom(sd)
        except Exception:
            pass
        for ip_s in (target_ips or [])[:15]:
            if ip_s and any(ch.isalpha() for ch in ip_s):
                _add_dom(ip_s)
                continue
            try:
                host_ptr = await asyncio.to_thread(lambda ip_v=ip_s: _sock.gethostbyaddr(ip_v)[0])
                parts = host_ptr.lower().rstrip(".").split(".")
                if len(parts) >= 2:
                    _add_dom(".".join(parts[-2:]))
            except Exception:
                continue

        if not cand_domains:
            return 0
        ctx.update(phase="dns_zone_transfer_axfr", tool="dns_axfr")
        created = 0
        for dom in cand_domains[:12]:
            await ctx.checkpoint()
            if not self.scope_engine.check_target(project_id, dom, "dns_tls_audit").allowed:
                continue
            explicit_ns = [ip_s for ip_s in (dns_server_ips or []) if self.scope_engine.check_target(project_id, ip_s, "dns_tls_audit").allowed]
            dns_res = await asyncio.to_thread(check_dns_zone_transfer, dom, 4.0, explicit_nameservers=explicit_ns or None)
            self._record_evidence(
                project_id=project_id,
                task_id=ctx.task_id,
                artifact_type="dns_axfr",
                tool="dns_axfr",
                tool_version="dnspython",
                target=dom,
                executed_command=str(dns_res.get("command_str") or f"dig AXFR {dom}"),
                summary=f"AXFR={'ALLOWED' if dns_res.get('axfr_allowed') else 'denied/none'}, nameservers={len(dns_res.get('nameservers') or [])}, records={len(dns_res.get('records') or [])}",
                raw_output=str(dns_res.get("raw_output") or ""),
            )
            for df in dns_res.get("findings") or []:
                self.findings.upsert_finding(
                    project_id=project_id,
                    asset=dom,
                    domain=dom,
                    title=df["title"],
                    description=df["description"],
                    severity=df["severity"],
                    confidence=df["confidence"],
                    cwe=df.get("cwe", "CWE-200"),
                    evidence=df["evidence"],
                    affected_endpoint=df["affected_endpoint"],
                    detection_tool="flawhawk_dns_audit",
                    assessment_method=str(dns_res.get("command_str") or "Authoritative Nameserver AXFR Check"),
                    evidence_source_type="dns_axfr",
                    recommended_fix=df["recommended_fix"],
                    finding_category=category,
                    assessment_run_id=run_id,
                )
                created += 1
        return created

    async def _collect_nessus_evidence(
        self,
        ctx: TaskContext,
        project_id: str,
        run_id: str,
        host_ip: str,
        hostname: str,
        imp_f: List[Dict[str, Any]],
        detected_fmt: str,
        web_urls: List[str],
        net_findings: List[Dict[str, Any]],
        cve_nuclei_matches: Dict[str, List[Dict[str, Any]]],
    ) -> int:
        """
        Safely verify imported Nessus vulnerabilities (HTTP headers, TLS cert/proto, network probes,
        Nuclei CVE matches & Exploit-DB metadata), update each finding, and record a consolidated
        `nessus_evidence` artifact included in HTML/DOCX/PDF reports.
        """
        import socket as _sock
        import ssl as _ssl
        import httpx as _httpx

        if not imp_f:
            return 0
        ctx.update(phase="nessus_evidence_verification", tool="nessus_evidence")

        web_by_port: Dict[int, str] = {}
        for wu in web_urls:
            p = urlparse(wu).port or (443 if wu.startswith("https://") else 80)
            web_by_port[p] = wu
        net_by_port: Dict[int, List[Dict[str, Any]]] = {}
        for nf in net_findings:
            if nf.get("port"):
                net_by_port.setdefault(int(nf["port"]), []).append(nf)

        http_cache: Dict[str, Dict[str, Any]] = {}
        tls_cache: Dict[int, str] = {}
        blocks: List[str] = [f"=== NESSUS VULNERABILITY VERIFICATION EVIDENCE ({host_ip}) ==="]
        updated_cnt = 0

        async def _probe_http(url_v: str) -> Dict[str, Any]:
            if url_v in http_cache:
                return http_cache[url_v]
            try:
                async with _httpx.AsyncClient(verify=False, follow_redirects=False, timeout=8.0) as client:
                    resp = await client.get(url_v)
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                interesting = {k: hdrs[k] for k in ("server", "x-powered-by", "x-aspnet-version", "strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options", "www-authenticate", "location") if k in hdrs}
                info = {
                    "ok": True,
                    "req": f"GET {urlparse(url_v).path or '/'} HTTP/1.1\nHost: {urlparse(url_v).netloc}",
                    "resp": f"HTTP {resp.status_code}\n" + "\n".join(f"{k}: {v}" for k, v in interesting.items()) + (f"\nBody snippet: {resp.text[:350]}" if resp.text else ""),
                    "summary": f"HTTP {resp.status_code} (Server={hdrs.get('server', '-')}, X-Powered-By={hdrs.get('x-powered-by', '-')})",
                }
            except Exception as exc:
                info = {"ok": False, "req": f"GET {url_v}", "resp": "", "summary": f"HTTP check error: {exc}"}
            http_cache[url_v] = info
            return info

        def _probe_tls(port_v: int) -> str:
            if port_v in tls_cache:
                return tls_cache[port_v]
            try:
                sctx = _ssl.create_default_context()
                sctx.check_hostname = False
                sctx.verify_mode = _ssl.CERT_NONE
                with _sock.create_connection((host_ip, port_v), timeout=6.0) as raw_s:
                    with sctx.wrap_socket(raw_s, server_hostname=hostname or host_ip) as ss:
                        ver = ss.version() or "unknown"
                        ciph = ss.cipher()
                        cert = ss.getpeercert(binary_form=False) or {}
                        out = f"Negotiated TLS={ver}, Cipher={ciph[0] if ciph else '-'} ({ciph[2] if ciph else '-'} bits)"
                        if cert.get("notAfter"):
                            out += f", Expires={cert['notAfter']}"
                        tls_cache[port_v] = out
                        return out
            except Exception as exc:
                tls_cache[port_v] = f"TLS check unavailable on {host_ip}:{port_v}: {exc}"
                return tls_cache[port_v]

        for nf in imp_f:
            await ctx.checkpoint()
            title = str(nf.get("title") or "")
            t_low = title.lower()
            pnum = int(nf["port"]) if nf.get("port") else None
            svc = str(nf.get("service") or nf.get("protocol") or "").lower()
            pid = str(nf.get("plugin_id") or "").strip()
            cve_str = str(nf.get("cve") or "").strip()
            cves = [c.strip().upper() for c in re.findall(r"CVE-\d{4}-\d{4,7}", cve_str, re.IGNORECASE)]
            orig_out = str(nf.get("plugin_output") or nf.get("evidence") or "").strip()
            refs = list(nf.get("references") or [])

            live_parts: List[str] = []
            ver_status = "imported_needs_review"
            http_req_ex = ""
            http_resp_ex = ""
            is_web_f = bool(
                (pnum and pnum in web_by_port)
                or any(k in svc or k in t_low for k in ("http", "www", "web", "iis", "apache", "nginx", "cookie", "header", "asp.net", "php"))
            )

            # 1) CVE matches from live Nuclei + VersionIntel Exploit-DB metadata
            for cid in cves:
                if cid in cve_nuclei_matches:
                    for nm in cve_nuclei_matches[cid]:
                        live_parts.append(f"[Nuclei VERIFIED] {cid} matched template={nm.get('template_id')} at {nm.get('matched_at')}")
                    ver_status = "confirmed"
                try:
                    c_enr = await self.version_intel.lookup_cve(cid)
                    refs = sorted(set(refs + list(c_enr.get("sources") or [])))
                    if c_enr.get("kev"):
                        live_parts.append(f"[CISA KEV] {cid} is actively exploited (due={c_enr.get('kev_due_date') or '-'})")
                    for er in (c_enr.get("exploit_refs") or []):
                        live_parts.append(f"[Exploit-DB] EDB-{er.get('id')} [Vulnerable: {er.get('vulnerable_version') or '-'}] {er.get('title', '')} — {er.get('url', '')}")
                        if er.get("url"):
                            refs.append(er["url"])
                except Exception:
                    pass

            # 2) Safe HTTP evidence capture
            if is_web_f and pnum:
                wu = web_by_port.get(pnum) or (f"{'https' if pnum in (443, 8443) else 'http'}://{host_ip}:{pnum}")
                h_info = await _probe_http(wu)
                if h_info.get("ok"):
                    http_req_ex = h_info["req"]
                    http_resp_ex = h_info["resp"]
                    live_parts.append(f"[Live HTTP] {h_info['summary']}\n{h_info['resp']}")
                    if ver_status != "confirmed":
                        ver_status = "corroborated_banner"

            # 3) Safe TLS/SSL evidence capture
            if pnum and any(k in t_low or k in svc for k in ("ssl", "tls", "cipher", "certificate", "x.509", "poodle", "beast", "sweet32", "rc4", "heartbleed", "hsts")):
                tls_ev = await asyncio.to_thread(_probe_tls, pnum)
                live_parts.append(f"[Live TLS] {tls_ev}")
                if ver_status != "confirmed" and tls_ev.startswith("Negotiated TLS="):
                    ver_status = "corroborated_banner"

            # 4) Corroborated live network_assessor findings on the same port
            if pnum and pnum in net_by_port:
                for net_hit in net_by_port[pnum]:
                    live_parts.append(f"[Live Protocol Check] {net_hit.get('title')}: {str(net_hit.get('evidence') or '')[:300]}")
                    net_words = set(re.findall(r"[a-z0-9]{4,}", str(net_hit.get("title") or "").lower()))
                    t_words = set(re.findall(r"[a-z0-9]{4,}", t_low))
                    if len(net_words & t_words) >= 2:
                        ver_status = "confirmed"
                    elif ver_status == "imported_needs_review":
                        ver_status = "corroborated_banner"

            combined_ev = (
                f"=== ORIGINAL NESSUS OUTPUT (Plugin {pid or 'n/a'}) ===\n{orig_out or '(none provided)'}"
                + ("\n\n=== LIVE VERIFICATION EVIDENCE ===\n" + "\n".join(live_parts) if live_parts else "\n\n=== LIVE VERIFICATION EVIDENCE ===\n(No automated non-destructive proof matched; manual review recommended.)")
            )
            blocks.append(
                f"\n--- [{str(nf.get('severity') or 'info').upper()}] {title} | Plugin={pid or 'n/a'} | {host_ip}:{pnum or '-'} | CVE={cve_str or '-'} | Status={ver_status} ---\n"
                + combined_ev
            )
            cat = "web" if is_web_f else "network"
            self.findings.upsert_finding(
                project_id=project_id,
                asset=host_ip,
                ip_address=host_ip,
                domain=hostname,
                port=pnum,
                service=svc or str(nf.get("protocol") or ""),
                title=title,
                description=str(nf.get("description") or title),
                severity=str(nf.get("severity") or "informational"),
                confidence="high" if ver_status == "confirmed" else ("medium" if ver_status == "corroborated_banner" else "low"),
                verification_status=ver_status,
                cve=cve_str,
                cvss=nf.get("cvss"),
                evidence=combined_ev,
                http_request_excerpt=http_req_ex,
                http_response_excerpt=http_resp_ex,
                affected_endpoint=f"{host_ip}:{pnum}" if pnum else host_ip,
                detection_tool=detected_fmt,
                assessment_method=f"Imported {detected_fmt} + Non-Destructive Live Verification",
                evidence_source_type="nessus_verified" if ver_status == "confirmed" else "nessus_imported",
                reproduction_summary=f"Verify Plugin {pid or 'n/a'} on {host_ip}:{pnum or '-'} (status={ver_status}).",
                recommended_fix=str(nf.get("recommended_fix") or "Verify and apply vendor remediation."),
                references=sorted(set(refs)),
                finding_category=cat,
                assessment_run_id=run_id,
            )
            updated_cnt += 1

        self._record_evidence(
            project_id=project_id,
            task_id=ctx.task_id,
            artifact_type="nessus_evidence",
            tool="nessus_evidence",
            tool_version=detected_fmt,
            target=host_ip,
            executed_command=f"verify_nessus_findings --source {detected_fmt} --target {host_ip} --findings {updated_cnt}",
            summary=f"Collected verification evidence for {updated_cnt} Nessus finding(s) on {host_ip}",
            raw_output="\n".join(blocks),
        )
        return updated_cnt

    async def _run_specific_cve_audit(
        self,
        ctx: TaskContext,
        project_id: str,
        run_id: str,
        targets: List[str],
        specific_cve: str,
    ) -> int:
        cves = validate_cve_ids(specific_cve)
        if not cves or not targets:
            return 0
        nuclei = NucleiAdapter(self._get_custom_tool_paths().get("nuclei"))
        if not nuclei.is_available() and not REDIS_URL:
            ctx.log(f"Specific CVE test ({', '.join(cves)}) requested, but Nuclei binary is unavailable on this host.", level="WARN")
            return 0
        created = 0
        ctx.update(phase=f"specific_cve_nuclei ({', '.join(cves)})", tool="nuclei")
        for tgt in targets[:8]:
            await ctx.checkpoint()
            try:
                raw_out = ""
                if nuclei.is_available():
                    res, n_findings = await nuclei.scan_specific_cve(ctx, tgt, ",".join(cves))
                    cmd_s, ver_s, ex_c = res.command_str, res.tool_version, res.exit_code
                    raw_out = (res.stdout or "") + (f"\n--- STDERR ---\n{res.stderr}" if res.stderr else "")
                else:
                    from app.core.celery_app import celery_web_exec_tool
                    ctx.log(f"Dispatching Nuclei specific CVE ({','.join(cves)}) on {tgt} to worker-web queue.")
                    rem = await self._dispatch_remote_celery(
                        ctx,
                        celery_web_exec_tool,
                        args=("nuclei_cve", tgt),
                        kwargs={"kwargs": {"cve_ids": ",".join(cves)}},
                        queue="web",
                        tool_label="nuclei_cve",
                        project_id=project_id,
                        run_id=run_id,
                    )
                    if rem.get("cancelled_by_user"):
                        continue
                    if not rem.get("installed"):
                        ctx.log("worker-web Nuclei unavailable.", level="WARN")
                        continue
                    from app.adapters.nuclei_adapter import NucleiFindingRecord
                    n_findings = [NucleiFindingRecord(**item) for item in (rem.get("findings") or [])]
                    cmd_s, ver_s, ex_c = str(rem.get("command_str", "")), str(rem.get("tool_version", "")), int(rem.get("exit_code", 0))
                    raw_out = str(rem.get("raw_output", ""))
                self._record_evidence(
                    project_id=project_id,
                    task_id=ctx.task_id,
                    artifact_type="nuclei_specific_cve_jsonl",
                    tool="nuclei",
                    tool_version=ver_s,
                    target=tgt,
                    executed_command=cmd_s,
                    summary=f"CVEs={','.join(cves)}, matches={len(n_findings)}, exit={ex_c}",
                    raw_output=raw_out,
                )
                for nf in n_findings:
                    self.findings.upsert_finding(
                        project_id=project_id,
                        asset=tgt,
                        title=nf.name,
                        description=nf.description or f"Targeted Nuclei CVE template match ({nf.template_id})",
                        severity=nf.severity if nf.severity in ("critical", "high", "medium", "low") else "high",
                        confidence="high",
                        cve=nf.cve or cves[0],
                        cwe=nf.cwe,
                        evidence=f"Targeted CVE Check ({', '.join(cves)}) | Template: {nf.template_id} | Matched: {nf.matched_at}",
                        affected_endpoint=nf.matched_at or tgt,
                        detection_tool="nuclei",
                        tool_version=ver_s,
                        assessment_method=cmd_s,
                        recommended_fix="Patch or mitigate the confirmed CVE according to vendor security advisories.",
                        references=nf.reference,
                        finding_category="cve_specific",
                        assessment_run_id=run_id,
                    )
                    created += 1
            except Exception as exc:
                ctx.log(f"Specific CVE check on {tgt} warning: {exc}", level="WARN")
        return created

    def _emit_version_disclosure(
        self,
        *,
        project_id: str,
        run_id: str,
        asset: str,
        label: str,
        banner_value: str,
        detection_tool: str,
        affected_endpoint: str,
        category: str = "network",
        ip_address: str = "",
        domain: str = "",
        port: Optional[int] = None,
        service: str = "",
        is_web: bool = False,
    ) -> None:
        title_prefix = "Info Disclosure - Web Application Banner Exposed" if is_web else "Info Disclosure - Service Version Exposed"
        self.findings.upsert_finding(
            project_id=project_id,
            asset=asset,
            ip_address=ip_address,
            domain=domain,
            port=port,
            service=service,
            title=f"{title_prefix} ({label})",
            description=f"The target exposes software/version banner metadata (`{banner_value[:240]}`), aiding reconnaissance and targeted vulnerability mapping.",
            severity="informational",
            confidence="high",
            cwe="CWE-200",
            evidence=f"Exposed banner ({detection_tool}): {banner_value[:300]}",
            affected_endpoint=affected_endpoint,
            detection_tool=detection_tool,
            assessment_method="Passive Banner & Version Metadata Inspection",
            evidence_source_type="version_disclosure",
            reproduction_summary=f"Inspect service/HTTP banner on {affected_endpoint} using {detection_tool}.",
            recommended_fix=(
                "Suppress or genericize version headers (e.g., `ServerTokens Prod` / `ServerSignature Off` in Apache, `server_tokens off` in nginx, remove `X-Powered-By` / `X-AspNet-Version`, or hide runtime banners)."
                if is_web
                else "Restrict or obscure service version banners where supported (e.g., SSH DebianBanner no, SMTP smtpd_banner generic string, FTP ftpd_banner generic string) and keep software patched."
            ),
            assessment_run_id=run_id,
            finding_category=category,
        )

    def _emit_version_intel_findings(
        self,
        *,
        project_id: str,
        run_id: str,
        asset: str,
        intel: Dict[str, Any],
        raw_banner: str,
        affected_endpoint: str,
        category: str = "network",
        ip_address: str = "",
        domain: str = "",
        port: Optional[int] = None,
        service: str = "",
        title_prefix: str = "",
    ) -> int:
        created = 0
        for cve_item in intel.get("cves") or []:
            cvss_val = cve_item.get("cvss")
            is_kev = bool(cve_item.get("kev"))
            sev = "critical" if (is_kev and cvss_val and float(cvss_val) >= 9.0) else ("high" if (is_kev or (cvss_val and float(cvss_val) >= 7.0)) else "medium")
            conf = cve_item.get("confidence", intel.get("confidence", "potentially_affected"))
            caveat = f" ({cve_item['backport_caveat']})" if cve_item.get("backport_caveat") else ""
            edb_list = cve_item.get("exploit_refs") or []
            edb_lines = [
                f"EDB-{r.get('id')} [Vulnerable: {r.get('vulnerable_version') or intel['version']}] {r.get('title', '')} — {r.get('url', '')}"
                for r in edb_list if r.get("id")
            ]
            edb_note = (" | Exploit-DB PoCs (" + str(len(edb_lines)) + "): " + "; ".join(edb_lines)) if edb_lines else ""
            kev_note = " | CISA KEV: YES" if is_kev else ""
            epss_note = f" | EPSS: {cve_item['epss']:.4f}" if cve_item.get("epss") is not None else ""
            prefix = f"{title_prefix} " if title_prefix else ""
            self.findings.upsert_finding(
                project_id=project_id,
                asset=asset,
                ip_address=ip_address,
                domain=domain,
                port=port,
                service=service,
                title=f"{cve_item['cve']}: {prefix}{intel['product']} {intel['version']} Version Intelligence Match",
                description=f"{cve_item.get('summary', '')}{caveat}{kev_note}{epss_note}{edb_note}".strip(),
                severity=sev,
                confidence=conf,
                cve=cve_item["cve"],
                cvss=float(cvss_val) if cvss_val is not None else None,
                evidence=f"Detected banner: {raw_banner[:220]} | CPE={intel.get('cpe') or 'n/a'} | Confidence={conf}{kev_note}{epss_note}{caveat}" + ("\n" + "\n".join(edb_lines) if edb_lines else ""),
                affected_endpoint=affected_endpoint,
                detection_tool="flawhawk_version_intel",
                assessment_method="CVE / CISA KEV / FIRST EPSS / Exploit-DB Metadata Correlation",
                evidence_source_type="version_intel",
                reproduction_summary=f"Verify exact distro/upstream package patch level for {intel['product']} {intel['version']} on {affected_endpoint}.",
                recommended_fix=f"Upgrade {intel['product']} or verify vendor security backport for {cve_item['cve']}.",
                references=sorted(set(list(cve_item.get("sources") or []) + [r["url"] for r in edb_list if r.get("url")])),
                assessment_run_id=run_id,
                finding_category=category,
            )
            created += 1

        # Record full Exploit-DB metadata list as a dedicated evidence artifact whenever PoCs match
        all_intel_edb = intel.get("exploit_refs") or []
        if all_intel_edb:
            self._record_evidence(
                project_id=project_id,
                task_id="exploitdb_intel",
                artifact_type="exploitdb_metadata",
                tool="exploitdb",
                tool_version="files_exploits.csv",
                target=f"{asset} ({intel['product']} {intel['version']})",
                executed_command=f"searchsploit -j {intel['product']} {intel['version']}",
                summary=f"Matched {len(all_intel_edb)} Exploit-DB PoC metadata reference(s) for {intel['product']} {intel['version']}",
                raw_output="\n".join(
                    f"EDB-{r.get('id')} | Vulnerable Version: {r.get('vulnerable_version') or intel['version']} | "
                    f"Platform: {r.get('platform') or '-'} | Date: {r.get('date') or '-'} | "
                    f"PoC: {r.get('title') or ''} | URL: {r.get('url') or ''}"
                    for r in all_intel_edb
                ),
            )

        # If Exploit-DB matched product+version directly without a CVE entry, record metadata reference finding
        if not (intel.get("cves") or []) and all_intel_edb:
            edb_list = all_intel_edb
            urls = [r["url"] for r in edb_list if r.get("url")]
            edb_lines = [
                f"EDB-{r.get('id')} [Vulnerable: {r.get('vulnerable_version') or intel['version']}] {r.get('title', '')} — {r.get('url', '')}"
                for r in edb_list if r.get("id")
            ]
            summary_lines = "; ".join(edb_lines)
            self.findings.upsert_finding(
                project_id=project_id,
                asset=asset,
                ip_address=ip_address,
                domain=domain,
                port=port,
                service=service,
                title=f"Exploit-DB Reference Match: {intel['product']} {intel['version']} ({len(edb_list)} PoCs)",
                description=f"Public Exploit-DB metadata references match the exposed banner `{raw_banner[:200]}`. Verify applicability and backport status manually:\n" + "\n".join(edb_lines),
                severity="medium",
                confidence="potentially_affected",
                evidence=f"Banner: {raw_banner[:220]} | Matches ({len(edb_list)}):\n" + "\n".join(edb_lines),
                affected_endpoint=affected_endpoint,
                detection_tool="flawhawk_version_intel",
                assessment_method="Exploit-DB Metadata Index Lookup (References Only)",
                evidence_source_type="version_intel",
                reproduction_summary=f"Confirm exact software version and patch state of {intel['product']} {intel['version']} on {affected_endpoint}.",
                recommended_fix=f"Review vendor advisories and upgrade {intel['product']} if vulnerable.",
                references=urls,
                assessment_run_id=run_id,
                finding_category=category,
            )
            created += 1
        return created

    async def _process_nmap_nse_scripts(
        self,
        project_id: str,
        run_id: str,
        target: str,
        ports_records: List[NmapPortRecord],
        *,
        category: str = "network",
        ip_address: str = "",
        domain: str = "",
    ) -> int:
        """Process Nmap NSE script outputs, flagging high-volume `http-enum` hits as likely false positives."""
        from app.adapters.nmap_adapter import analyze_http_enum_output

        created = 0
        for p in ports_records:
            for sc in p.scripts or []:
                sid = (sc.get("id") or "").strip()
                out_s = (sc.get("output") or "").strip()
                if not sid or not out_s:
                    continue
                if sid == "http-enum":
                    fp_chk = analyze_http_enum_output(out_s)
                    if fp_chk["count"] == 0:
                        continue
                    title = (
                        f"Nmap http-enum Returned {fp_chk['count']} Paths (Likely False Positive) — Port {p.port}"
                        if fp_chk["likely_false_positive"]
                        else f"Nmap http-enum Discovered Paths ({fp_chk['count']}) — Port {p.port}"
                    )
                    desc = (
                        fp_chk["reason"]
                        if fp_chk["likely_false_positive"]
                        else "Nmap http-enum reported candidate web paths; verify manually."
                    )
                    self.findings.upsert_finding(
                        project_id=project_id,
                        asset=target,
                        ip_address=ip_address,
                        domain=domain,
                        port=p.port,
                        service=p.service_name or "http",
                        title=title,
                        description=desc,
                        severity="informational",
                        confidence=fp_chk["confidence"],
                        cwe="CWE-200",
                        evidence=out_s[:1000],
                        affected_endpoint=f"{target}:{p.port}/{p.protocol}",
                        detection_tool="nmap",
                        assessment_method="nmap --script http-enum (FP-checked)",
                        recommended_fix="Verify against a nonexistent path (soft-404 baseline) and cross-check with PathPlunderer before reporting paths as exposures.",
                        finding_category=category,
                        assessment_run_id=run_id,
                    )
                    created += 1
                elif "vulnerable" in out_s.lower() and "not vulnerable" not in out_s.lower():
                    likely_only = "likely vulnerable" in out_s.lower()
                    self.findings.upsert_finding(
                        project_id=project_id,
                        asset=target,
                        ip_address=ip_address,
                        domain=domain,
                        port=p.port,
                        service=p.service_name or "",
                        title=f"Nmap NSE Potential Vulnerability: {sid} (Port {p.port})",
                        description=f"Nmap NSE script '{sid}' flagged a potential vulnerability (vuln mode; brute/dos/exploit excluded).",
                        severity="medium" if likely_only else "high",
                        confidence="low" if likely_only else "medium",
                        cwe="",
                        evidence=out_s[:1000],
                        affected_endpoint=f"{target}:{p.port}/{p.protocol}",
                        detection_tool="nmap",
                        assessment_method=f"nmap --script {sid}",
                        recommended_fix="Confirm the script indicator manually against the service configuration and patch level before remediation.",
                        finding_category=category,
                        assessment_run_id=run_id,
                    )
                    created += 1
        return created

    async def _evaluate_nmap_ports_cve_intel(
        self,
        project_id: str,
        run_id: str,
        target_ip: str,
        ports_records: List[NmapPortRecord],
        *,
        category: str = "network",
    ) -> int:
        created = 0
        created += await self._process_nmap_nse_scripts(
            project_id, run_id, target_ip, ports_records, category=category, ip_address=target_ip
        )
        for p in ports_records:
            if not (p.product or p.version or p.extrainfo or p.cpes):
                continue
            banner_str = " ".join(x for x in (p.product, p.version, p.extrainfo) if x).strip() or (p.cpes[0] if p.cpes else "")
            label = f"{p.product or p.service_name} {p.version}".strip() or banner_str[:60]
            self._emit_version_disclosure(
                project_id=project_id,
                run_id=run_id,
                asset=target_ip,
                label=label,
                banner_value=banner_str,
                detection_tool="nmap",
                affected_endpoint=f"{target_ip}:{p.port}/{p.protocol}",
                category="network",
                ip_address=target_ip,
                port=p.port,
                service=p.service_name,
                is_web=False,
            )
            created += 1
            intel = await self.version_intel.lookup_software(
                product=p.product or p.service_name,
                version=p.version,
                extrainfo=p.extrainfo,
                cpe=p.cpes[0] if p.cpes else "",
            )
            created += self._emit_version_intel_findings(
                project_id=project_id,
                run_id=run_id,
                asset=target_ip,
                intel=intel,
                raw_banner=banner_str,
                affected_endpoint=f"{target_ip}:{p.port}/{p.protocol}",
                category="network",
                ip_address=target_ip,
                port=p.port,
                service=p.service_name,
            )
        return created

    async def _evaluate_text_banners_and_intel(
        self,
        *,
        project_id: str,
        run_id: str,
        asset: str,
        raw_text: str,
        detection_tool: str,
        affected_endpoint: str,
        category: str = "network",
        ip_address: str = "",
        domain: str = "",
        port: Optional[int] = None,
        service: str = "",
        is_web: bool = False,
        enable_intel: bool = True,
    ) -> int:
        created = 0
        cands = extract_product_version_candidates(raw_text)
        for prod, ver, ctx_str in cands[:6]:
            self._emit_version_disclosure(
                project_id=project_id,
                run_id=run_id,
                asset=asset,
                label=f"{prod} {ver}",
                banner_value=ctx_str,
                detection_tool=detection_tool,
                affected_endpoint=affected_endpoint,
                category=category,
                ip_address=ip_address,
                domain=domain,
                port=port,
                service=service,
                is_web=is_web,
            )
            created += 1
            if enable_intel:
                intel = await self.version_intel.lookup_software(product=prod, version=ver, extrainfo=ctx_str)
                created += self._emit_version_intel_findings(
                    project_id=project_id,
                    run_id=run_id,
                    asset=asset,
                    intel=intel,
                    raw_banner=ctx_str,
                    affected_endpoint=affected_endpoint,
                    category=category,
                    ip_address=ip_address,
                    domain=domain,
                    port=port,
                    service=service,
                    title_prefix="Web Server" if is_web else "",
                )
        return created

    def _finish_run(self, project_id: str, run_id: str, status: str = "completed") -> None:
        mode = "scan"
        with self.db.connection() as conn:
            cnt_row = conn.execute(
                "SELECT COUNT(*) AS c FROM findings WHERE project_id = ? AND assessment_run_id = ?",
                (project_id, run_id),
            ).fetchone()
            cnt = int(cnt_row["c"]) if cnt_row else 0
            r_row = conn.execute("SELECT mode FROM assessment_runs WHERE id = ?", (run_id,)).fetchone()
            if r_row:
                mode = str(r_row["mode"] or "scan")
            conn.execute(
                "UPDATE assessment_runs SET status = ?, findings_count = ?, finished_at = ? WHERE id = ?",
                (status, cnt, utcnow_iso(), run_id),
            )
        if self.email is not None and status in ("completed", "failed"):
            import threading
            threading.Thread(
                target=self.email.send_scan_completion_if_enabled,
                args=(project_id, run_id, mode, status),
                daemon=True,
            ).start()

    def _record_evidence(
        self,
        *,
        project_id: str,
        task_id: str,
        artifact_type: str,
        tool: str,
        tool_version: str,
        target: str,
        executed_command: str,
        summary: str,
        raw_output: str = "",
    ) -> None:
        ev_id = f"ev-{uuid.uuid4().hex[:12]}"
        file_path = ""
        if raw_output and raw_output.strip():
            try:
                ev_dir = DATA_DIR / "evidence"
                ev_dir.mkdir(parents=True, exist_ok=True)
                safe_tool = "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in (tool or "tool"))[:40]
                out_f = ev_dir / f"{ev_id}_{safe_tool}.txt"
                from app.core.output_filter import clean_tool_output
                clean_raw = clean_tool_output(redact_secrets(raw_output), strip_flawhawk_telemetry=True)
                out_f.write_text(clean_raw, encoding="utf-8", errors="replace")
                file_path = str(out_f)
            except Exception:
                file_path = ""
        with self.db.connection() as conn:
            conn.execute(
                """
                INSERT INTO evidence_artifacts (
                    id, project_id, task_id, artifact_type, tool, tool_version, target, executed_command, file_path, summary, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ev_id,
                    project_id,
                    task_id,
                    artifact_type,
                    tool,
                    tool_version,
                    target,
                    executed_command,
                    file_path,
                    summary[:2000],
                    utcnow_iso(),
                ),
            )

    async def _run_web_sequence(
        self,
        ctx: TaskContext,
        project_id: str,
        run_id: str,
        url: str,
        *,
        ip_address: str = "",
        domain: str = "",
        port: Optional[int] = None,
        run_dir: bool = True,
        run_nuclei: bool = True,
        run_katana: bool = True,
        run_wapiti: bool = False,
        run_whatweb: bool = False,
        run_nikto: bool = False,
        run_offat_spec: bool = True,
        run_auth: bool = True,
        dir_pref: str = "auto",
        custom_wordlist: Optional[str] = None,
        proxy_url: str = "",
        parent_asset_id: Optional[str] = None,
        risk_level: str = "medium",
        run_js_analysis: bool = True,
        run_param_mining: bool = False,
        run_passive_archive: bool = True,
        run_sqli_check: bool = False,
        sqli_engine: str = "auto",
        custom_tool_args: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        prof = get_risk_profile(risk_level)
        chk = self.scope_engine.check_target(project_id, url, "web_assessment")
        if not chk.allowed:
            ctx.log(f"Skipping {url}: {chk.reason}", level="WARN")
            return {"skipped": True, "reason": chk.reason}

        web_asset_id = self.assets.upsert_asset(
            project_id=project_id,
            asset_type="web_app",
            value=url,
            ip_address=ip_address,
            domain=domain,
            port=port,
            url=url,
            verification_status="verified",
            discovery_source="web_assessor",
        )
        if parent_asset_id:
            self.assets.add_edge(project_id, parent_asset_id, web_asset_id, "serves_web_app")

        findings_created = 0
        custom_paths = self._get_custom_tool_paths()
        tool_states = self.db.get_tool_states()
        def _is_enabled(tname: str) -> bool:
            return bool((tool_states.get(tname) or {}).get("enabled", True))

        eff_proxy = (
            proxy_url
            or (self.burp.get_active_proxy_url() if self.burp else "")
            or str(self._get_global_settings().get("burp_proxy_url") or "")
        )

        # Stage 1: HTTP Probing (External httpx binary if present + Built-in HTTP/TLS Auditor)
        ctx.update(phase="stage1_http_probing", status="running", tool="httpx + web_assessor")
        httpx_tech: List[str] = []
        httpx_bin = find_httpx_bin(custom_paths.get("httpx"))
        if httpx_bin and _is_enabled("httpx"):
            t0 = time.monotonic()
            try:
                hx_res, hx_recs = await run_httpx_probe(ctx, httpx_bin, url, proxy_url=eff_proxy)
                self.db.record_tool_execution("httpx", status="completed" if hx_res.exit_code == 0 else "failed", error=hx_res.stderr[:200], duration_sec=time.monotonic() - t0)
                if hx_recs:
                    httpx_tech = hx_recs[0].get("technologies") or []
                self._record_evidence(
                    project_id=project_id, task_id=ctx.task_id, artifact_type="httpx_jsonl",
                    tool="httpx", tool_version=hx_res.tool_version, target=url,
                    executed_command=hx_res.command_str, summary=f"Records={len(hx_recs)}, tech={', '.join(httpx_tech[:6])}",
                    raw_output=(hx_res.stdout or "") + (f"\n--- STDERR ---\n{hx_res.stderr}" if hx_res.stderr else ""),
                )
            except Exception as exc:
                self.db.record_tool_execution("httpx", status="failed", error=str(exc), duration_sec=time.monotonic() - t0)

        web_res = await self.web_assessor.assess_web_target(ctx, url, proxy_url=eff_proxy)
        all_tech = sorted(set((web_res.get("technologies") or []) + httpx_tech))
        http_req_ex = f"GET {url}\nHost: {urlparse(url).netloc}"
        http_resp_ex = f"HTTP {web_res.get('status_code')}\nServer: {(web_res.get('headers') or {}).get('server', '')}"
        for f in web_res["findings"]:
            self.findings.upsert_finding(
                project_id=project_id,
                asset=url,
                ip_address=ip_address,
                domain=domain,
                port=port,
                service="http/https",
                title=f["title"],
                description=f["description"],
                severity=f["severity"],
                confidence=f["confidence"],
                cwe=f.get("cwe", ""),
                evidence=f["evidence"],
                affected_endpoint=f["affected_endpoint"],
                detection_tool="flawhawk_web_assessor",
                tool_version="2.0",
                assessment_method="Stage 1 HTTP/TLS, Headers, Methods, CORS, Forms & CMS Hygiene Audit",
                recommended_fix=f["recommended_fix"],
                http_request_excerpt=http_req_ex,
                http_response_excerpt=http_resp_ex,
                finding_category="web",
                assessment_run_id=run_id,
            )
            findings_created += 1

        # Web Server & Application Banner Info Disclosure + Exploit-DB / KEV / EPSS / NVD Version Intelligence
        web_headers = {str(k).lower(): str(v).strip() for k, v in (web_res.get("headers") or {}).items() if v}
        banner_headers = (
            "server",
            "x-powered-by",
            "x-aspnet-version",
            "x-aspnetmvc-version",
            "x-generator",
            "x-runtime",
            "x-version",
            "via",
            "x-drupal-cache",
        )
        for hdr_name in banner_headers:
            hdr_val = web_headers.get(hdr_name, "").strip()
            if not hdr_val:
                continue
            self._emit_version_disclosure(
                project_id=project_id,
                run_id=run_id,
                asset=url,
                label=f"{hdr_name}: {hdr_val[:60]}",
                banner_value=f"{hdr_name}: {hdr_val}",
                detection_tool="flawhawk_web_assessor",
                affected_endpoint=url,
                category="web",
                ip_address=ip_address,
                domain=domain,
                port=port,
                service="http/https",
                is_web=True,
            )
            findings_created += 1
            if prof.enable_cve_version_lookup:
                findings_created += await self._evaluate_text_banners_and_intel(
                    project_id=project_id,
                    run_id=run_id,
                    asset=url,
                    raw_text=hdr_val,
                    detection_tool="flawhawk_web_assessor",
                    affected_endpoint=url,
                    category="web",
                    ip_address=ip_address,
                    domain=domain,
                    port=port,
                    service="http/https",
                    is_web=True,
                    enable_intel=True,
                )

        # Also inspect httpx-discovered versioned tech banners
        if httpx_tech:
            findings_created += await self._evaluate_text_banners_and_intel(
                project_id=project_id,
                run_id=run_id,
                asset=url,
                raw_text=" ".join(httpx_tech),
                detection_tool="httpx",
                affected_endpoint=url,
                category="web",
                ip_address=ip_address,
                domain=domain,
                port=port,
                service="http/https",
                is_web=True,
                enable_intel=prof.enable_cve_version_lookup,
            )

        self.assets.upsert_asset(
            project_id=project_id,
            asset_type="web_app",
            value=url,
            url=url,
            metadata={"technologies": all_tech, "tls": web_res["tls"], "status_code": web_res["status_code"]},
        )
        self._record_discovered_endpoint(
            project_id=project_id, run_id=run_id, url=url, method="GET",
            source="web_assessor", status_code=web_res.get("status_code"),
        )
        self._sync_run_metrics(
            ctx,
            project_id,
            run_id,
            ports_discovered=(1 if (web_res.get("status_code") and port) else None),
            include_rate=True,
        )

        if run_auth and "auth_posture" in self.scope_engine.get_scope(project_id).permitted_categories:
            await ctx.checkpoint()
            ctx.update(phase="auth_posture_audit")
            auth_res = await self.auth_posture.audit_target(ctx, url)
            for f in auth_res["findings"]:
                self.findings.upsert_finding(
                    project_id=project_id,
                    asset=url,
                    ip_address=ip_address,
                    domain=domain,
                    port=port,
                    service="http/https",
                    title=f["title"],
                    description=f["description"],
                    severity=f["severity"],
                    confidence=f["confidence"],
                    cwe=f.get("cwe", ""),
                    evidence=f["evidence"],
                    affected_endpoint=f["affected_endpoint"],
                    detection_tool="flawhawk_auth_posture",
                    tool_version="1.0",
                    assessment_method="Non-intrusive Authentication & XML-RPC Configuration Check",
                    recommended_fix=f["recommended_fix"],
                    assessment_run_id=run_id,
                )
                findings_created += 1

        # Stage 2: Safe Nuclei Assessment
        if run_nuclei and _is_enabled("nuclei"):
            await ctx.checkpoint()
            nuclei = NucleiAdapter(custom_paths.get("nuclei"))
            if nuclei.is_available():
                ctx.update(phase=f"stage2_nuclei_{prof.nuclei_mode}", tool="nuclei")
                t0 = time.monotonic()
                try:
                    extra_nuclei = split_safe_custom_args(str((custom_tool_args or {}).get("nuclei") or ""))
                    res, n_findings = await nuclei.scan_target(ctx, url, rate_limit_rps=(float(prof.nuclei_rate_limit) if prof.nuclei_rate_limit is not None else None), risk_level=risk_level, extra_args=extra_nuclei or None)
                    self.db.record_tool_execution("nuclei", status="completed" if res.exit_code == 0 else "failed", error=res.stderr[:200], duration_sec=time.monotonic() - t0)
                    self._record_evidence(
                        project_id=project_id, task_id=ctx.task_id, artifact_type="nuclei_jsonl",
                        tool="nuclei", tool_version=res.tool_version, target=url,
                        executed_command=res.command_str, summary=f"Findings={len(n_findings)}, exit={res.exit_code}",
                        raw_output=(res.stdout or "") + (f"\n--- STDERR ---\n{res.stderr}" if res.stderr else ""),
                    )
                    for nf in n_findings:
                        n_refs = list(nf.reference or [])
                        n_desc = nf.description or f"Nuclei safe template detection ({nf.template_id})"
                        if nf.cve and prof.enable_cve_version_lookup:
                            cve_enr = await self.version_intel.lookup_cve(nf.cve)
                            n_refs = sorted(set(n_refs + list(cve_enr.get("sources") or [])))
                            edb_l = cve_enr.get("exploit_refs") or []
                            if edb_l:
                                n_refs = sorted(set(n_refs + [r["url"] for r in edb_l if r.get("url")]))
                                edb_txt = "; ".join(
                                    f"EDB-{r.get('id')} [Vulnerable: {r.get('vulnerable_version') or '-'}] {r.get('title', '')} ({r.get('url', '')})"
                                    for r in edb_l if r.get("id")
                                )
                                if edb_txt:
                                    n_desc += f" | Exploit-DB PoCs ({len(edb_l)}): {edb_txt}"
                            if cve_enr.get("kev"):
                                n_desc += " | CISA KEV: YES"
                            if cve_enr.get("epss") is not None:
                                n_desc += f" | EPSS: {cve_enr['epss']:.4f}"
                        self.findings.upsert_finding(
                            project_id=project_id,
                            asset=url,
                            ip_address=ip_address,
                            domain=domain,
                            port=port,
                            service="http/https",
                            title=nf.name,
                            description=n_desc,
                            severity=nf.severity,
                            confidence="medium",
                            cve=nf.cve,
                            cwe=nf.cwe,
                            evidence=f"Template: {nf.template_id} | Matched: {nf.matched_at}" + (f" | Extracted: {', '.join(nf.extracted_results[:5])}" if nf.extracted_results else ""),
                            affected_endpoint=nf.matched_at or url,
                            detection_tool="nuclei",
                            tool_version=res.tool_version,
                            assessment_method=res.command_str,
                            recommended_fix="Review template exposure details and apply configuration hardening.",
                            references=n_refs,
                            assessment_run_id=run_id,
                        )
                        findings_created += 1
                        # Feed any Nuclei tech/version detections into banner disclosure + Exploit-DB/KEV/NVD intel
                        n_blob = " ".join([nf.name] + list(nf.extracted_results or []))
                        if nf.extracted_results or any(t in ("tech", "detect", "version", "fingerprint") for t in (nf.tags or [])):
                            findings_created += await self._evaluate_text_banners_and_intel(
                                project_id=project_id,
                                run_id=run_id,
                                asset=url,
                                raw_text=n_blob,
                                detection_tool="nuclei",
                                affected_endpoint=nf.matched_at or url,
                                category="web",
                                ip_address=ip_address,
                                domain=domain,
                                port=port,
                                service="http/https",
                                is_web=True,
                                enable_intel=prof.enable_cve_version_lookup,
                            )
                except Exception as exc:
                    self.db.record_tool_execution("nuclei", status="failed", error=str(exc), duration_sec=time.monotonic() - t0)
                    ctx.log(f"Nuclei stage encountered an error ({exc}); continuing remaining web pipeline stages.", level="WARN")
            else:
                if REDIS_URL:
                    try:
                        from app.adapters.nuclei_adapter import NucleiFindingRecord
                        from app.core.celery_app import celery_web_exec_tool
                        ctx.update(phase=f"stage2_nuclei_{prof.nuclei_mode}_worker", tool="nuclei")
                        t0 = time.monotonic()
                        extra_nuclei = split_safe_custom_args(str((custom_tool_args or {}).get("nuclei") or ""))
                        rem_n = await self._dispatch_remote_celery(
                            ctx,
                            celery_web_exec_tool,
                            args=("nuclei", url),
                            kwargs={"kwargs": {"rate_limit_rps": (float(prof.nuclei_rate_limit) if prof.nuclei_rate_limit is not None else None), "risk_level": risk_level, "extra_args": extra_nuclei or None}},
                            queue="web",
                            tool_label="nuclei",
                            project_id=project_id,
                            run_id=run_id,
                        )
                        if rem_n.get("cancelled_by_user"):
                            ctx.log("Nuclei cancelled by user; continuing remaining web pipeline stages.", level="WARN")
                        elif rem_n.get("installed"):
                            n_findings = [NucleiFindingRecord(**item) for item in (rem_n.get("findings") or [])]
                            nuc_rc = int(rem_n.get("exit_code", 0))
                            self.db.record_tool_execution("nuclei", status="completed" if nuc_rc == 0 else "failed", error="" if nuc_rc == 0 else str(rem_n.get("stderr", ""))[:200], duration_sec=time.monotonic() - t0)
                            self._record_evidence(
                                project_id=project_id, task_id=ctx.task_id, artifact_type="nuclei_jsonl",
                                tool="nuclei", tool_version=str(rem_n.get("tool_version", "")), target=url,
                                executed_command=str(rem_n.get("command_str", "")), summary=f"Findings={len(n_findings)}, exit={rem_n.get('exit_code', 0)}",
                                raw_output=str(rem_n.get("raw_output", "")),
                            )
                            for nf in n_findings:
                                n_refs = list(nf.reference or [])
                                n_desc = nf.description or f"Nuclei detection ({nf.template_id})"
                                if nf.cve and prof.enable_cve_version_lookup:
                                    cve_enr = await self.version_intel.lookup_cve(nf.cve)
                                    n_refs = sorted(set(n_refs + list(cve_enr.get("sources") or [])))
                                    edb_l = cve_enr.get("exploit_refs") or []
                                    if edb_l:
                                        n_refs = sorted(set(n_refs + [r["url"] for r in edb_l if r.get("url")]))
                                        edb_txt = "; ".join(
                                            f"EDB-{r.get('id')} [Vulnerable: {r.get('vulnerable_version') or '-'}] {r.get('title', '')} ({r.get('url', '')})"
                                            for r in edb_l if r.get("id")
                                        )
                                        if edb_txt:
                                            n_desc += f" | Exploit-DB PoCs ({len(edb_l)}): {edb_txt}"
                                    if cve_enr.get("kev"):
                                        n_desc += " | CISA KEV: YES"
                                    if cve_enr.get("epss") is not None:
                                        n_desc += f" | EPSS: {cve_enr['epss']:.4f}"
                                self.findings.upsert_finding(
                                    project_id=project_id, asset=url, ip_address=ip_address, domain=domain, port=port,
                                    service="http/https", title=nf.name, description=n_desc,
                                    severity=nf.severity, confidence="medium", cve=nf.cve, cwe=nf.cwe,
                                    evidence=f"Template: {nf.template_id} | Matched: {nf.matched_at}" + (f" | Extracted: {', '.join(nf.extracted_results[:5])}" if nf.extracted_results else ""),
                                    affected_endpoint=nf.matched_at or url, detection_tool="nuclei",
                                    tool_version=str(rem_n.get("tool_version", "")), assessment_method=str(rem_n.get("command_str", "")),
                                    recommended_fix="Review template exposure details and apply configuration hardening.",
                                    references=n_refs, assessment_run_id=run_id,
                                )
                                findings_created += 1
                                n_blob = " ".join([nf.name] + list(nf.extracted_results or []))
                                if nf.extracted_results or any(t in ("tech", "detect", "version", "fingerprint") for t in (nf.tags or [])):
                                    findings_created += await self._evaluate_text_banners_and_intel(
                                        project_id=project_id, run_id=run_id, asset=url, raw_text=n_blob,
                                        detection_tool="nuclei", affected_endpoint=nf.matched_at or url,
                                        category="web", ip_address=ip_address, domain=domain, port=port,
                                        service="http/https", is_web=True, enable_intel=prof.enable_cve_version_lookup,
                                    )
                    except Exception as exc:
                        ctx.log(f"worker-web Nuclei dispatch failed ({exc}); continuing remaining web pipeline stages.", level="WARN")
                else:
                    ctx.log("Nuclei binary not installed; built-in safe HTTP/TLS checks completed.", level="INFO")
            self._sync_run_metrics(ctx, project_id, run_id)

        # Stage 3: Directory Discovery (PathPlunderer common.txt -> Gobuster -> Feroxbuster -> Built-in)
        dir_summary: Dict[str, Any] = {}
        if run_dir and self.scope_engine.check_target(project_id, url, "directory_discovery").allowed:
            await ctx.checkpoint()
            ctx.update(phase="stage3_pathplunderer_discovery", tool="pathplunderer")
            t0 = time.monotonic()
            dir_summary = await self.dir_service.discover(
                ctx,
                url,
                preference=dir_pref,
                custom_wordlist=custom_wordlist,
                rate_limit_rps=min(self.scope_engine.get_scope(project_id).rate_limit_rps, self.rate_governor.global_rps),
                proxy_url=eff_proxy,
                custom_paths=custom_paths,
                custom_tool_args=custom_tool_args,
                risk_level=risk_level,
            )
            used = str(dir_summary.get("tool_used") or "pathplunderer")
            self.db.record_tool_execution(used, status="completed", duration_sec=time.monotonic() - t0)
            eps = dir_summary.get("endpoints") or []
            pp_secrets = dir_summary.get("secrets") or []
            if eps or pp_secrets:
                self._record_evidence(
                    project_id=project_id,
                    task_id=ctx.task_id,
                    artifact_type="directory_discovery",
                    tool=used,
                    tool_version="4.3" if "pathplunderer" in used else "",
                    target=url,
                    executed_command=str(
                        dir_summary.get("command_str")
                        or (dir_summary.get("execution").command_str if getattr(dir_summary.get("execution"), "command_str", None) else f"{used} -u {url}")
                    ),
                    summary=f"Discovered {len(eps)} path(s), {len(pp_secrets)} secret(s): " + ", ".join(f"{e.path} ({e.status_code})" for e in eps[:18]),
                    raw_output=(
                        "=== PATHPLUNDERER / DIRECTORY DISCOVERY ===\n"
                        + "\n".join(f"[{e.status_code}] {e.url} ({e.content_length} bytes) source={e.source_tool}" for e in eps)
                        + ("\n\n=== SECRETS ===\n" + "\n".join(redact_secrets(json.dumps(s)) for s in pp_secrets) if pp_secrets else "")
                    ),
                )
            for sec_item in pp_secrets[:30]:
                sec_kind = str(sec_item.get("type") or sec_item.get("name") or sec_item.get("kind") or "Potential Secret")
                sec_url = str(sec_item.get("url") or url)
                raw_val = str(sec_item.get("value") or sec_item.get("match") or sec_item.get("secret") or "")
                masked = (raw_val[:4] + "..." + raw_val[-2:]) if len(raw_val) > 8 else "[redacted]"
                self.findings.upsert_finding(
                    project_id=project_id, asset=url, ip_address=ip_address, domain=domain, port=port,
                    service="http/https", title=f"Potential Secret Detected ({sec_kind})",
                    description=f"PathPlunderer secret scanner flagged a potential {sec_kind} at {sec_url}. Verify manually and rotate if valid.",
                    severity="high", confidence="medium", cwe="CWE-798",
                    evidence=f"Type: {sec_kind} | URL: {sec_url} | Match (redacted): {masked}",
                    affected_endpoint=sec_url, detection_tool="pathplunderer",
                    tool_version="4.3", assessment_method=str(dir_summary.get("command_str") or "pathplunderer --secrets"),
                    recommended_fix="Remove hardcoded credentials/tokens from public responses and rotate any exposed secrets immediately.",
                    assessment_run_id=run_id,
                )
                findings_created += 1
            ctx.update(urls_discovered=len(eps))
            _HIGH_SENS = {".env", ".git/head", "phpinfo.php", "web.config", ".htpasswd", "wp-config.php", "wp-config.php.bak"}
            _MED_SENS = {"_vti_cnf", "_vti_bin", "cgi-bin", "server-status", "server-info", "admin", "administrator", "backup", "backups", "config", "db", "debug", "logs", ".htaccess"}
            _INFO_SENS = {"aspnet_client", "robots.txt", "sitemap.xml", "crossdomain.xml", "templates", "uploads", "swagger", "api-docs", "graphql"}
            dir_check_urls: List[str] = []
            for ep in eps:
                self._record_discovered_endpoint(
                    project_id=project_id,
                    run_id=run_id,
                    url=ep.url,
                    method="GET",
                    source=ep.source_tool or used,
                    status_code=ep.status_code,
                )
                norm_p = ep.path.strip("/").lower()
                base_p = norm_p.split("/", 1)[0]
                if norm_p in _HIGH_SENS or base_p in _HIGH_SENS:
                    sev_p = "high" if ep.status_code == 200 else "medium"
                    self.findings.upsert_finding(
                        project_id=project_id, asset=url, ip_address=ip_address, domain=domain, port=port,
                        service="http/https", title=f"Sensitive Path Exposed ({ep.path})",
                        description=f"Directory discovery ({ep.source_tool or used}) detected HTTP {ep.status_code} at {ep.url}.",
                        severity=sev_p, confidence="medium", cwe="CWE-538",
                        evidence=f"URL: {ep.url} | Status: {ep.status_code} | Size: {ep.content_length} | Source: {ep.source_tool or used}",
                        affected_endpoint=ep.url, detection_tool=ep.source_tool or used,
                        assessment_method="Rate-limited directory discovery using approved wordlist",
                        recommended_fix="Restrict access to internal configuration, VCS, or status endpoints.",
                        assessment_run_id=run_id,
                    )
                    findings_created += 1
                elif norm_p in _MED_SENS or base_p in _MED_SENS:
                    self.findings.upsert_finding(
                        project_id=project_id, asset=url, ip_address=ip_address, domain=domain, port=port,
                        service="http/https", title=f"Sensitive Directory / Endpoint Discovered ({ep.path})",
                        description=f"Directory discovery ({ep.source_tool or used}) found HTTP {ep.status_code} at {ep.url}. Manually verify authorization and exposure.",
                        severity="medium" if ep.status_code == 200 else "low", confidence="medium", cwe="CWE-548",
                        evidence=f"URL: {ep.url} | Status: {ep.status_code} | Size: {ep.content_length} | Source: {ep.source_tool or used}",
                        affected_endpoint=ep.url, detection_tool=ep.source_tool or used,
                        assessment_method="Rate-limited directory discovery using approved wordlist",
                        recommended_fix="Confirm the directory is intentionally exposed, disable legacy extensions (e.g., FrontPage _vti_cnf/cgi-bin), and enforce access controls.",
                        assessment_run_id=run_id,
                    )
                    findings_created += 1
                elif norm_p in _INFO_SENS or base_p in _INFO_SENS:
                    self.findings.upsert_finding(
                        project_id=project_id, asset=url, ip_address=ip_address, domain=domain, port=port,
                        service="http/https", title=f"Interesting Path Discovered ({ep.path})",
                        description=f"Directory discovery ({ep.source_tool or used}) found HTTP {ep.status_code} at {ep.url}.",
                        severity="informational", confidence="medium", cwe="CWE-200",
                        evidence=f"URL: {ep.url} | Status: {ep.status_code} | Size: {ep.content_length} | Source: {ep.source_tool or used}",
                        affected_endpoint=ep.url, detection_tool=ep.source_tool or used,
                        assessment_method="Rate-limited directory discovery using approved wordlist",
                        recommended_fix="Review disclosed paths/metadata and remove unused server artifacts.",
                        assessment_run_id=run_id,
                    )
                    findings_created += 1
                if ep.status_code in (200, 301, 302) and "." not in ep.path.rsplit("/", 1)[-1]:
                    dir_check_urls.append(ep.url.rstrip("/") + "/")

            # Safe directory listing check on discovered folders (read-only single GET per folder, max 12)
            if dir_check_urls:
                import httpx as _hx
                _cl_kw: Dict[str, Any] = {"timeout": 6.0, "follow_redirects": True, "verify": False}
                if eff_proxy:
                    _cl_kw["proxy"] = eff_proxy
                try:
                    async with _hx.AsyncClient(**_cl_kw) as _dc:
                        for d_url in list(dict.fromkeys(dir_check_urls))[:12]:
                            if not self.scope_engine.check_target(project_id, d_url, "web_assessment").allowed:
                                continue
                            try:
                                _dr = await _dc.get(d_url)
                                _body = (_dr.text or "")[:8000].lower()
                                if _dr.status_code == 200 and any(sig in _body for sig in ("<title>index of", "to parent directory", "[to parent directory]", "<h1>index of", "directory listing for")):
                                    self.findings.upsert_finding(
                                        project_id=project_id, asset=url, ip_address=ip_address, domain=domain, port=port,
                                        service="http/https", title=f"Directory Listing Enabled ({urlparse(d_url).path})",
                                        description=f"HTTP GET {d_url} returned an open directory listing exposing files/folders.",
                                        severity="medium", confidence="confirmed", cwe="CWE-548",
                                        evidence=f"GET {d_url} -> HTTP 200 | Matched directory index marker.",
                                        affected_endpoint=d_url, detection_tool=used,
                                        assessment_method="Safe read-only HTTP GET check on PathPlunderer-discovered directory",
                                        recommended_fix="Disable directory browsing/autoindex on the web server (e.g., IIS Directory Browsing off, Apache Options -Indexes, Nginx autoindex off).",
                                        assessment_run_id=run_id,
                                    )
                                    findings_created += 1
                            except Exception:
                                continue
                except Exception:
                    pass
            self._sync_run_metrics(ctx, project_id, run_id, include_rate=True)

        # Stage 4: Katana Scope-Locked Web & JS Endpoint Crawling
        crawl_res: Dict[str, Any] = {}
        if run_katana and _is_enabled("katana"):
            await ctx.checkpoint()
            ctx.update(phase="stage4_katana_crawl", tool="katana")
            katana = KatanaAdapter(custom_paths.get("katana"))
            t0 = time.monotonic()
            try:
                extra_katana = split_safe_custom_args(str((custom_tool_args or {}).get("katana") or ""))
                if not katana.is_available() and REDIS_URL:
                    from app.core.celery_app import celery_web_exec_tool
                    rem_k = await self._dispatch_remote_celery(
                        ctx,
                        celery_web_exec_tool,
                        args=("katana", url),
                        kwargs={"kwargs": {"depth": 2, "rate_limit_rps": min(self.scope_engine.get_scope(project_id).rate_limit_rps, self.rate_governor.global_rps), "extra_args": extra_katana or None}},
                        queue="web",
                        tool_label="katana",
                        project_id=project_id,
                        run_id=run_id,
                    )
                    if rem_k.get("cancelled_by_user"):
                        ctx.log("Katana crawl cancelled by user; continuing remaining web pipeline stages.", level="WARN")
                    elif rem_k.get("installed"):
                        crawl_res = rem_k
                        self.db.record_tool_execution("katana", status="completed", duration_sec=time.monotonic() - t0)
                        meta_k = rem_k.get("execution_meta") or {}
                        self._record_evidence(
                            project_id=project_id, task_id=ctx.task_id, artifact_type="katana_jsonl",
                            tool="katana", tool_version=str(meta_k.get("tool_version", "")), target=url,
                            executed_command=str(meta_k.get("command_str", "")),
                            summary=f"Endpoints={len(rem_k.get('endpoints') or [])}, JS={len(rem_k.get('js_files') or [])}",
                            raw_output=str(rem_k.get("raw_output", "")) or ("=== ENDPOINTS ===\n" + "\n".join(str(x) for x in (rem_k.get("endpoints") or [])) + "\n\n=== JS FILES ===\n" + "\n".join(str(x) for x in (rem_k.get("js_files") or []))),
                        )
                else:
                    crawl_res = await katana.crawl(
                        ctx,
                        self.rate_governor,
                        url,
                        depth=2,
                        rate_limit_rps=min(self.scope_engine.get_scope(project_id).rate_limit_rps, self.rate_governor.global_rps),
                        proxy_url=eff_proxy,
                        extra_args=extra_katana or None,
                    )
                    self.db.record_tool_execution("katana" if crawl_res.get("tool_used") == "katana" else "builtin_crawler", status="completed", duration_sec=time.monotonic() - t0)
                    if crawl_res.get("execution"):
                        ex = crawl_res["execution"]
                        self._record_evidence(
                            project_id=project_id, task_id=ctx.task_id, artifact_type="katana_jsonl",
                            tool="katana", tool_version=ex.tool_version, target=url,
                            executed_command=ex.command_str, summary=f"Endpoints={len(crawl_res.get('endpoints') or [])}, JS={len(crawl_res.get('js_files') or [])}",
                            raw_output=(ex.stdout or "") + (f"\n--- STDERR ---\n{ex.stderr}" if ex.stderr else ""),
                        )
            except Exception as exc:
                self.db.record_tool_execution("katana", status="failed", error=str(exc), duration_sec=time.monotonic() - t0)

        # Record Katana crawled endpoints, JS files, and API specs with suspected parameter hints
        for k_url in (crawl_res.get("endpoints") or [])[:250]:
            self._record_discovered_endpoint(
                project_id=project_id, run_id=run_id, url=str(k_url), method="GET", source=str(crawl_res.get("tool_used") or "katana")
            )
        for js_u in (crawl_res.get("js_files") or [])[:80]:
            self._record_discovered_endpoint(
                project_id=project_id, run_id=run_id, url=str(js_u), method="GET", source="katana_js"
            )
        for sp_u in (crawl_res.get("api_specs") or [])[:20]:
            self._record_discovered_endpoint(
                project_id=project_id, run_id=run_id, url=str(sp_u), method="GET", source="api_spec"
            )
        self._sync_run_metrics(ctx, project_id, run_id, include_rate=True)

        # Stage 4b: Passive Public Archive Discovery (`urlscan.io` + Wayback Machine CDX) & liveness check
        working_seed_urls: List[str] = []
        archive_js_urls: List[str] = []
        if run_passive_archive:
            arch_host = (domain or urlparse(url).hostname or "").strip().lower()
            if is_public_domain(arch_host):
                await ctx.checkpoint()
                ctx.update(phase="stage4_passive_archive_intel", tool="urlscan + wayback_cdx")
                try:
                    us_urls, wb_urls = await asyncio.gather(
                        fetch_urlscan_endpoints(arch_host, limit=150),
                        fetch_wayback_cdx_endpoints(arch_host, limit=400),
                    )
                    combined_archive = list(dict.fromkeys(us_urls + wb_urls))
                    liveness_map = await check_urls_liveness(
                        combined_archive,
                        scope_engine=self.scope_engine,
                        project_id=project_id,
                        max_check=120,
                        concurrency=4,
                        timeout_sec=5.0,
                        proxy_url=eff_proxy,
                    )
                    for u_item in us_urls:
                        if self.scope_engine.check_target(project_id, u_item, "web_assessment").allowed:
                            self._record_discovered_endpoint(
                                project_id=project_id, run_id=run_id, url=u_item, method="GET",
                                source="urlscan", status_code=liveness_map.get(u_item),
                            )
                    for w_item in wb_urls:
                        if self.scope_engine.check_target(project_id, w_item, "web_assessment").allowed:
                            self._record_discovered_endpoint(
                                project_id=project_id, run_id=run_id, url=w_item, method="GET",
                                source="wayback_cdx", status_code=liveness_map.get(w_item),
                            )
                    live_cnt = sum(1 for code in liveness_map.values() if code is not None and 200 <= code < 400)
                    for cand_u, code in liveness_map.items():
                        if code is not None and 200 <= code < 300 and self.scope_engine.check_target(project_id, cand_u, "web_assessment").allowed:
                            p_low = urlparse(cand_u).path.lower()
                            if p_low.endswith(".js") and len(archive_js_urls) < 20:
                                archive_js_urls.append(cand_u)
                            elif len(cand_u) <= 140 and len(working_seed_urls) < 5:
                                working_seed_urls.append(cand_u)
                    self._record_evidence(
                        project_id=project_id, task_id=ctx.task_id, artifact_type="passive_archive_intel",
                        tool="wayback_cdx", target=arch_host,
                        executed_command=f"urlscan.io + wayback_cdx ({arch_host})",
                        summary=f"urlscan={len(us_urls)}, wayback_cdx={len(wb_urls)}, checked={len(liveness_map)}, working_2xx_3xx={live_cnt}",
                        raw_output="\n".join(f"[{liveness_map.get(u) if liveness_map.get(u) is not None else '-'}] {u}" for u in combined_archive),
                    )
                    ctx.log(
                        f"Passive archive intel ({arch_host}): urlscan={len(us_urls)}, wayback_cdx={len(wb_urls)}, "
                        f"checked={len(liveness_map)}, working_2xx_3xx={live_cnt}."
                    )
                    self._sync_run_metrics(ctx, project_id, run_id, include_rate=True)
                except Exception as exc:
                    ctx.log(f"Passive archive intel warning ({arch_host}): {exc}", level="WARN")
            else:
                ctx.log(f"Skipping urlscan.io / Wayback CDX for non-public target '{arch_host}'.")

        # Stage 5: Optional Specialized Web Checks (Wapiti / WhatWeb / Nikto / OFFAT Spec Analysis)
        discovered_specs = list(crawl_res.get("api_specs") or [])
        for ep_item in (dir_summary.get("endpoints") or []):
            if any(k in ep_item.path.lower() for k in ("swagger", "openapi", "api-docs")):
                discovered_specs.append(ep_item.url)

        if run_offat_spec and discovered_specs and _is_enabled("offat"):
            await ctx.checkpoint()
            ctx.update(phase="stage5_offat_api_spec", tool="offat")
            offat = OffatAdapter(custom_paths.get("offat"))
            for spec_u in sorted(set(discovered_specs))[:3]:
                if not self.scope_engine.check_target(project_id, spec_u, "web_assessment").allowed:
                    continue
                try:
                    sp_out = await offat.analyze_spec_url_or_dict(spec_url=spec_u, base_url=url, proxy_url=eff_proxy)
                    for sf in sp_out.get("findings") or []:
                        self.findings.upsert_finding(
                            project_id=project_id,
                            asset=url,
                            ip_address=ip_address,
                            domain=domain,
                            port=port,
                            service="http/https",
                            title=sf["title"],
                            description=sf["description"],
                            severity=sf["severity"],
                            confidence=sf["confidence"],
                            cwe=sf.get("cwe", ""),
                            owasp_category=sf.get("owasp_category", ""),
                            evidence=sf["evidence"],
                            affected_endpoint=sf["affected_endpoint"],
                            detection_tool=sf.get("detection_tool", "offat_spec_analyzer"),
                            assessment_method="OWASP OFFAT Static OpenAPI Specification Security Check",
                            recommended_fix=sf["recommended_fix"],
                            assessment_run_id=run_id,
                        )
                        findings_created += 1
                except Exception:
                    pass

        if run_wapiti and _is_enabled("wapiti"):
            await ctx.checkpoint()
            wapiti = WapitiAdapter(custom_paths.get("wapiti"))
            if wapiti.is_available():
                ctx.update(phase=f"stage5_wapiti_{risk_level}", tool="wapiti")
                t0 = time.monotonic()
                try:
                    extra_wapiti = split_safe_custom_args(str((custom_tool_args or {}).get("wapiti") or ""))
                    w_res, w_findings = await wapiti.scan_target(
                        ctx, url, approve_intrusive=(risk_level != "low"), risk_level=risk_level, proxy_url=eff_proxy, extra_args=extra_wapiti or None
                    )
                    self.db.record_tool_execution("wapiti", status="completed" if w_res.exit_code == 0 else "failed", error=w_res.stderr[:200], duration_sec=time.monotonic() - t0)
                    self._record_evidence(
                        project_id=project_id, task_id=ctx.task_id, artifact_type="wapiti_json",
                        tool="wapiti", tool_version=w_res.tool_version, target=url,
                        executed_command=w_res.command_str, summary=f"Findings={len(w_findings)}, exit={w_res.exit_code}",
                        raw_output=(w_res.stdout or "") + (f"\n--- STDERR ---\n{w_res.stderr}" if w_res.stderr else ""),
                    )
                    for wf in w_findings:
                        self.findings.upsert_finding(
                            project_id=project_id, asset=url, ip_address=ip_address, domain=domain, port=port,
                            service="http/https", title=wf["title"], description=wf["description"],
                            severity=wf["severity"], confidence=wf["confidence"], evidence=wf["evidence"],
                            affected_endpoint=wf["affected_endpoint"], detection_tool="wapiti",
                            tool_version=w_res.tool_version, assessment_method=w_res.command_str,
                            recommended_fix=wf["recommended_fix"], references=wf.get("references") or [], assessment_run_id=run_id,
                        )
                        findings_created += 1
                except Exception as exc:
                    self.db.record_tool_execution("wapiti", status="failed", error=str(exc), duration_sec=time.monotonic() - t0)
            elif REDIS_URL:
                try:
                    from app.core.celery_app import celery_web_exec_tool
                    ctx.update(phase=f"stage5_wapiti_{risk_level}_worker", tool="wapiti")
                    t0 = time.monotonic()
                    extra_wapiti = split_safe_custom_args(str((custom_tool_args or {}).get("wapiti") or ""))
                    rem_wp = await self._dispatch_remote_celery(
                        ctx,
                        celery_web_exec_tool,
                        args=("wapiti", url),
                        kwargs={"kwargs": {"approve_intrusive": risk_level != "low", "risk_level": risk_level, "extra_args": extra_wapiti or None}},
                        queue="web",
                        tool_label="wapiti",
                        project_id=project_id,
                        run_id=run_id,
                    )
                    if rem_wp.get("cancelled_by_user"):
                        ctx.log("Wapiti cancelled by user; continuing remaining web pipeline stages.", level="WARN")
                    elif rem_wp.get("installed"):
                        wp_rc = int(rem_wp.get("exit_code", 0))
                        self.db.record_tool_execution("wapiti", status="completed" if wp_rc == 0 else "failed", error="" if wp_rc == 0 else str(rem_wp.get("stderr", ""))[:200], duration_sec=time.monotonic() - t0)
                        self._record_evidence(
                            project_id=project_id, task_id=ctx.task_id, artifact_type="wapiti_json",
                            tool="wapiti", tool_version=str(rem_wp.get("tool_version", "")), target=url,
                            executed_command=str(rem_wp.get("command_str", "")),
                            summary=f"Findings={len(rem_wp.get('findings') or [])}, exit={wp_rc}",
                            raw_output=str(rem_wp.get("raw_output", "")),
                        )
                        for wf in (rem_wp.get("findings") or []):
                            self.findings.upsert_finding(
                                project_id=project_id, asset=url, ip_address=ip_address, domain=domain, port=port,
                                service="http/https", title=wf["title"], description=wf["description"],
                                severity=wf["severity"], confidence=wf["confidence"], evidence=wf["evidence"],
                                affected_endpoint=wf["affected_endpoint"], detection_tool="wapiti",
                                tool_version=str(rem_wp.get("tool_version", "")), assessment_method=str(rem_wp.get("command_str", "")),
                                recommended_fix=wf["recommended_fix"], references=wf.get("references") or [], assessment_run_id=run_id,
                            )
                            findings_created += 1
                    self._sync_run_metrics(ctx, project_id, run_id, include_rate=True)
                except Exception as exc:
                    self.db.record_tool_execution("wapiti", status="failed", error=str(exc), duration_sec=time.monotonic() - t0)

        if run_whatweb and _is_enabled("whatweb"):
            ww_bin = _find(["whatweb"], custom_paths.get("whatweb"))
            if ww_bin:
                try:
                    ww_res, ww_tech = await run_whatweb_fingerprint(ctx, ww_bin, url)
                    self.db.record_tool_execution("whatweb", status="completed" if ww_res.exit_code == 0 else "failed")
                    all_tech = sorted(set(all_tech + ww_tech))
                    if ww_tech:
                        findings_created += await self._evaluate_text_banners_and_intel(
                            project_id=project_id, run_id=run_id, asset=url, raw_text=" ".join(ww_tech),
                            detection_tool="whatweb", affected_endpoint=url, category="web",
                            ip_address=ip_address, domain=domain, port=port, service="http/https",
                            is_web=True, enable_intel=prof.enable_cve_version_lookup,
                        )
                except Exception:
                    pass
            elif REDIS_URL:
                try:
                    from app.core.celery_app import celery_web_exec_tool
                    rem_ww = await self._dispatch_remote_celery(
                        ctx,
                        celery_web_exec_tool,
                        args=("whatweb", url),
                        queue="web",
                        tool_label="whatweb",
                        project_id=project_id,
                        run_id=run_id,
                    )
                    if rem_ww.get("installed") and not rem_ww.get("cancelled_by_user"):
                        self.db.record_tool_execution("whatweb", status="completed" if int(rem_ww.get("exit_code", 0)) == 0 else "failed")
                        rem_ww_tech = list(rem_ww.get("tech") or [])
                        self._record_evidence(
                            project_id=project_id, task_id=ctx.task_id, artifact_type="whatweb_json",
                            tool="whatweb", target=url, executed_command=f"whatweb -a 1 {url}",
                            summary=f"Technologies ({len(rem_ww_tech)}): {', '.join(rem_ww_tech[:15]) or 'none'}",
                            raw_output=str(rem_ww.get("raw_output", "")) or "\n".join(rem_ww_tech),
                        )
                        all_tech = sorted(set(all_tech + rem_ww_tech))
                        if rem_ww_tech:
                            findings_created += await self._evaluate_text_banners_and_intel(
                                project_id=project_id, run_id=run_id, asset=url, raw_text=" ".join(rem_ww_tech),
                                detection_tool="whatweb", affected_endpoint=url, category="web",
                                ip_address=ip_address, domain=domain, port=port, service="http/https",
                                is_web=True, enable_intel=prof.enable_cve_version_lookup,
                            )
                except Exception:
                    pass

        if run_nikto and _is_enabled("nikto"):
            nk_bin = _find(["nikto"], custom_paths.get("nikto"))
            if nk_bin:
                try:
                    nk_res, nk_findings = await run_nikto_safe(ctx, nk_bin, url, risk_level=risk_level)
                    self.db.record_tool_execution("nikto", status="completed" if nk_res.exit_code == 0 else "failed")
                    for nkf in nk_findings:
                        self.findings.upsert_finding(
                            project_id=project_id, asset=url, ip_address=ip_address, domain=domain, port=port,
                            service="http/https", title=nkf["title"], description=nkf["description"],
                            severity=nkf["severity"], confidence=nkf["confidence"], cwe=nkf.get("cwe", ""),
                            evidence=nkf["evidence"], affected_endpoint=nkf["affected_endpoint"],
                            detection_tool="nikto", tool_version=nk_res.tool_version,
                            assessment_method=nk_res.command_str, recommended_fix=nkf["recommended_fix"], assessment_run_id=run_id,
                        )
                        findings_created += 1
                except Exception:
                    pass
            elif REDIS_URL:
                try:
                    from app.core.celery_app import celery_web_exec_tool
                    rem_nk = await self._dispatch_remote_celery(
                        ctx,
                        celery_web_exec_tool,
                        args=("nikto", url),
                        kwargs={"kwargs": {"risk_level": risk_level}},
                        queue="web",
                        tool_label="nikto",
                        project_id=project_id,
                        run_id=run_id,
                    )
                    if rem_nk.get("cancelled_by_user"):
                        ctx.log("Nikto cancelled by user; continuing remaining web pipeline stages.", level="WARN")
                    elif rem_nk.get("installed"):
                        nk_rc = int(rem_nk.get("exit_code", 0))
                        self.db.record_tool_execution("nikto", status="completed" if nk_rc == 0 else "failed")
                        self._record_evidence(
                            project_id=project_id, task_id=ctx.task_id, artifact_type="nikto_json",
                            tool="nikto", tool_version=str(rem_nk.get("tool_version", "")), target=url,
                            executed_command=str(rem_nk.get("command_str", "")),
                            summary=f"Findings={len(rem_nk.get('findings') or [])}, exit={nk_rc}",
                            raw_output=str(rem_nk.get("raw_output", "")),
                        )
                        for nkf in (rem_nk.get("findings") or []):
                            self.findings.upsert_finding(
                                project_id=project_id, asset=url, ip_address=ip_address, domain=domain, port=port,
                                service="http/https", title=nkf["title"], description=nkf["description"],
                                severity=nkf["severity"], confidence=nkf["confidence"], cwe=nkf.get("cwe", ""),
                                evidence=nkf["evidence"], affected_endpoint=nkf["affected_endpoint"],
                                detection_tool="nikto", tool_version=str(rem_nk.get("tool_version", "")),
                                assessment_method=str(rem_nk.get("command_str", "")), recommended_fix=nkf["recommended_fix"], assessment_run_id=run_id,
                            )
                            findings_created += 1
                except Exception:
                    pass

        # Stage 5b: JavaScript & TypeScript Deep Security Analysis (also inspects working 2xx seed pages when root returned error/sparse links)
        js_summary: Dict[str, Any] = {}
        if run_js_analysis and prof.enable_js_deep_scan:
            await ctx.checkpoint()
            ctx.update(phase="stage5_js_ts_analysis", tool="flawhawk_js_analyzer")
            combined_html = web_res.get("html_sample", "") or ""
            seed_extra_js: List[str] = list(crawl_res.get("js_files") or []) + archive_js_urls
            if len(crawl_res.get("endpoints") or []) <= 1 and working_seed_urls:
                import httpx as _hx
                import re as _re
                from urllib.parse import urljoin as _urljoin
                ctx.log(f"Root yielded limited crawl links; sampling {len(working_seed_urls)} working 2xx archive page(s) for HTML forms & JS assets.")
                _skw: Dict[str, Any] = {"timeout": 6.0, "follow_redirects": False, "verify": False}
                if eff_proxy:
                    _skw["proxy"] = eff_proxy
                try:
                    async with _hx.AsyncClient(**_skw) as _sc:
                        for su in working_seed_urls[:5]:
                            try:
                                sr = await _sc.get(su)
                                if sr.status_code == 200 and "text/html" in (sr.headers.get("content-type") or "").lower():
                                    body_s = (sr.text or "")[:60000]
                                    combined_html += "\n" + body_s
                                    for m_js in _re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', body_s, _re.I)[:15]:
                                        abs_js = _urljoin(su, m_js)
                                        if self.scope_engine.check_target(project_id, abs_js, "web_assessment").allowed:
                                            seed_extra_js.append(abs_js)
                                    for m_href in _re.findall(r'<a[^>]+href=["\']([^"\'#]+)["\']', body_s, _re.I)[:25]:
                                        abs_h = _urljoin(su, m_href)
                                        if abs_h.startswith(("http://", "https://")) and self.scope_engine.check_target(project_id, abs_h, "web_assessment").allowed:
                                            self._record_discovered_endpoint(
                                                project_id=project_id, run_id=run_id, url=abs_h, method="GET", source="archive_seed_crawl"
                                            )
                            except Exception:
                                continue
                except Exception:
                    pass
            try:
                js_summary = await analyze_target_js_assets(
                    ctx,
                    self.rate_governor,
                    url,
                    html_body=combined_html,
                    extra_script_urls=list(dict.fromkeys(seed_extra_js)),
                    rate_limit_rps=min(self.scope_engine.get_scope(project_id).rate_limit_rps, 3.0),
                    proxy_url=eff_proxy,
                )
                js_files_cnt = len(js_summary.get("scripts") or js_summary.get("js_files") or seed_extra_js)
                js_eps_cnt = len(js_summary.get("endpoints") or [])
                js_fnd_cnt = len(js_summary.get("findings") or [])
                self._record_evidence(
                    project_id=project_id,
                    task_id=ctx.task_id,
                    artifact_type="js_ts_analysis",
                    tool="flawhawk_js_analyzer",
                    tool_version="2.0",
                    target=url,
                    executed_command=f"flawhawk_js_analyzer {url}",
                    summary=f"JS assets={js_files_cnt}, endpoints={js_eps_cnt}, secrets/findings={js_fnd_cnt}",
                    raw_output=json.dumps({
                        "scripts": list(js_summary.get("scripts") or js_summary.get("js_files") or seed_extra_js),
                        "endpoints": list(js_summary.get("endpoints") or []),
                        "findings": [{"title": x.get("title"), "severity": x.get("severity"), "endpoint": x.get("affected_endpoint")} for x in (js_summary.get("findings") or [])],
                    }, indent=2),
                )
                ctx.log(f"JS/TS & secret analysis: assets={js_files_cnt}, endpoints={js_eps_cnt}, findings={js_fnd_cnt}.")
                for jf in js_summary.get("findings") or []:
                    self.findings.upsert_finding(
                        project_id=project_id,
                        asset=url,
                        ip_address=ip_address,
                        domain=domain,
                        port=port,
                        service="http/https",
                        title=jf["title"],
                        description=jf["description"],
                        severity=jf["severity"],
                        confidence=jf["confidence"],
                        cwe=jf.get("cwe", ""),
                        evidence=jf["evidence"],
                        affected_endpoint=jf.get("affected_endpoint") or url,
                        detection_tool="flawhawk_js_analyzer",
                        tool_version="2.0",
                        evidence_source_type="js_ts_analysis",
                        assessment_method="Static/Ast-Lite JS, TS & SourceMap Endpoint/Secret Inspection",
                        recommended_fix=jf["recommended_fix"],
                        finding_category="web_js",
                        assessment_run_id=run_id,
                    )
                    findings_created += 1
                for jep in (js_summary.get("endpoints") or [])[:100]:
                    ep_path = str(jep.get("path") or jep) if isinstance(jep, dict) else str(jep)
                    ep_method = str(jep.get("method") or "GET") if isinstance(jep, dict) else "GET"
                    if ep_path.startswith("/"):
                        base_origin = f"{urlparse(url).scheme}://{urlparse(url).netloc}"
                        ep_full = f"{base_origin}{ep_path}"
                    else:
                        ep_full = ep_path
                    if ep_full.startswith(("http://", "https://")):
                        self._record_discovered_endpoint(
                            project_id=project_id, run_id=run_id, url=ep_full, method=ep_method, source="js_analyzer"
                        )
            except Exception as exc:
                ctx.log(f"JS/TS analysis stage warning: {exc}", level="WARN")

        # Record HTML forms & discovered interesting params as endpoint entries
        for frm in (web_res.get("forms") or [])[:30]:
            act = str(frm.get("action") or url)
            f_inputs = [str(x) for x in (frm.get("inputs") or []) if x]
            if act.startswith(("http://", "https://")) and f_inputs:
                self._record_discovered_endpoint(
                    project_id=project_id, run_id=run_id, url=act, method=str(frm.get("method") or "POST"),
                    source="html_form", extra_params=f_inputs,
                )
        if web_res.get("interesting_parameters"):
            self._record_discovered_endpoint(
                project_id=project_id, run_id=run_id, url=url, method="GET",
                source="web_assessor", extra_params=list(web_res.get("interesting_parameters") or []),
            )

        # Stage 5b-ii: Optional Parameter Mining (Arjun + passive URL/form hints)
        if run_param_mining and _is_enabled("arjun"):
            await ctx.checkpoint()
            ctx.update(phase="stage5_param_mining_arjun", tool="arjun")
            arjun_bin = _find(["arjun"], custom_paths.get("arjun"))
            pm_targets = [url] + [str(u) for u in (crawl_res.get("endpoints") or []) if str(u).startswith(("http://", "https://")) and "?" not in str(u)][:3]
            pm_targets = list(dict.fromkeys(pm_targets))
            ar_rate = min(self.scope_engine.get_scope(project_id).rate_limit_rps, 5.0 if prof.level != "low" else 2.0)
            for pm_u in pm_targets:
                if not self.scope_engine.check_target(project_id, pm_u, "web_assessment").allowed:
                    continue
                try:
                    found_params: List[str] = []
                    if arjun_bin:
                        ar_out = await run_arjun_discovery(ctx, arjun_bin, pm_u, rate_limit_rps=ar_rate, timeout_sec=None)
                        found_params = list(ar_out.get("parameters") or [])
                        ex_ar = ar_out.get("execution")
                        self.db.record_tool_execution("arjun", status="completed" if ex_ar and ex_ar.exit_code == 0 else "failed")
                        if ex_ar:
                            self._record_evidence(
                                project_id=project_id, task_id=ctx.task_id, artifact_type="arjun_json",
                                tool="arjun", tool_version=ex_ar.tool_version, target=pm_u,
                                executed_command=ex_ar.command_str,
                                summary=f"Parameters={len(found_params)}: {', '.join(found_params[:15])}",
                                raw_output=(ex_ar.stdout or "") + (f"\n--- STDERR ---\n{ex_ar.stderr}" if ex_ar.stderr else ""),
                            )
                    elif REDIS_URL:
                        from app.core.celery_app import celery_web_exec_tool
                        rem_ar = await self._dispatch_remote_celery(
                            ctx,
                            celery_web_exec_tool,
                            args=("arjun", pm_u),
                            kwargs={"kwargs": {"rate_limit_rps": ar_rate}},
                            queue="web",
                            tool_label="arjun",
                            project_id=project_id,
                            run_id=run_id,
                        )
                        if rem_ar.get("installed") and not rem_ar.get("cancelled_by_user"):
                            found_params = list(rem_ar.get("parameters") or [])
                            self.db.record_tool_execution("arjun", status="completed" if int(rem_ar.get("exit_code", 0)) == 0 else "failed")
                            self._record_evidence(
                                project_id=project_id, task_id=ctx.task_id, artifact_type="arjun_json",
                                tool="arjun", tool_version=str(rem_ar.get("tool_version", "")), target=pm_u,
                                executed_command=str(rem_ar.get("command_str", "")),
                                summary=f"Parameters={len(found_params)}: {', '.join(found_params[:15])}",
                                raw_output=str(rem_ar.get("raw_output", "")),
                            )
                    if found_params:
                        self._record_discovered_endpoint(
                            project_id=project_id, run_id=run_id, url=pm_u, method="GET",
                            source="arjun", extra_params=found_params,
                        )
                except Exception as exc:
                    ctx.log(f"Arjun parameter mining warning on {pm_u}: {exc}", level="WARN")

        # Stage 5c: Optional Non-Destructive SQLi Assessment (SQLMap / Ghauri)
        sqli_summary: Dict[str, Any] = {}
        if run_sqli_check and (_is_enabled("sqlmap") or _is_enabled("ghauri")):
            await ctx.checkpoint()
            ctx.update(phase="stage5_sqli_non_destructive", tool=sqli_engine)
            sqli_targets: List[tuple[str, str, str]] = []
            if urlparse(url).query:
                sqli_targets.append((url, "", ""))
            for frm in (web_res.get("forms") or [])[:2]:
                act = frm.get("action") or url
                if self.scope_engine.check_target(project_id, act, "web_assessment").allowed:
                    inputs = frm.get("inputs") or []
                    if frm.get("method") == "POST" and inputs:
                        sqli_targets.append((act, "", "&".join(f"{inp}=test" for inp in inputs[:5])))
                    elif inputs:
                        sep = "&" if "?" in act else "?"
                        sqli_targets.append((f"{act}{sep}{inputs[0]}=1", inputs[0], ""))
            if not sqli_targets and (web_res.get("interesting_parameters") or []):
                p0 = web_res["interesting_parameters"][0]
                sep = "&" if "?" in url else "?"
                sqli_targets.append((f"{url}{sep}{p0}=1", p0, ""))

            if sqli_targets:
                target_u, target_p, target_data = sqli_targets[0]
                try:
                    sq_res = await self.sqli.assess_target(
                        ctx,
                        target_u,
                        preferred_engine=sqli_engine,
                        parameter=target_p,
                        data=target_data,
                        custom_tool_args=custom_tool_args,
                    )
                    sqli_summary = {
                        "target": target_u,
                        "fallback_triggered": sq_res.get("fallback_triggered", False),
                        "fallback_reason": sq_res.get("fallback_reason", ""),
                        "findings_count": len(sq_res.get("findings") or []),
                    }
                    for ex in sq_res.get("executions") or []:
                        self._record_evidence(
                            project_id=project_id,
                            task_id=ctx.task_id,
                            artifact_type=f"{ex['engine']}_sqli_log",
                            tool=ex["engine"],
                            tool_version=ex.get("tool_version", ""),
                            target=target_u,
                            executed_command=ex.get("command", ""),
                            summary=f"exit={ex.get('exit_code')}, fallback_reason={sq_res.get('fallback_reason') or 'none'}",
                            raw_output=str(ex.get("stdout") or ex.get("raw_output") or "") + (f"\n--- STDERR ---\n{ex.get('stderr')}" if ex.get("stderr") else ""),
                        )
                    for sqf in sq_res.get("findings") or []:
                        self.findings.upsert_finding(
                            project_id=project_id,
                            asset=url,
                            ip_address=ip_address,
                            domain=domain,
                            port=port,
                            service="http/https",
                            title=sqf.title,
                            description=f"Non-destructive {sqf.tool} injection verification identified parameter '{sqf.parameter}' ({sqf.injection_type}).",
                            severity="high",
                            confidence="high",
                            cwe="CWE-89",
                            evidence=sqf.evidence,
                            affected_endpoint=sqf.url,
                            detection_tool=sqf.tool,
                            assessment_method="Non-destructive SQL injection check (--level=1 --risk=1)",
                            recommended_fix="Use parameterized prepared statements and strict server-side input validation.",
                            finding_category="web_sqli",
                            assessment_run_id=run_id,
                        )
                        findings_created += 1
                except Exception as exc:
                    ctx.log(f"SQLi assessment error: {exc}", level="WARN")

        # Stage 5d: Optional WPScan Execution (only when WordPress detected, WPScan enabled & API token set)
        wpscan_bin = find_wpscan_bin(custom_paths.get("wpscan"))
        if wpscan_bin and _is_enabled("wpscan") and any("wordpress" in t.lower() for t in all_tech):
            wp_key = SecretVault().get_secret("wpscan_api_key") or ""
            if wp_key:
                try:
                    ctx.update(phase="stage5_wpscan_passive", tool="wpscan")
                    wp_ver = (await probe_version(wpscan_bin, ["--version"])) or "unknown"
                    wp_args = [wpscan_bin, "--url", url, "--no-update", "--format", "json", "--enumerate", "vp", "--api-token", wp_key]
                    with tempfile.TemporaryDirectory(prefix="flawhawk_wpscan_") as wp_tmp:
                        wp_res = await run_managed_subprocess(
                            ctx,
                            wp_args,
                            cwd=wp_tmp,
                            timeout_sec=180.0,
                            tool_version=wp_ver,
                            redact_values=[wp_key],
                        )
                    self._record_evidence(
                        project_id=project_id,
                        task_id=ctx.task_id,
                        artifact_type="wpscan_json",
                        tool="wpscan",
                        tool_version=wp_ver,
                        target=url,
                        executed_command=wp_res.command_str,
                        summary=f"exit={wp_res.exit_code}, authenticated_token=yes (redacted)",
                        raw_output=(wp_res.stdout or "") + (f"\n--- STDERR ---\n{wp_res.stderr}" if wp_res.stderr else ""),
                    )
                except Exception:
                    pass

        self._sync_run_metrics(ctx, project_id, run_id, include_rate=True)
        return {
            "url": url,
            "risk_level": risk_level,
            "web": {**web_res, "technologies": all_tech},
            "directory_discovery": {
                "tool_used": dir_summary.get("tool_used"),
                "endpoints_count": len(dir_summary.get("endpoints") or []),
                "endpoints": [vars(e) for e in (dir_summary.get("endpoints") or [])],
                "attempts": dir_summary.get("attempts", []),
            },
            "katana": {
                "tool_used": crawl_res.get("tool_used"),
                "endpoints_count": len(crawl_res.get("endpoints") or []),
                "api_specs": discovered_specs,
                "js_files": crawl_res.get("js_files") or [],
                "websockets": crawl_res.get("websockets") or [],
            },
            "js_analysis": js_summary,
            "sqli": sqli_summary,
            "findings_created": findings_created,
        }

    # --- MODE 1: IP ADDRESS LIST (Profiles A & B) ---
    def launch_mode1(self, req: Mode1ScanRequest) -> Dict[str, Any]:
        self._require_valid_project(req.project_id)
        validate_risk_request(req.risk_level, req.approve_high_risk_intrusive)
        validate_cve_ids(req.specific_cve)
        val = validate_ip_list(req.raw_ips, scope_engine=self.scope_engine, project_id=req.project_id)
        if val["requires_confirmation"] and not req.confirm_ignore_invalid:
            raise ValueError("Invalid or out-of-scope IP entries detected; confirm before starting.")
        if not val["valid_ips"]:
            raise ValueError("No valid in-scope IP addresses provided.")
        if req.rate_pps > 15.0 and not req.acknowledge_elevated_rate:
            raise ValueError("Rate above 15 pps requires explicit user warning acknowledgement.")

        run_id = self._create_run(req.project_id, f"mode1_{req.nmap_profile}", len(val["valid_ips"]), f"Mode 1 ({req.nmap_profile}) IP assessment", risk_level=req.risk_level)
        task_ids: List[str] = []

        for ip_addr in val["valid_ips"]:
            async def _runner(ctx: TaskContext, target_ip: str = ip_addr) -> Dict[str, Any]:
                try:
                    custom_paths = self._get_custom_tool_paths()
                    nmap = NmapAdapter(custom_paths.get("nmap"))
                    ip_asset_id = self.assets.upsert_asset(
                        project_id=req.project_id,
                        asset_type="ip",
                        value=target_ip,
                        ip_address=target_ip,
                        verification_status="verified",
                        discovery_source="mode1_input",
                    )
                    discovered_tcp_ports: List[int] = []
                    port_services: Dict[int, str] = {}

                    if not nmap.is_available() and not REDIS_URL:
                        ctx.log("Nmap not installed locally; skipping TCP/UDP Nmap phases and falling back to safe service checks.", level="WARN")
                    else:
                        await ctx.checkpoint({"phase": "tcp_port_enum", "target": target_ip})
                        ctx.update(phase=f"phase1_tcp_{req.nmap_profile}", tool="nmap")
                        extra_nmap = split_safe_custom_args(str((req.custom_tool_args or {}).get("nmap") or ""))
                        tcp_out = await self._run_nmap_phase(
                            ctx, nmap, "tcp", target_ip, profile=req.nmap_profile, rate_pps=req.rate_pps, timeout_sec=1800.0, risk_level=req.risk_level, custom_nmap_args=extra_nmap or None
                        )
                        if tcp_out is not None:
                            tcp_res, tcp_hosts = tcp_out
                            self._record_evidence(
                                project_id=req.project_id,
                                task_id=ctx.task_id,
                                artifact_type="nmap_tcp_xml",
                                tool="nmap",
                                tool_version=tcp_res.tool_version,
                                target=target_ip,
                                executed_command=tcp_res.command_str,
                                summary=f"Exit={tcp_res.exit_code}, hosts={len(tcp_hosts)}",
                                raw_output=(tcp_res.stdout or "") + (f"\n--- STDERR ---\n{tcp_res.stderr}" if tcp_res.stderr else ""),
                            )
                            for h in tcp_hosts:
                                for p in h.ports:
                                    if p.state == "open":
                                        discovered_tcp_ports.append(p.port)
                                        self.db.upsert_discovered_port(
                                            project_id=req.project_id,
                                            assessment_run_id=run_id,
                                            ip_address=target_ip,
                                            port=p.port,
                                            protocol="tcp",
                                            state="open",
                                            nmap_service=p.service_name,
                                            web_status="pending",
                                        )
                                        self.assets.upsert_asset(
                                            project_id=req.project_id,
                                            asset_type="service",
                                            value=f"{target_ip}:{p.port}/tcp",
                                            ip_address=target_ip,
                                            port=p.port,
                                            protocol="tcp",
                                            service_name=p.service_name,
                                            discovery_source="nmap_tcp",
                                        )
                            ctx.update(ports_discovered=len(discovered_tcp_ports))

                        if req.run_udp:
                            await ctx.checkpoint({"phase": "udp_enum", "open_tcp": discovered_tcp_ports})
                            ctx.update(phase="phase2_udp_important_ports", tool="nmap")
                            udp_out = await self._run_nmap_phase(
                                ctx, nmap, "udp", target_ip, udp_ports=req.udp_ports, rate_pps=req.rate_pps, timeout_sec=600.0
                            )
                            if udp_out is not None:
                                _, udp_hosts = udp_out
                                for h in udp_hosts:
                                    for p in h.ports:
                                        if p.state in ("open", "open|filtered"):
                                            svc_id = self.assets.upsert_asset(
                                                project_id=req.project_id,
                                                asset_type="service",
                                                value=f"{target_ip}:{p.port}/udp",
                                                ip_address=target_ip,
                                                port=p.port,
                                                protocol="udp",
                                                service_name=p.service_name or "udp-service",
                                                discovery_source="nmap_udp",
                                                metadata={"udp_state": p.state, "ambiguous": p.state == "open|filtered"},
                                            )
                                            self.assets.add_edge(req.project_id, ip_asset_id, svc_id, "exposes_service")

                        if req.run_service_enum and discovered_tcp_ports:
                            await ctx.checkpoint({"phase": "service_enum", "open_tcp": discovered_tcp_ports})
                            ctx.update(phase="phase3_service_enumeration", tool="nmap")
                            extra_nmap = split_safe_custom_args(str((req.custom_tool_args or {}).get("nmap") or ""))
                            svc_out = await self._run_nmap_phase(
                                ctx, nmap, "service", target_ip, ports=discovered_tcp_ports, rate_pps=req.rate_pps, timeout_sec=900.0, risk_level=req.risk_level, custom_nmap_args=extra_nmap or None
                            )
                            if svc_out is not None:
                                _, svc_hosts = svc_out
                                for h in svc_hosts:
                                    await self._evaluate_nmap_ports_cve_intel(req.project_id, run_id, target_ip, h.ports)
                                    for p in h.ports:
                                        port_services[p.port] = p.service_name
                                        svc_ver = f"{p.product} {p.version}".strip()
                                        self.db.upsert_discovered_port(
                                            project_id=req.project_id,
                                            assessment_run_id=run_id,
                                            ip_address=target_ip,
                                            port=p.port,
                                            protocol="tcp",
                                            state=p.state,
                                            nmap_service=p.service_name,
                                            nmap_version=svc_ver,
                                            web_status="pending",
                                        )
                                        svc_id = self.assets.upsert_asset(
                                            project_id=req.project_id,
                                            asset_type="service",
                                            value=f"{target_ip}:{p.port}/tcp",
                                            ip_address=target_ip,
                                            port=p.port,
                                            protocol="tcp",
                                            service_name=p.service_name,
                                            service_version=svc_ver,
                                            discovery_source="nmap_svc",
                                        )
                                        self.assets.add_edge(req.project_id, ip_asset_id, svc_id, "exposes_service")

                    if req.run_network_audit and discovered_tcp_ports:
                        await ctx.checkpoint()
                        ctx.update(phase="phase3b_network_service_audit", tool="flawhawk_network_assessor")
                        net_res = await self.network_assessor.audit_targets(
                            ctx, req.project_id, [target_ip], ports=discovered_tcp_ports, service_map=port_services, risk_level=req.risk_level
                        )
                        for hr in net_res:
                            for f in hr["findings"]:
                                self.findings.upsert_finding(
                                    project_id=req.project_id,
                                    asset=target_ip,
                                    ip_address=target_ip,
                                    port=f.get("port"),
                                    service=f.get("service", ""),
                                    title=f["title"],
                                    description=f["description"],
                                    severity=f["severity"],
                                    confidence=f["confidence"],
                                    cwe=f.get("cwe", ""),
                                    evidence=f["evidence"],
                                    affected_endpoint=f"{target_ip}:{f.get('port', '')}",
                                    detection_tool="flawhawk_network_assessor",
                                    tool_version="2.0",
                                    assessment_method=f.get("method", "Non-destructive Protocol Audit"),
                                    recommended_fix=f["recommended_fix"],
                                    finding_category="network",
                                    assessment_run_id=run_id,
                                )
                                await self._evaluate_text_banners_and_intel(
                                    project_id=req.project_id, run_id=run_id, asset=target_ip,
                                    raw_text=f"{f.get('title', '')} {f.get('evidence', '')}",
                                    detection_tool="flawhawk_network_assessor",
                                    affected_endpoint=f"{target_ip}:{f.get('port', '')}",
                                    category="network", ip_address=target_ip,
                                    port=f.get("port"), service=f.get("service", ""),
                                    is_web=False, enable_intel=True,
                                )

                    web_results: List[Dict[str, Any]] = []
                    if req.run_web_discovery and discovered_tcp_ports:
                        ctx.update(phase="phase4_web_service_identification")
                        eff_proxy = self.burp.get_active_proxy_url() if self.burp else ""
                        for port_num in discovered_tcp_ports:
                            await ctx.checkpoint()
                            known_svc = port_services.get(port_num, "")
                            probe = await self.web_assessor.probe_port_for_web(
                                target_ip, port_num, known_service=known_svc, proxy_url=eff_proxy
                            )
                            self.db.upsert_discovered_port(
                                project_id=req.project_id,
                                assessment_run_id=run_id,
                                ip_address=target_ip,
                                port=port_num,
                                protocol="tcp",
                                state="open",
                                nmap_service=known_svc,
                                web_status=probe.get("web_status", "pending"),
                                web_scheme=probe.get("scheme", ""),
                                web_url=probe.get("url", ""),
                                web_server=probe.get("server", ""),
                                web_title=probe.get("title", ""),
                                web_confidence=probe.get("confidence", "low"),
                                error_detail=probe.get("error", ""),
                            )
                            if probe.get("is_web"):
                                wr = await self._run_web_sequence(
                                    ctx,
                                    req.project_id,
                                    run_id,
                                    probe["url"],
                                    ip_address=target_ip,
                                    port=port_num,
                                    run_dir=req.run_dir_discovery,
                                    run_nuclei=req.run_nuclei,
                                    run_katana=req.run_katana,
                                    run_wapiti=req.run_wapiti,
                                    custom_wordlist=req.custom_wordlist,
                                    proxy_url=eff_proxy,
                                    parent_asset_id=ip_asset_id,
                                    risk_level=req.risk_level,
                                    custom_tool_args=req.custom_tool_args,
                                )
                                web_results.append(wr)

                    if req.specific_cve.strip():
                        cve_targets = [w.get("url") for w in web_results if w.get("url")] or [target_ip]
                        await self._run_specific_cve_audit(ctx, req.project_id, run_id, cve_targets, req.specific_cve)

                    dns_ips = [target_ip] if 53 in discovered_tcp_ports else None
                    await self._run_dns_axfr_checks(
                        ctx, req.project_id, run_id, [], target_ips=[target_ip], dns_server_ips=dns_ips, category="network"
                    )

                    self._finish_run(req.project_id, run_id, "completed")
                    return {
                        "ip": target_ip,
                        "nmap_installed": nmap.is_available(),
                        "open_tcp_ports": discovered_tcp_ports,
                        "web_endpoints": [w.get("url") for w in web_results if w.get("url")],
                    }
                except Exception:
                    self._finish_run(req.project_id, run_id, "failed")
                    raise

            tid = self.task_engine.submit_task(
                project_id=req.project_id,
                mode="mode1_ip",
                target=ip_addr,
                tool="nmap + network_assessor + web_assessor",
                operation=f"Mode 1 IP Assessment ({req.nmap_profile})",
                runner=_runner,
                scan_config=req.model_dump(),
                risk_level=req.risk_level,
                module="network",
            )
            task_ids.append(tid)

        return {"run_id": run_id, "task_ids": task_ids, "validation": val}

    # --- MODE 2: EXISTING PORT ENUMERATION RESULTS ---
    def launch_mode2(self, req: Mode2ScanRequest) -> Dict[str, Any]:
        self._require_valid_project(req.project_id)
        validate_risk_request(req.risk_level, req.approve_high_risk_intrusive)
        validate_cve_ids(req.specific_cve)
        val = validate_port_records(req.raw_records, scope_engine=self.scope_engine, project_id=req.project_id)
        if val["requires_confirmation"] and not req.confirm_ignore_invalid:
            raise ValueError("Invalid or out-of-scope records detected; confirm before starting.")
        if not val["valid_records"]:
            raise ValueError("No valid IP|ports records found.")

        run_id = self._create_run(req.project_id, "mode2_ports", len(val["valid_records"]), f"Mode 2 port follow-up for {len(val['valid_records'])} host(s)", risk_level=req.risk_level)
        task_ids: List[str] = []

        for rec in val["valid_records"]:
            ip_addr = rec["ip"]
            ports_list: List[int] = rec["ports"]

            async def _runner(ctx: TaskContext, target_ip: str = ip_addr, ports: List[int] = ports_list) -> Dict[str, Any]:
                try:
                    custom_paths = self._get_custom_tool_paths()
                    nmap = NmapAdapter(custom_paths.get("nmap"))
                    ip_asset_id = self.assets.upsert_asset(
                        project_id=req.project_id,
                        asset_type="ip",
                        value=target_ip,
                        ip_address=target_ip,
                        verification_status="verified",
                        discovery_source="mode2_input",
                    )
                    port_services: Dict[int, str] = {}
                    for p in ports:
                        self.db.upsert_discovered_port(
                            project_id=req.project_id,
                            assessment_run_id=run_id,
                            ip_address=target_ip,
                            port=p,
                            protocol="tcp",
                            state="open",
                            web_status="pending",
                        )
                        svc_id = self.assets.upsert_asset(
                            project_id=req.project_id,
                            asset_type="service",
                            value=f"{target_ip}:{p}/tcp",
                            ip_address=target_ip,
                            port=p,
                            protocol="tcp",
                            discovery_source="mode2_input",
                        )
                        self.assets.add_edge(req.project_id, ip_asset_id, svc_id, "exposes_service")

                    ctx.update(ports_discovered=len(ports))
                    if req.run_service_enum and (nmap.is_available() or REDIS_URL):
                        await ctx.checkpoint()
                        ctx.update(phase="service_enumeration", tool="nmap")
                        extra_nmap = split_safe_custom_args(str((req.custom_tool_args or {}).get("nmap") or ""))
                        svc_out = await self._run_nmap_phase(ctx, nmap, "service", target_ip, ports=ports, rate_pps=10.0, timeout_sec=600.0, risk_level=req.risk_level, custom_nmap_args=extra_nmap or None)
                        if svc_out is not None:
                            _, svc_hosts = svc_out
                            for h in svc_hosts:
                                await self._evaluate_nmap_ports_cve_intel(req.project_id, run_id, target_ip, h.ports)
                                for p in h.ports:
                                    port_services[p.port] = p.service_name
                                    svc_ver = f"{p.product} {p.version}".strip()
                                    self.db.upsert_discovered_port(
                                        project_id=req.project_id,
                                        assessment_run_id=run_id,
                                        ip_address=target_ip,
                                        port=p.port,
                                        protocol="tcp",
                                        state=p.state,
                                        nmap_service=p.service_name,
                                        nmap_version=svc_ver,
                                        web_status="pending",
                                    )
                                    self.assets.upsert_asset(
                                        project_id=req.project_id,
                                        asset_type="service",
                                        value=f"{target_ip}:{p.port}/tcp",
                                        ip_address=target_ip,
                                        port=p.port,
                                        protocol="tcp",
                                        service_name=p.service_name,
                                        service_version=svc_ver,
                                        discovery_source="nmap_svc",
                                    )

                    if req.run_network_audit:
                        await ctx.checkpoint()
                        ctx.update(phase="network_service_audit")
                        net_res = await self.network_assessor.audit_targets(ctx, req.project_id, [target_ip], ports=ports, service_map=port_services, risk_level=req.risk_level)
                        for hr in net_res:
                            for f in hr["findings"]:
                                self.findings.upsert_finding(
                                    project_id=req.project_id,
                                    asset=target_ip,
                                    ip_address=target_ip,
                                    port=f.get("port"),
                                    service=f.get("service", ""),
                                    title=f["title"],
                                    description=f["description"],
                                    severity=f["severity"],
                                    confidence=f["confidence"],
                                    cwe=f.get("cwe", ""),
                                    evidence=f["evidence"],
                                    affected_endpoint=f"{target_ip}:{f.get('port', '')}",
                                    detection_tool="flawhawk_network_assessor",
                                    tool_version="2.0",
                                    assessment_method=f.get("method", "Non-destructive Protocol Audit"),
                                    recommended_fix=f["recommended_fix"],
                                    finding_category="network",
                                    assessment_run_id=run_id,
                                )
                                await self._evaluate_text_banners_and_intel(
                                    project_id=req.project_id, run_id=run_id, asset=target_ip,
                                    raw_text=f"{f.get('title', '')} {f.get('evidence', '')}",
                                    detection_tool="flawhawk_network_assessor",
                                    affected_endpoint=f"{target_ip}:{f.get('port', '')}",
                                    category="network", ip_address=target_ip,
                                    port=f.get("port"), service=f.get("service", ""),
                                    is_web=False, enable_intel=True,
                                )

                    web_urls: List[str] = []
                    if req.run_web_discovery:
                        ctx.update(phase="web_service_detection")
                        eff_proxy = self.burp.get_active_proxy_url() if self.burp else ""
                        for p in ports:
                            await ctx.checkpoint()
                            known_svc = port_services.get(p, "")
                            probe = await self.web_assessor.probe_port_for_web(
                                target_ip, p, known_service=known_svc, proxy_url=eff_proxy
                            )
                            self.db.upsert_discovered_port(
                                project_id=req.project_id,
                                assessment_run_id=run_id,
                                ip_address=target_ip,
                                port=p,
                                protocol="tcp",
                                state="open",
                                nmap_service=known_svc,
                                web_status=probe.get("web_status", "pending"),
                                web_scheme=probe.get("scheme", ""),
                                web_url=probe.get("url", ""),
                                web_server=probe.get("server", ""),
                                web_title=probe.get("title", ""),
                                web_confidence=probe.get("confidence", "low"),
                                error_detail=probe.get("error", ""),
                            )
                            if probe.get("is_web"):
                                web_urls.append(probe["url"])
                                await self._run_web_sequence(
                                    ctx,
                                    req.project_id,
                                    run_id,
                                    probe["url"],
                                    ip_address=target_ip,
                                    port=p,
                                    run_dir=req.run_dir_discovery,
                                    run_nuclei=req.run_nuclei,
                                    run_katana=req.run_katana,
                                    run_wapiti=req.run_wapiti,
                                    custom_wordlist=req.custom_wordlist,
                                    proxy_url=eff_proxy,
                                    parent_asset_id=ip_asset_id,
                                    risk_level=req.risk_level,
                                    custom_tool_args=req.custom_tool_args,
                                )

                    if req.specific_cve.strip():
                        await self._run_specific_cve_audit(ctx, req.project_id, run_id, web_urls or [target_ip], req.specific_cve)

                    dns_ips = [target_ip] if 53 in ports else None
                    await self._run_dns_axfr_checks(
                        ctx, req.project_id, run_id, [], target_ips=[target_ip], dns_server_ips=dns_ips, category="network"
                    )

                    self._finish_run(req.project_id, run_id, "completed")
                    return {"ip": target_ip, "ports_assessed": ports, "web_endpoints": web_urls}
                except Exception:
                    self._finish_run(req.project_id, run_id, "failed")
                    raise

            tid = self.task_engine.submit_task(
                project_id=req.project_id,
                mode="mode2_ports",
                target=f"{ip_addr} ({len(ports_list)} ports)",
                tool="nmap + network_assessor + web_assessor",
                operation="Mode 2 Port Follow-up Assessment",
                runner=_runner,
                scan_config=req.model_dump(),
                risk_level=req.risk_level,
                module="network",
            )
            task_ids.append(tid)

        return {"run_id": run_id, "task_ids": task_ids, "validation": val}

    # --- MODE 3: WEB APPLICATION ASSESSMENT ---
    def _record_discovered_endpoint(
        self,
        *,
        project_id: str,
        run_id: str,
        url: str,
        method: str = "GET",
        source: str = "web_assessor",
        status_code: Optional[int] = None,
        extra_params: Optional[List[str]] = None,
        notes: str = "",
    ) -> None:
        clean_url = (url or "").strip()
        if not clean_url.startswith(("http://", "https://")):
            return
        url_params = extract_url_params(clean_url)
        merged_params = sorted(set(url_params) | {str(p).strip() for p in (extra_params or []) if str(p).strip()})
        classified = classify_parameters(merged_params)
        self.db.upsert_discovered_endpoint(
            project_id=project_id,
            assessment_run_id=run_id,
            url=clean_url,
            method=method,
            source=source,
            status_code=status_code,
            parameters=classified["parameters"],
            suspected_categories=classified["suspected_categories"],
            param_hints=classified["param_hints"],
            notes=notes,
        )

    def launch_param_mining(self, req: ParamMiningRequest) -> Dict[str, Any]:
        self._require_valid_project(req.project_id)
        val = validate_url_list(req.raw_urls, scope_engine=self.scope_engine, project_id=req.project_id)
        if not val["valid_targets"]:
            raise ValueError("No valid in-scope URLs provided for parameter mining.")
        run_id = self._create_run(req.project_id, "param_mining", len(val["valid_targets"]), f"Parameter Mining ({len(val['valid_targets'])} URL(s))")

        async def _runner(ctx: TaskContext) -> Dict[str, Any]:
            try:
                custom_paths = self._get_custom_tool_paths()
                arjun_bin = _find(["arjun"], custom_paths.get("arjun"))
                summary: List[Dict[str, Any]] = []
                for item in val["valid_targets"]:
                    await ctx.checkpoint()
                    u = item["url"]
                    ctx.update(phase="param_mining", tool="arjun" if req.use_arjun else "url_param_parser")
                    found: List[str] = list(extract_url_params(u))
                    tool_used = "url_param_parser"
                    if req.use_arjun:
                        if arjun_bin:
                            ar_out = await run_arjun_discovery(ctx, arjun_bin, u, rate_limit_rps=req.rate_limit_rps, timeout_sec=None)
                            found = sorted(set(found) | set(ar_out.get("parameters") or []))
                            tool_used = "arjun"
                            ex = ar_out.get("execution")
                            self.db.record_tool_execution("arjun", status="completed" if ex and ex.exit_code == 0 else "failed")
                        elif REDIS_URL:
                            from app.core.celery_app import celery_web_exec_tool
                            rem_ar = await self._dispatch_remote_celery(
                                ctx,
                                celery_web_exec_tool,
                                args=("arjun", u),
                                kwargs={"kwargs": {"rate_limit_rps": req.rate_limit_rps}},
                                queue="web",
                                tool_label="arjun",
                                project_id=req.project_id,
                                run_id=run_id,
                            )
                            if rem_ar.get("installed") and not rem_ar.get("cancelled_by_user"):
                                found = sorted(set(found) | set(rem_ar.get("parameters") or []))
                                tool_used = "arjun"
                    classified = classify_parameters(found)
                    self._record_discovered_endpoint(
                        project_id=req.project_id, run_id=run_id, url=u, method="GET",
                        source=tool_used, extra_params=found,
                    )
                    summary.append({"url": u, "tool": tool_used, "parameters": classified["parameters"], "suspected_categories": classified["suspected_categories"]})
                self._finish_run(req.project_id, run_id, "completed")
                return {"results": summary, "total_endpoints": len(summary)}
            except Exception:
                self._finish_run(req.project_id, run_id, "failed")
                raise

        tid = self.task_engine.submit_task(
            project_id=req.project_id,
            mode="param_mining",
            target=val["valid_targets"][0]["url"],
            tool="arjun + param_classifier",
            operation="HTTP Parameter Mining & Review Classification",
            runner=_runner,
            scan_config=req.model_dump(),
            module="web",
        )
        return {"run_id": run_id, "task_ids": [tid], "validation": val}

    def launch_surface_ip_inventory(self, req: SurfaceIpInventoryRequest) -> Dict[str, Any]:
        self._require_valid_project(req.project_id)
        if not req.explicit_authorization:
            raise ValueError("Explicit authorization confirmation is required before running surface-ip-inventory.")
        scope = self.scope_engine.get_scope(req.project_id)
        doms = sorted(set(req.scope_domains or []) | set(scope.authorized_domains or []))
        cidrs = sorted(set(req.scope_cidrs or []) | set(scope.authorized_cidrs or []))
        run_id = self._create_run(req.project_id, "redteam", len(req.providers), f"Surface IP Inventory ({','.join(req.providers)})")

        async def _runner(ctx: TaskContext) -> Dict[str, Any]:
            try:
                adapter = SurfaceIpInventoryAdapter(self._get_custom_tool_paths().get("surface_ip_inventory"))
                if not adapter.is_available():
                    raise RuntimeError("surface-ip-inventory is not installed in this environment.")
                ctx.update(phase="surface_ip_inventory", tool="surface-ip-inventory")
                res, ips = await adapter.collect(
                    ctx,
                    providers=req.providers,
                    query=req.query,
                    scope_domains=doms,
                    scope_cidrs=cidrs,
                    max_results=req.max_results,
                    api_keys={
                        "shodan_api_key": req.shodan_api_key,
                        "fofa_key": req.fofa_key,
                        "fofa_email": req.fofa_email,
                        "censys_api_token": req.censys_api_token,
                        "censys_api_id": req.censys_api_id,
                        "censys_api_secret": req.censys_api_secret,
                        "zoomeye_api_key": req.zoomeye_api_key,
                    },
                )
                self._record_evidence(
                    project_id=req.project_id,
                    task_id=ctx.task_id,
                    artifact_type="surface_ip_inventory",
                    tool="surface-ip-inventory",
                    tool_version=res.tool_version,
                    target=req.query,
                    executed_command=res.command_str,
                    summary=f"Collected {len(ips)} unique IP(s), exit={res.exit_code}",
                    raw_output=(res.stdout or "\n".join(ips)) + (f"\n--- STDERR ---\n{res.stderr}" if res.stderr else ""),
                )
                verified_cnt = 0
                for ip_str in ips:
                    in_scope = self.scope_engine.check_target(req.project_id, ip_str, "port_scan").allowed
                    if in_scope:
                        verified_cnt += 1
                    self.assets.upsert_asset(
                        project_id=req.project_id,
                        asset_type="ip",
                        value=ip_str,
                        ip_address=ip_str,
                        verification_status="verified" if in_scope else "unverified",
                        discovery_source="surface_ip_inventory",
                        metadata={"query": req.query, "providers": req.providers},
                    )
                self.db.record_tool_execution("surface-ip-inventory", status="completed" if res.exit_code == 0 else "failed", error=res.stderr[:200])
                self._finish_run(req.project_id, run_id, "completed")
                return {
                    "query": req.query,
                    "providers": req.providers,
                    "ips_collected": len(ips),
                    "ips_in_scope": verified_cnt,
                    "ips_staged_unverified": len(ips) - verified_cnt,
                    "ips": ips[:200],
                }
            except Exception:
                self._finish_run(req.project_id, run_id, "failed")
                raise

        tid = self.task_engine.submit_task(
            project_id=req.project_id,
            mode="redteam",
            target=req.query,
            tool="surface-ip-inventory",
            operation="Surface IP Inventory (Passive OSINT)",
            runner=_runner,
            scan_config={k: v for k, v in req.model_dump().items() if "key" not in k and "token" not in k and "secret" not in k},
            module="redteam",
        )
        return {"run_id": run_id, "task_ids": [tid]}

    def launch_mode3(self, req: Mode3ScanRequest) -> Dict[str, Any]:
        self._require_valid_project(req.project_id)
        validate_risk_request(req.risk_level, req.approve_high_risk_intrusive)
        val = validate_url_list(req.raw_urls, scope_engine=self.scope_engine, project_id=req.project_id)
        if val["requires_confirmation"] and not req.confirm_ignore_invalid:
            raise ValueError("Invalid or out-of-scope URLs detected; confirm before starting.")
        if not val["valid_targets"]:
            raise ValueError("No valid in-scope URLs provided.")

        run_id = self._create_run(req.project_id, "mode3_web", len(val["valid_targets"]), f"Mode 3 web assessment for {len(val['valid_targets'])} URL(s)", risk_level=req.risk_level)
        task_ids: List[str] = []

        for item in val["valid_targets"]:
            target_url = item["url"]
            host = item["host"]
            parsed = urlparse(target_url)
            port = parsed.port or (443 if parsed.scheme == "https" else 80)

            async def _runner(ctx: TaskContext, u: str = target_url, h: str = host, p: int = port) -> Dict[str, Any]:
                try:
                    dom_id = self.assets.upsert_asset(
                        project_id=req.project_id,
                        asset_type="domain",
                        value=h,
                        domain=h,
                        verification_status="verified",
                        discovery_source="mode3_input",
                    )
                    if req.run_dns_tls_audit and "." in h and not h.replace(".", "").isdigit():
                        dns_res = await asyncio.to_thread(check_dns_zone_transfer, h)
                        for df in dns_res.get("findings") or []:
                            self.findings.upsert_finding(
                                project_id=req.project_id,
                                asset=h,
                                domain=h,
                                title=df["title"],
                                description=df["description"],
                                severity=df["severity"],
                                confidence=df["confidence"],
                                cwe=df.get("cwe", ""),
                                evidence=df["evidence"],
                                affected_endpoint=df["affected_endpoint"],
                                detection_tool="flawhawk_dns_audit",
                                assessment_method="DNS AXFR & Nameserver Check",
                                recommended_fix=df["recommended_fix"],
                                assessment_run_id=run_id,
                            )

                    # Run scoped Nmap ALL-PORTS TCP discovery (-p-) + safe vuln NSE (excluding brute/dos/exploit) for Web targets
                    nmap = NmapAdapter(self._get_custom_tool_paths().get("nmap"))
                    if (nmap.is_available() or REDIS_URL) and self.scope_engine.check_target(req.project_id, h, "port_scan").allowed:
                        try:
                            extra_nmap = split_safe_custom_args(str((req.custom_tool_args or {}).get("nmap") or ""))
                            ctx.update(phase="web_nmap_all_ports_tcp", tool="nmap")
                            tcp_out = await self._run_nmap_phase(
                                ctx, nmap, "tcp", h, profile="all_ports", risk_level=req.risk_level, timeout_sec=None, custom_nmap_args=extra_nmap or None, project_id=req.project_id, run_id=run_id
                            )
                            discovered_open_ports: List[int] = []
                            if tcp_out is not None:
                                tcp_res, tcp_hosts = tcp_out
                                for th in tcp_hosts:
                                    for pt in th.ports:
                                        if pt.state == "open":
                                            discovered_open_ports.append(pt.port)
                                            self.assets.upsert_asset(
                                                project_id=req.project_id,
                                                asset_type="port",
                                                value=f"{h}:{pt.port}/{pt.protocol}",
                                                ip_address=th.ip or h,
                                                domain=h,
                                                port=pt.port,
                                                protocol=pt.protocol,
                                                service_name=pt.service_name,
                                                service_version=f"{pt.product} {pt.version}".strip(),
                                                verification_status="verified",
                                                discovery_source="nmap_all_ports",
                                                parent_asset_id=dom_id,
                                            )
                                discovered_open_ports = sorted(set(discovered_open_ports))
                                self._sync_run_metrics(ctx, req.project_id, run_id, ports_discovered=len(discovered_open_ports), include_rate=True)
                                self._record_evidence(
                                    project_id=req.project_id,
                                    task_id=ctx.task_id,
                                    artifact_type="nmap_web_all_ports_xml",
                                    tool="nmap",
                                    tool_version=tcp_res.tool_version,
                                    target=h,
                                    executed_command=tcp_res.command_str,
                                    summary=f"All-port (-p-) TCP discovery found {len(discovered_open_ports)} open port(s): {discovered_open_ports[:30]} (exit={tcp_res.exit_code})",
                                    raw_output=tcp_res.stdout or "",
                                )

                            nse_ports = sorted(set(discovered_open_ports) | {p})
                            ctx.update(phase="web_nmap_safe_vuln_nse", tool="nmap")
                            svc_out = await self._run_nmap_phase(
                                ctx, nmap, "service", h, ports=nse_ports, risk_level=req.risk_level, timeout_sec=None, custom_nmap_args=extra_nmap or None, project_id=req.project_id, run_id=run_id
                            )
                            if svc_out is not None:
                                svc_res, svc_hosts = svc_out
                                open_p_cnt = max(
                                    len(discovered_open_ports),
                                    sum(len([pt for pt in nh.ports if pt.state == "open"]) for nh in svc_hosts),
                                )
                                self._sync_run_metrics(ctx, req.project_id, run_id, ports_discovered=open_p_cnt, include_rate=True)
                                self._record_evidence(
                                    project_id=req.project_id,
                                    task_id=ctx.task_id,
                                    artifact_type="nmap_web_vuln_xml",
                                    tool="nmap",
                                    tool_version=svc_res.tool_version,
                                    target=h,
                                    executed_command=svc_res.command_str,
                                    summary=f"Ports {nse_ports[:20]} safe vuln NSE exit={svc_res.exit_code}",
                                    raw_output=svc_res.stdout or "",
                                )
                                for nh in svc_hosts:
                                    await self._evaluate_nmap_ports_cve_intel(req.project_id, run_id, h, nh.ports, category="web")
                        except Exception as exc:
                            ctx.log(f"Web Nmap all-port/vuln NSE skipped on {h}:{p}: {exc}", level="WARN")

                    res = await self._run_web_sequence(
                        ctx,
                        req.project_id,
                        run_id,
                        u,
                        domain=h,
                        port=p,
                        run_dir=req.run_dir_discovery,
                        run_nuclei=req.run_nuclei,
                        run_katana=req.run_katana,
                        run_wapiti=req.run_wapiti,
                        run_whatweb=req.run_whatweb,
                        run_nikto=req.run_nikto,
                        run_offat_spec=req.run_offat_spec,
                        run_auth=req.run_auth_posture,
                        dir_pref=req.dir_tool_preference,
                        custom_wordlist=req.custom_wordlist,
                        proxy_url=req.burp_proxy_url,
                        parent_asset_id=dom_id,
                        risk_level=req.risk_level,
                        run_js_analysis=req.run_js_analysis,
                        run_param_mining=req.run_param_mining,
                        run_passive_archive=req.run_passive_archive,
                        run_sqli_check=req.run_sqli_check,
                        sqli_engine=req.sqli_engine,
                        custom_tool_args=req.custom_tool_args,
                    )
                    self._finish_run(req.project_id, run_id, "completed")
                    return res
                except Exception:
                    self._finish_run(req.project_id, run_id, "failed")
                    raise

            tid = self.task_engine.submit_task(
                project_id=req.project_id,
                mode="mode3_web",
                target=target_url,
                tool="web_assessor + pathplunderer + js_analyzer",
                operation="Mode 3 Web Application Assessment",
                runner=_runner,
                scan_config=req.model_dump(),
                risk_level=req.risk_level,
                module="web",
            )
            task_ids.append(tid)

        return {"run_id": run_id, "task_ids": task_ids, "validation": val}

    # --- DEDICATED NETWORK SERVICE MISCONFIGURATION AUDIT ---
    def launch_network_audit(self, req: NetworkAuditRequest) -> Dict[str, Any]:
        self._require_valid_project(req.project_id)
        validate_risk_request(req.risk_level, req.approve_high_risk_intrusive)
        validate_cve_ids(req.specific_cve)
        if not [t for t in req.targets if t.strip()]:
            raise ValueError("Provide at least one authorized IP address or host.")
        run_id = self._create_run(req.project_id, "network_audit", len(req.targets), "Network Service Misconfiguration Assessment", risk_level=req.risk_level)

        async def _runner(ctx: TaskContext) -> Dict[str, Any]:
            try:
                ctx.update(phase="network_protocol_checks", status="running")
                res = await self.network_assessor.audit_targets(
                    ctx,
                    req.project_id,
                    req.targets,
                    ports=req.ports,
                    explicit_snmp_communities=req.explicit_snmp_communities,
                    checks=req.checks,
                    risk_level=req.risk_level,
                )
                total_f = 0
                for hr in res:
                    for f in hr["findings"]:
                        self.findings.upsert_finding(
                            project_id=req.project_id,
                            asset=hr["target"],
                            ip_address=hr["target"],
                            port=f.get("port"),
                            service=f.get("service", ""),
                            title=f["title"],
                            description=f["description"],
                            severity=f["severity"],
                            confidence=f["confidence"],
                            cwe=f.get("cwe", ""),
                            evidence=f["evidence"],
                            affected_endpoint=f"{hr['target']}:{f.get('port', '')}",
                            detection_tool="flawhawk_network_assessor",
                            tool_version="2.0",
                            assessment_method=f.get("method", "Non-destructive Protocol Audit"),
                            recommended_fix=f["recommended_fix"],
                            finding_category="network",
                            assessment_run_id=run_id,
                        )
                        total_f += 1
                        total_f += await self._evaluate_text_banners_and_intel(
                            project_id=req.project_id, run_id=run_id, asset=hr["target"],
                            raw_text=f"{f.get('title', '')} {f.get('evidence', '')}",
                            detection_tool="flawhawk_network_assessor",
                            affected_endpoint=f"{hr['target']}:{f.get('port', '')}",
                            category="network", ip_address=hr["target"],
                            port=f.get("port"), service=f.get("service", ""),
                            is_web=False, enable_intel=True,
                        )
                if req.specific_cve.strip():
                    cve_tgts: List[str] = []
                    for tgt in req.targets:
                        for wp in (80, 443, 8080, 8443):
                            if wp in (req.ports or []):
                                scheme = "https" if wp in (443, 8443) else "http"
                                cve_tgts.append(f"{scheme}://{tgt}" if wp in (80, 443) else f"{scheme}://{tgt}:{wp}")
                    total_f += await self._run_specific_cve_audit(
                        ctx, req.project_id, run_id, cve_tgts or req.targets, req.specific_cve
                    )
                dns_srv = list(req.targets) if 53 in (req.ports or []) else None
                total_f += await self._run_dns_axfr_checks(
                    ctx, req.project_id, run_id, [], target_ips=list(req.targets), dns_server_ips=dns_srv, category="network"
                )
                ctx.update(findings_discovered=total_f)
                self._finish_run(req.project_id, run_id, "completed")
                return {"results": res, "findings_created": total_f}
            except Exception:
                self._finish_run(req.project_id, run_id, "failed")
                raise

        tid = self.task_engine.submit_task(
            project_id=req.project_id,
            mode="network_audit",
            target=", ".join(req.targets),
            tool="flawhawk_network_assessor",
            operation="Network Service Misconfiguration Audit",
            runner=_runner,
            scan_config=req.model_dump(),
            risk_level=req.risk_level,
            module="network",
        )
        return {"run_id": run_id, "task_ids": [tid]}

    # --- BRUTE FORCE / CONTENT DISCOVERY MODULE ---
    def launch_bruteforce_module(self, req: BruteForceModuleRequest) -> Dict[str, Any]:
        self._require_valid_project(req.project_id)
        if req.operation in ("subdomain_wordlist", "auth_posture") and not req.explicit_approval:
            raise ValueError(f"Operation '{req.operation}' requires explicit approval before launching.")

        run_id = self._create_run(req.project_id, f"bruteforce_{req.operation}", 1, f"Brute Force / Content Discovery: {req.operation}")

        async def _runner(ctx: TaskContext) -> Dict[str, Any]:
            try:
                if req.operation == "directory_discovery":
                    chk = self.scope_engine.check_target(req.project_id, req.target_url, "directory_discovery")
                    if not chk.allowed:
                        raise ValueError(chk.reason)
                    from app.config import PATHPLUNDERER_WORDLISTS_DIR
                    wl = req.custom_wordlist
                    if not wl:
                        candidate = PATHPLUNDERER_WORDLISTS_DIR / req.wordlist_name
                        if candidate.is_file():
                            wl = str(candidate)
                    res = await self.dir_service.discover(
                        ctx,
                        req.target_url,
                        preference=req.tool_preference,
                        custom_wordlist=wl,
                        rate_limit_rps=req.rate_limit_rps,
                        threads=req.concurrency,
                        custom_paths=self._get_custom_tool_paths(),
                        custom_tool_args=req.custom_tool_args,
                        risk_level=getattr(req, "risk_level", "medium"),
                    )
                    self._finish_run(req.project_id, run_id, "completed")
                    return {
                        "operation": req.operation,
                        "tool_used": res.get("tool_used"),
                        "endpoints": [vars(e) for e in (res.get("endpoints") or [])],
                        "attempts": res.get("attempts", []),
                    }

                if req.operation == "subdomain_wordlist":
                    domain = urlparse(req.target_url).hostname or req.target_url.strip().lower()
                    chk = self.scope_engine.check_target(req.project_id, domain, "subdomain_passive")
                    if not chk.allowed:
                        raise ValueError(chk.reason)
                    wl = req.custom_wordlist or detect_subdomain_wordlist()
                    if not wl:
                        raise FileNotFoundError("No subdomain wordlist available.")
                    from pathplunderer.modes.subdomain import SubdomainScanner
                    ctx.update(phase="subdomain_wordlist_enum", tool="pathplunderer_subdomain", status="running")
                    scanner = SubdomainScanner(
                        domain=domain,
                        wordfile=wl,
                        threads=min(req.concurrency, 4),
                        delay=1.0 / max(0.5, req.rate_limit_rps),
                        check_cname=True,
                        quiet=True,
                        no_progress=True,
                        no_color=True,
                    )
                    await asyncio.to_thread(scanner.run)
                    found = list(getattr(scanner, "results", []))
                    for item in found:
                        sub = str(item.get("subdomain", "")).rstrip(".")
                        if sub:
                            self.assets.upsert_asset(
                                project_id=req.project_id,
                                asset_type="subdomain",
                                value=sub,
                                domain=sub,
                                verification_status="verified",
                                discovery_source="pathplunderer_subdomain",
                                metadata=item,
                            )
                    self._finish_run(req.project_id, run_id, "completed")
                    return {"operation": req.operation, "discovered_count": len(found), "results": found}

                # xmlrpc_posture or auth_posture (non-brute-force config audit only)
                chk = self.scope_engine.check_target(req.project_id, req.target_url, "auth_posture")
                if not chk.allowed:
                    raise ValueError(chk.reason)
                ares = await self.auth_posture.audit_target(ctx, req.target_url, check_xmlrpc=True)
                for f in ares["findings"]:
                    self.findings.upsert_finding(
                        project_id=req.project_id,
                        asset=req.target_url,
                        title=f["title"],
                        description=f["description"],
                        severity=f["severity"],
                        confidence=f["confidence"],
                        cwe=f.get("cwe", ""),
                        evidence=f["evidence"],
                        affected_endpoint=f["affected_endpoint"],
                        detection_tool="flawhawk_auth_posture",
                        assessment_method="Non-intrusive Authentication & XML-RPC Configuration Check",
                        recommended_fix=f["recommended_fix"],
                        assessment_run_id=run_id,
                    )
                self._finish_run(req.project_id, run_id, "completed")
                return ares
            except Exception:
                self._finish_run(req.project_id, run_id, "failed")
                raise

        tid = self.task_engine.submit_task(
            project_id=req.project_id,
            mode=f"bruteforce_{req.operation}",
            target=req.target_url,
            tool=req.tool_preference if req.operation == "directory_discovery" else "pathplunderer/auth_posture",
            operation=f"Content Discovery & Auth Module ({req.operation})",
            runner=_runner,
            scan_config=req.model_dump(),
        )
        return {"run_id": run_id, "task_ids": [tid]}

    # --- SUBDOMAIN DISCOVERY ---
    def launch_subdomain_discovery(self, req: SubdomainScanRequest) -> Dict[str, Any]:
        self._require_valid_project(req.project_id)
        domain = req.domain.strip().lower().rstrip(".")
        chk = self.scope_engine.check_target(req.project_id, domain, "subdomain_passive", allow_passive_unscoped_domain=True)
        if not chk.allowed:
            raise ValueError(chk.reason)
        if req.active_wordlist_scan and not req.approval_confirmed:
            raise ValueError("Active DNS wordlist enumeration requires explicit approval.")

        run_id = self._create_run(req.project_id, "subdomain", 1, f"Subdomain intelligence for {domain}")

        async def _runner(ctx: TaskContext) -> Dict[str, Any]:
            try:
                ctx.update(phase="passive_subdomain_discovery", status="running")
                res = await run_passive_subdomain_discovery(domain, use_ct=req.use_passive_ct, use_dns=req.use_dns_records)

                if req.use_endpoint_galaxy:
                    eg = EndpointGalaxyAdapter(self._get_custom_tool_paths().get("endpoint_galaxy"))
                    if eg.is_available():
                        eg_res = await eg.run_discovery(
                            ctx, domain, mode="subdomains", allow_active=req.active_wordlist_scan and req.approval_confirmed
                        )
                        res["discovered_subdomains"] = sorted(set(res["discovered_subdomains"]) | set(eg_res["subdomains"]))
                        res["endpoint_galaxy_takeovers"] = eg_res["takeover_findings"]

                parent_id = self.assets.upsert_asset(
                    project_id=req.project_id,
                    asset_type="domain",
                    value=domain,
                    domain=domain,
                    verification_status="verified",
                    discovery_source="subdomain_root",
                )

                for item in res["resolved_subdomains"]:
                    sub = item["subdomain"]
                    in_scope = self.scope_engine.check_target(req.project_id, sub, "web_assessment").allowed
                    sub_id = self.assets.upsert_asset(
                        project_id=req.project_id,
                        asset_type="subdomain",
                        value=sub,
                        domain=sub,
                        verification_status="verified" if in_scope else "unverified",
                        discovery_source="passive_ct_dns",
                        metadata={"records": item["records"]},
                    )
                    self.assets.add_edge(req.project_id, parent_id, sub_id, "has_subdomain")
                    for ip in item["ips"]:
                        ip_id = self.assets.upsert_asset(
                            project_id=req.project_id,
                            asset_type="ip",
                            value=ip,
                            ip_address=ip,
                            verification_status="verified" if in_scope else "unverified",
                            discovery_source="dns_resolution",
                        )
                        self.assets.add_edge(req.project_id, sub_id, ip_id, "resolves_to")

                for dc in res["dangling_dns_candidates"]:
                    self.findings.upsert_finding(
                        project_id=req.project_id,
                        asset=dc["subdomain"],
                        domain=dc["subdomain"],
                        title=f"Potentially Dangling CNAME Record ({dc['cname_target']})",
                        description=dc["reason"],
                        severity="low",
                        confidence="low",
                        cwe="CWE-350",
                        evidence=f"Subdomain {dc['subdomain']} CNAME -> {dc['cname_target']} has no A/AAAA resolution.",
                        affected_endpoint=dc["subdomain"],
                        detection_tool="flawhawk_dns_analyzer",
                        assessment_method="Passive DNS CNAME & A/AAAA verification",
                        recommended_fix="Verify external CNAME ownership and remove stale DNS records.",
                        assessment_run_id=run_id,
                    )

                self._finish_run(req.project_id, run_id, "completed")
                return res
            except Exception:
                self._finish_run(req.project_id, run_id, "failed")
                raise

        tid = self.task_engine.submit_task(
            project_id=req.project_id,
            mode="subdomain",
            target=domain,
            tool="flawhawk_dns + endpointgalaxy",
            operation="Subdomain & DNS Intelligence",
            runner=_runner,
            scan_config=req.model_dump(),
        )
        return {"run_id": run_id, "task_ids": [tid]}

    # --- CLOUD ASSESSMENT ---
    def launch_cloud_assessment(self, req: CloudScanRequest) -> Dict[str, Any]:
        self._require_valid_project(req.project_id)
        validate_risk_request(req.risk_level, req.approve_high_risk_intrusive)
        run_id = self._create_run(req.project_id, "cloud", len(req.domains) + len(req.scoped_storage_urls) + len(req.local_trivy_targets), "Cloud & Container Security Assessment", risk_level=req.risk_level)

        async def _runner(ctx: TaskContext) -> Dict[str, Any]:
            try:
                cloud_dns_results: List[Dict[str, Any]] = []
                storage_results: List[Dict[str, Any]] = []
                trivy_results: List[Dict[str, Any]] = []

                ctx.update(phase="cloud_dns_cname_correlation", status="running")
                for d in req.domains:
                    await ctx.checkpoint()
                    r = await self.cloud_assessor.inspect_domain_cloud_dns(d)
                    cloud_dns_results.append(r)
                    for ind in r["cloud_indicators"]:
                        self.assets.upsert_asset(
                            project_id=req.project_id,
                            asset_type="cloud_resource",
                            value=ind["cname"],
                            domain=d,
                            verification_status="unverified",
                            discovery_source="cloud_cname",
                            metadata={"provider": ind["provider"]},
                        )

                ctx.update(phase="scoped_cloud_metadata_checks")
                for surl in req.scoped_storage_urls:
                    await ctx.checkpoint()
                    sr = await self.cloud_assessor.check_scoped_storage_metadata(ctx, req.project_id, surl)
                    storage_results.append(sr)
                    if sr.get("checked"):
                        self.assets.upsert_asset(
                            project_id=req.project_id,
                            asset_type="cloud_resource",
                            value=surl,
                            url=surl,
                            verification_status="verified",
                            discovery_source="cloud_metadata",
                            metadata={"provider": sr.get("provider"), "status_code": sr.get("status_code")},
                        )
                        for f in sr.get("findings") or []:
                            self.findings.upsert_finding(
                                project_id=req.project_id,
                                asset=surl,
                                title=f["title"],
                                description=f["description"],
                                severity=f["severity"],
                                confidence=f["confidence"],
                                cwe=f.get("cwe", ""),
                                evidence=f["evidence"],
                                affected_endpoint=f["affected_endpoint"],
                                detection_tool="flawhawk_cloud_metadata",
                                assessment_method="Read-only HEAD metadata check on explicitly scoped cloud storage resource",
                                recommended_fix=f["recommended_fix"],
                                finding_category="cloud",
                                assessment_run_id=run_id,
                            )

                custom_trivy = self._get_custom_tool_paths().get("trivy")
                ctx.update(phase="trivy_container_iac_scan", tool="trivy")
                extra_trivy = split_safe_custom_args(str((req.custom_tool_args or {}).get("trivy") or ""))
                for t_target in req.local_trivy_targets:
                    await ctx.checkpoint()
                    tr = await self.cloud_assessor.run_trivy_assessment(ctx, req.trivy_target_type, t_target, custom_trivy, extra_args=extra_trivy or None)
                    trivy_results.append({"target": t_target, "installed": tr["installed"], "count": len(tr.get("records", [])), "error": tr.get("error")})
                    for rec in tr.get("records") or []:
                        self.findings.upsert_finding(
                            project_id=req.project_id,
                            asset=t_target,
                            title=rec.title,
                            description=rec.description or f"Trivy {rec.kind} finding ({rec.vuln_id})",
                            severity=rec.severity,
                            confidence="high",
                            cve=rec.vuln_id if rec.vuln_id.startswith("CVE-") else "",
                            evidence=f"Package: {rec.package_name} {rec.installed_version} -> Fix: {rec.fixed_version}".strip(),
                            affected_endpoint=rec.target or t_target,
                            detection_tool="trivy",
                            assessment_method=f"trivy {req.trivy_target_type} --format json",
                            recommended_fix=f"Upgrade package to {rec.fixed_version}" if rec.fixed_version else "Apply vendor remediation or IaC hardening.",
                            finding_category="cloud",
                            assessment_run_id=run_id,
                        )

                prowler_result: Optional[Dict[str, Any]] = None
                if req.run_prowler:
                    await ctx.checkpoint()
                    ctx.update(phase=f"prowler_{req.prowler_provider}_cspm", tool="prowler")
                    custom_prowler = self._get_custom_tool_paths().get("prowler")
                    t0 = time.monotonic()
                    extra_prowler = split_safe_custom_args(str((req.custom_tool_args or {}).get("prowler") or ""))
                    pr = await self.cloud_assessor.run_prowler_assessment(
                        ctx,
                        req.prowler_provider,
                        target_path=req.prowler_target,
                        services=req.prowler_services or None,
                        compliance=req.prowler_compliance,
                        aws_profile=req.prowler_aws_profile,
                        gcp_project_id=req.prowler_gcp_project,
                        approve_live_cloud=req.approve_live_cloud_prowler,
                        custom_prowler_path=custom_prowler,
                        extra_args=extra_prowler or None,
                    )
                    self.db.record_tool_execution(
                        "prowler",
                        status="completed" if pr.get("installed") and not pr.get("blocked") else "failed",
                        error=str(pr.get("error") or "")[:200],
                        duration_sec=time.monotonic() - t0,
                    )
                    if pr.get("command_str"):
                        self._record_evidence(
                            project_id=req.project_id,
                            task_id=ctx.task_id,
                            artifact_type="prowler_ocsf_json",
                            tool="prowler",
                            tool_version=str(pr.get("tool_version", "")),
                            target=req.prowler_target or req.prowler_provider,
                            executed_command=str(pr.get("command_str", "")),
                            summary=f"Provider={req.prowler_provider}, fail_findings={len(pr.get('records') or [])}, exit={pr.get('exit_code')}",
                            raw_output=str(pr.get("raw_output") or "") or json.dumps(pr.get("records") or [], indent=2),
                        )
                    prowler_result = {
                        "provider": req.prowler_provider,
                        "installed": bool(pr.get("installed")),
                        "blocked": bool(pr.get("blocked")),
                        "count": len(pr.get("records") or []),
                        "error": pr.get("error") or "",
                    }
                    for rec in pr.get("records") or []:
                        self.findings.upsert_finding(
                            project_id=req.project_id,
                            asset=rec.resource_uid or req.prowler_target or req.prowler_provider,
                            title=f"[Prowler {rec.provider.upper()}] {rec.title}",
                            description=rec.description or rec.risk_details or f"Prowler check {rec.finding_id} failed.",
                            severity=rec.severity,
                            confidence="high",
                            evidence=(
                                f"Check: {rec.finding_id} | Service: {rec.service} | Region: {rec.region or 'global'} | "
                                f"Resource: {rec.resource_uid or 'N/A'}"
                                + (f" | Compliance: {', '.join(rec.compliance[:3])}" if rec.compliance else "")
                            ),
                            affected_endpoint=rec.resource_uid or req.prowler_target or req.prowler_provider,
                            detection_tool="prowler",
                            tool_version=str(pr.get("tool_version", "")),
                            assessment_method=str(pr.get("command_str") or f"prowler {req.prowler_provider} -M json-ocsf"),
                            recommended_fix=rec.remediation,
                            finding_category="cloud",
                            assessment_run_id=run_id,
                        )

                self._finish_run(req.project_id, run_id, "completed")
                return {
                    "cloud_dns": cloud_dns_results,
                    "storage_metadata": storage_results,
                    "trivy": trivy_results,
                    "prowler": prowler_result,
                }
            except Exception:
                self._finish_run(req.project_id, run_id, "failed")
                raise

        tid = self.task_engine.submit_task(
            project_id=req.project_id,
            mode="cloud",
            target=", ".join(req.domains + req.scoped_storage_urls + req.local_trivy_targets) or "cloud-scope",
            tool="cloud_assessor + trivy",
            operation="Cloud & Container Security Assessment",
            runner=_runner,
            scan_config=req.model_dump(),
            risk_level=req.risk_level,
            module="cloud",
        )
        return {"run_id": run_id, "task_ids": [tid]}

    # --- PHASED RED TEAM RECON -> NETWORK -> WEB -> CONSOLIDATION WORKFLOW ---
    def launch_redteam_recon(self, req: RedTeamReconRequest) -> Dict[str, Any]:
        self._require_valid_project(req.project_id)
        validate_risk_request(req.risk_level, req.approve_high_risk_intrusive)
        domains = sorted({d.strip().lower().rstrip(".") for d in ([req.primary_domain] + req.additional_domains) if d.strip()})
        run_id = self._create_run(
            req.project_id,
            "redteam",
            len(domains) + len(req.company_ip_ranges),
            f"Red Team Phased Assessment for {req.company_name or req.primary_domain}",
            risk_level=req.risk_level,
        )

        async def _runner(ctx: TaskContext) -> Dict[str, Any]:
            import ipaddress
            import socket

            try:
                stages_completed: List[str] = []
                phase_summaries: List[Dict[str, Any]] = []
                open_ports_by_host: Dict[str, List[int]] = {}
                network_checks_by_host: Dict[str, List[str]] = {}
                web_apps_discovered: List[Dict[str, Any]] = []
                web_apps_assessed: List[str] = []
                skipped_reasons: List[str] = []

                def _record_phase(phase_id: str, name: str, status: str, detail: str, **metrics: Any) -> None:
                    entry: Dict[str, Any] = {"phase": phase_id, "name": name, "status": status, "detail": detail}
                    if metrics:
                        entry["metrics"] = metrics
                    phase_summaries.append(entry)
                    ctx.log(f"[{phase_id}] {name} -> {status}: {detail}")

                # Phase 1: Scope Confirmation (domains + optional authorized IP/CIDR list)
                ctx.update(phase="phase1_scope_confirmation", status="running")
                stages_completed.append("1_scope_confirmation")

                company_label = req.company_name.strip() or req.primary_domain.strip()
                primary_dom = req.primary_domain.strip().lower().rstrip(".")
                company_id = self.assets.upsert_asset(
                    project_id=req.project_id,
                    asset_type="domain",
                    value=primary_dom,
                    domain=primary_dom,
                    verification_status="verified" if self.scope_engine.check_target(req.project_id, primary_dom, "subdomain_passive").allowed else "unverified",
                    discovery_source="redteam_primary",
                    metadata={"company_name": company_label, "cloud_scope_notes": req.cloud_scope_notes},
                )

                discovered_verified_ips: List[str] = []
                ip_asset_ids: Dict[str, str] = {}
                for raw_rng in req.company_ip_ranges:
                    token = (raw_rng or "").strip()
                    if not token:
                        continue
                    try:
                        if "/" in token:
                            net = ipaddress.ip_network(token, strict=False)
                            hosts = [str(h) for h in list(net.hosts())[:64]] or [str(net.network_address)]
                        else:
                            hosts = [str(ipaddress.ip_address(token))]
                    except ValueError:
                        skipped_reasons.append(f"Ignored invalid IP/CIDR input: {token}")
                        continue
                    for ip_str in hosts:
                        in_scope = self.scope_engine.check_target(req.project_id, ip_str, "port_scan").allowed
                        aid = self.assets.upsert_asset(
                            project_id=req.project_id,
                            asset_type="ip",
                            value=ip_str,
                            ip_address=ip_str,
                            verification_status="verified" if in_scope else "unverified",
                            discovery_source="redteam_scope_ip",
                        )
                        if in_scope and ip_str not in discovered_verified_ips:
                            discovered_verified_ips.append(ip_str)
                            ip_asset_ids[ip_str] = aid
                _record_phase(
                    "phase1",
                    "Scope Confirmation",
                    "completed",
                    f"{len(domains)} domain(s), {len(discovered_verified_ips)} pre-scoped IP(s) queued.",
                    domains=len(domains),
                    pre_scoped_ips=len(discovered_verified_ips),
                )

                # Phase 2: Passive Reconnaissance & Asset Correlation
                ctx.update(phase="phase2_passive_reconnaissance")
                custom_p = self._get_custom_tool_paths()
                eg = EndpointGalaxyAdapter(custom_p.get("endpoint_galaxy"))
                summary_domains: List[Dict[str, Any]] = []
                discovered_verified_domains: List[str] = []

                def _resolve_a_records(hostname: str) -> List[str]:
                    ips: List[str] = []
                    try:
                        for info in socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP):
                            ip = info[4][0]
                            if ip and ip not in ips:
                                ips.append(ip)
                    except OSError:
                        pass
                    return ips

                for dom in domains:
                    await ctx.checkpoint()
                    disc = await run_passive_subdomain_discovery(dom, use_ct=True, use_dns=True)
                    eg_data: Dict[str, Any] = {}
                    if req.use_endpoint_galaxy and eg.is_available():
                        eg_data = await eg.run_discovery(
                            ctx, dom, company_name=company_label, mode="both" if req.approve_active_recon else "subdomains", allow_active=False
                        )
                    dns_sec = await asyncio.to_thread(check_dns_zone_transfer, dom)
                    self._record_evidence(
                        project_id=req.project_id,
                        task_id=ctx.task_id,
                        artifact_type="dns_axfr",
                        tool="dns_axfr",
                        tool_version="dnspython",
                        target=dom,
                        executed_command=str(dns_sec.get("command_str") or f"dig AXFR {dom}"),
                        summary=f"AXFR={'ALLOWED' if dns_sec.get('axfr_allowed') else 'denied/none'}, nameservers={len(dns_sec.get('nameservers') or [])}, records={len(dns_sec.get('records') or [])}",
                        raw_output=str(dns_sec.get("raw_output") or ""),
                    )
                    cloud_dns = await self.cloud_assessor.inspect_domain_cloud_dns(dom)

                    all_sub_set = sorted(set(disc["discovered_subdomains"]) | set(eg_data.get("subdomains") or []))
                    sub_bin = _find(["subfinder"], custom_p.get("subfinder"))
                    if sub_bin:
                        try:
                            from app.adapters.additional_tools import run_subfinder_passive
                            sf_res, sf_subs = await run_subfinder_passive(ctx, sub_bin, dom)
                            self.db.record_tool_execution("subfinder", status="completed" if sf_res.exit_code == 0 else "failed")
                            all_sub_set = sorted(set(all_sub_set) | set(sf_subs))
                        except Exception:
                            pass
                    elif REDIS_URL:
                        try:
                            from app.core.celery_app import celery_web_exec_tool
                            rem_sf = await self._dispatch_remote_celery(
                                ctx, celery_web_exec_tool, args=("subfinder", dom), queue="web", tool_label="subfinder", project_id=req.project_id, run_id=run_id
                            )
                            if rem_sf.get("installed") and not rem_sf.get("cancelled_by_user"):
                                self.db.record_tool_execution("subfinder", status="completed")
                                all_sub_set = sorted(set(all_sub_set) | set(rem_sf.get("subdomains") or []))
                        except Exception:
                            pass
                    amass_bin = _find(["amass"], custom_p.get("amass"))
                    if amass_bin:
                        try:
                            from app.adapters.additional_tools import run_amass_passive
                            am_res, am_subs = await run_amass_passive(ctx, amass_bin, dom)
                            self.db.record_tool_execution("amass", status="completed" if am_res.exit_code == 0 else "failed")
                            all_sub_set = sorted(set(all_sub_set) | set(am_subs))
                        except Exception:
                            pass
                    dnsx_bin = _find(["dnsx"], custom_p.get("dnsx"))
                    dnsx_records: List[Dict[str, Any]] = []
                    if dnsx_bin:
                        try:
                            from app.adapters.additional_tools import run_dnsx_records
                            dx_res, dnsx_records = await run_dnsx_records(ctx, dnsx_bin, dom)
                            self.db.record_tool_execution("dnsx", status="completed" if dx_res.exit_code == 0 else "failed")
                        except Exception:
                            pass
                    elif REDIS_URL:
                        try:
                            from app.core.celery_app import celery_web_exec_tool
                            rem_dx = await self._dispatch_remote_celery(
                                ctx, celery_web_exec_tool, args=("dnsx", dom), queue="web", tool_label="dnsx", project_id=req.project_id, run_id=run_id
                            )
                            if rem_dx.get("installed") and not rem_dx.get("cancelled_by_user"):
                                dnsx_records = list(rem_dx.get("records") or [])
                                self.db.record_tool_execution("dnsx", status="completed")
                        except Exception:
                            pass

                    dom_in_scope = self.scope_engine.check_target(req.project_id, dom, "web_assessment").allowed
                    dom_id = self.assets.upsert_asset(
                        project_id=req.project_id,
                        asset_type="domain",
                        value=dom,
                        domain=dom,
                        verification_status="verified" if dom_in_scope else "unverified",
                        discovery_source="redteam_passive",
                    )
                    if dom_id != company_id:
                        self.assets.add_edge(req.project_id, company_id, dom_id, "owns_domain")
                    if dom_in_scope and dom not in discovered_verified_domains:
                        discovered_verified_domains.append(dom)

                    for df in dns_sec.get("findings") or []:
                        self.findings.upsert_finding(
                            project_id=req.project_id,
                            asset=dom,
                            domain=dom,
                            title=df["title"],
                            description=df["description"],
                            severity=df["severity"],
                            confidence=df["confidence"],
                            cwe=df.get("cwe", ""),
                            evidence=df["evidence"],
                            affected_endpoint=df["affected_endpoint"],
                            detection_tool="flawhawk_dns_audit",
                            assessment_method=str(dns_sec.get("command_str") or "Authoritative Nameserver AXFR Check"),
                            evidence_source_type="dns_axfr",
                            recommended_fix=df["recommended_fix"],
                            finding_category="redteam",
                            assessment_run_id=run_id,
                        )

                    already_resolved = set()
                    for item in disc["resolved_subdomains"]:
                        sub = item["subdomain"].lower().rstrip(".")
                        already_resolved.add(sub)
                        in_scope = self.scope_engine.check_target(req.project_id, sub, "web_assessment").allowed
                        sub_id = self.assets.upsert_asset(
                            project_id=req.project_id,
                            asset_type="subdomain",
                            value=sub,
                            domain=sub,
                            verification_status="verified" if in_scope else "unverified",
                            discovery_source="redteam_ct_eg",
                            metadata={"records": item["records"]},
                        )
                        self.assets.add_edge(req.project_id, dom_id, sub_id, "has_subdomain")
                        if in_scope and sub not in discovered_verified_domains:
                            discovered_verified_domains.append(sub)
                        for ip in item["ips"]:
                            ip_in_scope = self.scope_engine.check_target(req.project_id, ip, "port_scan").allowed
                            ip_id = self.assets.upsert_asset(
                                project_id=req.project_id,
                                asset_type="ip",
                                value=ip,
                                ip_address=ip,
                                verification_status="verified" if ip_in_scope else "unverified",
                                discovery_source="redteam_dns",
                            )
                            self.assets.add_edge(req.project_id, sub_id, ip_id, "resolves_to")
                            if ip_in_scope and ip not in discovered_verified_ips:
                                discovered_verified_ips.append(ip)
                                ip_asset_ids[ip] = ip_id

                    # Also resolve newly discovered Subfinder / Amass / EndpointGalaxy subdomains (capped cleanly)
                    extra_subs = [s for s in all_sub_set if s.lower().rstrip(".") not in already_resolved][:60]
                    for sub in extra_subs:
                        in_scope = self.scope_engine.check_target(req.project_id, sub, "web_assessment").allowed
                        sub_id = self.assets.upsert_asset(
                            project_id=req.project_id,
                            asset_type="subdomain",
                            value=sub,
                            domain=sub,
                            verification_status="verified" if in_scope else "unverified",
                            discovery_source="redteam_passive_enrich",
                        )
                        self.assets.add_edge(req.project_id, dom_id, sub_id, "has_subdomain")
                        if in_scope:
                            if sub not in discovered_verified_domains:
                                discovered_verified_domains.append(sub)
                            ips = await asyncio.to_thread(_resolve_a_records, sub)
                            for ip in ips:
                                ip_in_scope = self.scope_engine.check_target(req.project_id, ip, "port_scan").allowed
                                ip_id = self.assets.upsert_asset(
                                    project_id=req.project_id,
                                    asset_type="ip",
                                    value=ip,
                                    ip_address=ip,
                                    verification_status="verified" if ip_in_scope else "unverified",
                                    discovery_source="redteam_dns_enrich",
                                )
                                self.assets.add_edge(req.project_id, sub_id, ip_id, "resolves_to")
                                if ip_in_scope and ip not in discovered_verified_ips:
                                    discovered_verified_ips.append(ip)
                                    ip_asset_ids[ip] = ip_id

                    for ind in cloud_dns["cloud_indicators"]:
                        cid = self.assets.upsert_asset(
                            project_id=req.project_id,
                            asset_type="cloud_resource",
                            value=ind["cname"],
                            domain=dom,
                            verification_status="unverified",
                            discovery_source="redteam_cloud_cname",
                            metadata={"provider": ind["provider"]},
                        )
                        self.assets.add_edge(req.project_id, dom_id, cid, "points_to_cloud")

                    summary_domains.append({
                        "domain": dom,
                        "subdomains_found": len(all_sub_set),
                        "cloud_indicators": cloud_dns["cloud_indicators"],
                        "axfr_allowed": dns_sec["axfr_allowed"],
                        "dnsx_records": len(dnsx_records),
                    })

                stages_completed.extend(["2_passive_reconnaissance", "3_active_approval_gate", "4_asset_correlation"])
                _record_phase(
                    "phase2",
                    "Passive Reconnaissance & Attack Surface Discovery",
                    "completed",
                    f"Analyzed {len(summary_domains)} domain(s); {len(discovered_verified_domains)} verified host(s), {len(discovered_verified_ips)} verified in-scope IP(s).",
                    verified_hosts=len(discovered_verified_domains),
                    verified_ips=len(discovered_verified_ips),
                )

                if not req.approve_active_recon:
                    _record_phase("phase3", "Active Approval Gate", "gated", "Passive recon only; approve Stage 3 to chain port discovery, per-port network audit, and web checks.")
                    _record_phase("phase4", "Port Discovery & Service Enumeration", "skipped", "Awaiting Stage 3 approval.")
                    _record_phase("phase5", "Per-Port Network Service Assessment", "skipped", "Awaiting Stage 3 approval.")
                    _record_phase("phase6", "All-Port Web App Discovery", "skipped", "Awaiting Stage 3 approval.")
                    _record_phase("phase7", "Non-Destructive Web & Vulnerability Assessment", "skipped", "Awaiting Stage 3 approval.")
                else:
                    _record_phase("phase3", "Active Approval Gate", "completed", f"Approved for {len(discovered_verified_ips)} verified in-scope IP(s) and {len(discovered_verified_domains)} host(s).")

                    # Phase 4: Port Discovery & Service Enumeration (smart: deduplicated IPs, skip closed hosts)
                    target_ips = discovered_verified_ips[:15]
                    port_services_by_host: Dict[str, Dict[int, str]] = {}
                    nmap = NmapAdapter(custom_p.get("nmap"))
                    eff_proxy = self.burp.get_active_proxy_url() if self.burp else ""
                    extra_nmap = split_safe_custom_args(str((req.custom_tool_args or {}).get("nmap") or ""))

                    if req.run_network_audit and target_ips:
                        ctx.update(phase="phase4_port_and_service_discovery", tool="nmap")
                        for target_ip in target_ips:
                            await ctx.checkpoint({"phase": "redteam_port_discovery", "target": target_ip})
                            ip_asset_id = ip_asset_ids.get(target_ip) or self.assets.upsert_asset(
                                project_id=req.project_id,
                                asset_type="ip",
                                value=target_ip,
                                ip_address=target_ip,
                                verification_status="verified",
                                discovery_source="redteam_verified",
                            )
                            discovered_tcp_ports: List[int] = []
                            port_services: Dict[int, str] = {}

                            if nmap.is_available() or REDIS_URL:
                                tcp_out = await self._run_nmap_phase(
                                    ctx, nmap, "tcp", target_ip, profile=req.nmap_profile, rate_pps=req.rate_pps,
                                    timeout_sec=1800.0, risk_level=req.risk_level, custom_nmap_args=extra_nmap or None,
                                )
                                if tcp_out is not None:
                                    tcp_res, tcp_hosts = tcp_out
                                    self._record_evidence(
                                        project_id=req.project_id,
                                        task_id=ctx.task_id,
                                        artifact_type="nmap_tcp_xml",
                                        tool="nmap",
                                        tool_version=tcp_res.tool_version,
                                        target=target_ip,
                                        executed_command=tcp_res.command_str,
                                        summary=f"Exit={tcp_res.exit_code}, hosts={len(tcp_hosts)}",
                                        raw_output=(tcp_res.stdout or "") + (f"\n--- STDERR ---\n{tcp_res.stderr}" if tcp_res.stderr else ""),
                                    )
                                    for h in tcp_hosts:
                                        for p in h.ports:
                                            if p.state == "open":
                                                discovered_tcp_ports.append(p.port)
                                                self.db.upsert_discovered_port(
                                                    project_id=req.project_id,
                                                    assessment_run_id=run_id,
                                                    ip_address=target_ip,
                                                    port=p.port,
                                                    protocol="tcp",
                                                    state="open",
                                                    nmap_service=p.service_name,
                                                    web_status="pending",
                                                )
                                                svc_id = self.assets.upsert_asset(
                                                    project_id=req.project_id,
                                                    asset_type="service",
                                                    value=f"{target_ip}:{p.port}/tcp",
                                                    ip_address=target_ip,
                                                    port=p.port,
                                                    protocol="tcp",
                                                    service_name=p.service_name,
                                                    discovery_source="redteam_nmap_tcp",
                                                )
                                                self.assets.add_edge(req.project_id, ip_asset_id, svc_id, "exposes_service")

                                discovered_tcp_ports = sorted(set(discovered_tcp_ports))
                                if req.run_service_enum and discovered_tcp_ports:
                                    svc_out = await self._run_nmap_phase(
                                        ctx, nmap, "service", target_ip, ports=discovered_tcp_ports,
                                        rate_pps=req.rate_pps, timeout_sec=900.0, risk_level=req.risk_level,
                                        custom_nmap_args=extra_nmap or None,
                                    )
                                    if svc_out is not None:
                                        _, svc_hosts = svc_out
                                        for h in svc_hosts:
                                            await self._evaluate_nmap_ports_cve_intel(req.project_id, run_id, target_ip, h.ports)
                                            for p in h.ports:
                                                port_services[p.port] = p.service_name
                                                svc_ver = f"{p.product} {p.version}".strip()
                                                self.db.upsert_discovered_port(
                                                    project_id=req.project_id,
                                                    assessment_run_id=run_id,
                                                    ip_address=target_ip,
                                                    port=p.port,
                                                    protocol="tcp",
                                                    state=p.state,
                                                    nmap_service=p.service_name,
                                                    nmap_version=svc_ver,
                                                    web_status="pending",
                                                )
                                                svc_id = self.assets.upsert_asset(
                                                    project_id=req.project_id,
                                                    asset_type="service",
                                                    value=f"{target_ip}:{p.port}/tcp",
                                                    ip_address=target_ip,
                                                    port=p.port,
                                                    protocol="tcp",
                                                    service_name=p.service_name,
                                                    service_version=svc_ver,
                                                    discovery_source="redteam_nmap_svc",
                                                )
                                                self.assets.add_edge(req.project_id, ip_asset_id, svc_id, "exposes_service")
                            else:
                                skipped_reasons.append(f"Nmap unavailable for {target_ip}; fell back to targeted protocol checks.")

                            open_ports_by_host[target_ip] = discovered_tcp_ports
                            port_services_by_host[target_ip] = port_services
                            ctx.update(ports_discovered=sum(len(v) for v in open_ports_by_host.values()))

                        total_open = sum(len(v) for v in open_ports_by_host.values())
                        _record_phase(
                            "phase4",
                            "Port Discovery & Service Enumeration",
                            "completed",
                            f"Scanned {len(target_ips)} IP(s) ({req.nmap_profile}); found {total_open} open TCP port(s).",
                            hosts_scanned=len(target_ips),
                            open_ports=total_open,
                        )
                        stages_completed.append("5_service_discovery")

                        # Phase 5: Per-Port Network Service Assessment (only on discovered open ports!)
                        ctx.update(phase="phase5_per_port_network_audit", tool="flawhawk_network_assessor")
                        net_findings_total = 0
                        for target_ip in target_ips:
                            await ctx.checkpoint()
                            open_ports = open_ports_by_host.get(target_ip) or []
                            if (nmap.is_available() or REDIS_URL) and not open_ports:
                                skipped_reasons.append(f"Skipped network audit on {target_ip}: 0 open TCP ports discovered.")
                                continue
                            net_res = await self.network_assessor.audit_targets(
                                ctx,
                                req.project_id,
                                [target_ip],
                                ports=open_ports or None,
                                service_map=port_services_by_host.get(target_ip) or None,
                                risk_level=req.risk_level,
                            )
                            for hr in net_res:
                                network_checks_by_host[target_ip] = list(hr.get("checks_run") or [])
                                for f in hr["findings"]:
                                    net_findings_total += 1
                                    self.findings.upsert_finding(
                                        project_id=req.project_id,
                                        asset=hr["target"],
                                        ip_address=hr["target"],
                                        port=f.get("port"),
                                        service=f.get("service", ""),
                                        title=f["title"],
                                        description=f["description"],
                                        severity=f["severity"],
                                        confidence=f["confidence"],
                                        cwe=f.get("cwe", ""),
                                        evidence=f["evidence"],
                                        affected_endpoint=f"{hr['target']}:{f.get('port', '')}",
                                        detection_tool="flawhawk_network_assessor",
                                        assessment_method=f.get("method", "Non-destructive Protocol Audit"),
                                        recommended_fix=f["recommended_fix"],
                                        finding_category="redteam",
                                        assessment_run_id=run_id,
                                    )
                                    await self._evaluate_text_banners_and_intel(
                                        project_id=req.project_id, run_id=run_id, asset=hr["target"],
                                        raw_text=f"{f.get('title', '')} {f.get('evidence', '')}",
                                        detection_tool="flawhawk_network_assessor",
                                        affected_endpoint=f"{hr['target']}:{f.get('port', '')}",
                                        category="redteam", ip_address=hr["target"],
                                        port=f.get("port"), service=f.get("service", ""),
                                        is_web=False, enable_intel=True,
                                    )
                        _record_phase(
                            "phase5",
                            "Per-Port Network Service Assessment",
                            "completed",
                            f"Tested discovered open ports individually; recorded {net_findings_total} non-destructive network finding(s).",
                            findings=net_findings_total,
                        )
                    else:
                        reason = "No verified in-scope IPs available." if req.run_network_audit else "Network audit disabled by user."
                        _record_phase("phase4", "Port Discovery & Service Enumeration", "skipped", reason)
                        _record_phase("phase5", "Per-Port Network Service Assessment", "skipped", reason)

                    # Phase 6: All-Port Web App Discovery (deduplicated by scheme/host/port)
                    seen_web_keys = set()
                    if req.run_web_discovery or req.run_web_assessment:
                        ctx.update(phase="phase6_web_app_discovery", tool="flawhawk_web_assessor")
                        for target_ip in target_ips:
                            open_ports = open_ports_by_host.get(target_ip) or []
                            for port_num in open_ports:
                                await ctx.checkpoint()
                                known_svc = (port_services_by_host.get(target_ip) or {}).get(port_num, "")
                                probe = await self.web_assessor.probe_port_for_web(
                                    target_ip, port_num, known_service=known_svc, proxy_url=eff_proxy
                                )
                                self.db.upsert_discovered_port(
                                    project_id=req.project_id,
                                    assessment_run_id=run_id,
                                    ip_address=target_ip,
                                    port=port_num,
                                    protocol="tcp",
                                    state="open",
                                    nmap_service=known_svc,
                                    web_status=probe.get("web_status", "pending"),
                                    web_scheme=probe.get("scheme", ""),
                                    web_url=probe.get("url", ""),
                                    web_server=probe.get("server", ""),
                                    web_title=probe.get("title", ""),
                                    web_confidence=probe.get("confidence", "low"),
                                    error_detail=probe.get("error", ""),
                                )
                                if probe.get("is_web") and probe.get("url"):
                                    pu = urlparse(probe["url"])
                                    dedup_key = (pu.scheme.lower(), (pu.hostname or target_ip).lower(), pu.port or port_num)
                                    if dedup_key not in seen_web_keys:
                                        seen_web_keys.add(dedup_key)
                                        web_apps_discovered.append({
                                            "url": probe["url"],
                                            "ip_address": target_ip,
                                            "port": port_num,
                                            "domain": "",
                                            "title": probe.get("title", ""),
                                            "server": probe.get("server", ""),
                                        })

                        # Also check verified domains on standard ports only if not already discovered
                        if not open_ports_by_host or any(d for d in discovered_verified_domains):
                            for vdom in discovered_verified_domains[:5]:
                                if ("https", vdom, 443) not in seen_web_keys and ("http", vdom, 80) not in seen_web_keys:
                                    probe_d = await self.web_assessor.probe_port_for_web(vdom, 443, known_service="https", proxy_url=eff_proxy)
                                    if not probe_d.get("is_web"):
                                        probe_d = await self.web_assessor.probe_port_for_web(vdom, 80, known_service="http", proxy_url=eff_proxy)
                                    if probe_d.get("is_web") and probe_d.get("url"):
                                        pu = urlparse(probe_d["url"])
                                        dk = (pu.scheme.lower(), (pu.hostname or vdom).lower(), pu.port or (443 if pu.scheme == "https" else 80))
                                        if dk not in seen_web_keys:
                                            seen_web_keys.add(dk)
                                            web_apps_discovered.append({
                                                "url": probe_d["url"],
                                                "ip_address": "",
                                                "port": dk[2],
                                                "domain": vdom,
                                                "title": probe_d.get("title", ""),
                                                "server": probe_d.get("server", ""),
                                            })
                        _record_phase(
                            "phase6",
                            "All-Port Web App Discovery",
                            "completed",
                            f"Identified {len(web_apps_discovered)} unique live web application(s) across discovered open ports and verified domains.",
                            web_apps=len(web_apps_discovered),
                        )
                    else:
                        _record_phase("phase6", "All-Port Web App Discovery", "skipped", "Web discovery disabled by user.")

                    # Phase 7: Non-Destructive Web & Vulnerability Assessment (NO exploitation / NO payloads)
                    if req.run_web_assessment and web_apps_discovered:
                        ctx.update(phase="phase7_non_destructive_web_assessment")
                        for app_entry in web_apps_discovered[:8]:
                            await ctx.checkpoint()
                            url = app_entry["url"]
                            parent_id = ip_asset_ids.get(app_entry["ip_address"])
                            await self._run_web_sequence(
                                ctx,
                                req.project_id,
                                run_id,
                                url,
                                ip_address=app_entry["ip_address"],
                                port=app_entry["port"],
                                domain=app_entry["domain"] or urlparse(url).hostname or "",
                                run_dir=req.run_dir_discovery,
                                run_nuclei=req.run_nuclei,
                                run_katana=req.run_katana,
                                run_wapiti=req.run_wapiti,
                                custom_wordlist=req.custom_wordlist,
                                proxy_url=eff_proxy,
                                parent_asset_id=parent_id,
                                risk_level=req.risk_level,
                                custom_tool_args=req.custom_tool_args,
                            )
                            web_apps_assessed.append(url)
                        _record_phase(
                            "phase7",
                            "Non-Destructive Web & Vulnerability Assessment",
                            "completed",
                            f"Completed safe headers/TLS/Nuclei/web posture assessment on {len(web_apps_assessed)} web app(s) (automated exploitation disabled by policy).",
                            assessed=len(web_apps_assessed),
                        )
                        stages_completed.append("6_security_assessment")
                    else:
                        reason = "No live web applications discovered." if req.run_web_assessment else "Web assessment disabled by user."
                        _record_phase("phase7", "Non-Destructive Web & Vulnerability Assessment", "skipped", reason)

                # Phase 8: Consolidation, Evidence & Report Readiness
                stages_completed.extend(["7_findings_consolidation", "8_evidence_collection", "9_report_ready"])
                _record_phase(
                    "phase8",
                    "Consolidation & Report Readiness",
                    "completed",
                    "Findings correlated, deduplicated, and ready for review & reporting.",
                )
                self._finish_run(req.project_id, run_id, "completed")
                return {
                    "company": company_label,
                    "stages_completed": stages_completed,
                    "phases": phase_summaries,
                    "domains_analyzed": summary_domains,
                    "open_ports_by_host": open_ports_by_host,
                    "network_checks_by_host": network_checks_by_host,
                    "web_apps_discovered": web_apps_discovered,
                    "web_apps_assessed": web_apps_assessed,
                    "skipped_reasons": skipped_reasons,
                    "exploitation_policy": "Automated exploitation, weaponized payloads, and credential brute-forcing are excluded by FlawHawk safety policy. Findings are evidence-bound for authorized verification.",
                    "breach_metadata_policy": "No leaked password databases downloaded or validated; passive domain exposure notices only.",
                    "review_queue_note": "Unverified assets remain staged for approval before active scanning.",
                }
            except Exception:
                self._finish_run(req.project_id, run_id, "failed")
                raise

        tid = self.task_engine.submit_task(
            project_id=req.project_id,
            mode="redteam",
            target=req.company_name or req.primary_domain,
            tool="endpointgalaxy + nmap + network_assessor + web_assessor",
            operation="Red Team Phased Attack Surface Assessment",
            runner=_runner,
            scan_config=req.model_dump(),
            risk_level=req.risk_level,
            module="redteam",
        )
        return {"run_id": run_id, "task_ids": [tid]}

    # --- DEFENSIVE AUTHENTICATION POSTURE ---
    def launch_auth_posture(self, req: AuthPostureRequest) -> Dict[str, Any]:
        self._require_valid_project(req.project_id)
        if not req.explicit_approval:
            raise ValueError("Authentication security posture checks require explicit user approval per run.")
        run_id = self._create_run(req.project_id, "auth_posture", len(req.target_urls), "Defensive Authentication & XML-RPC Posture Check")

        async def _runner(ctx: TaskContext) -> Dict[str, Any]:
            try:
                results: List[Dict[str, Any]] = []
                for u in req.target_urls:
                    await ctx.checkpoint()
                    chk = self.scope_engine.check_target(req.project_id, u, "auth_posture")
                    if not chk.allowed:
                        ctx.log(f"Skipping {u}: {chk.reason}", level="WARN")
                        continue
                    res = await self.auth_posture.audit_target(ctx, u, check_xmlrpc=req.check_xmlrpc_config)
                    results.append(res)
                    for f in res["findings"]:
                        self.findings.upsert_finding(
                            project_id=req.project_id,
                            asset=u,
                            title=f["title"],
                            description=f["description"],
                            severity=f["severity"],
                            confidence=f["confidence"],
                            cwe=f.get("cwe", ""),
                            evidence=f["evidence"],
                            affected_endpoint=f["affected_endpoint"],
                            detection_tool="flawhawk_auth_posture",
                            assessment_method="Non-intrusive Authentication & XML-RPC Configuration Check",
                            recommended_fix=f["recommended_fix"],
                            assessment_run_id=run_id,
                        )
                self._finish_run(req.project_id, run_id, "completed")
                return {"policy": self.auth_posture.get_module_policy_status(), "results": results}
            except Exception:
                self._finish_run(req.project_id, run_id, "failed")
                raise

        tid = self.task_engine.submit_task(
            project_id=req.project_id,
            mode="auth_posture",
            target=", ".join(req.target_urls),
            tool="flawhawk_auth_posture",
            operation="Authentication Configuration & XML-RPC Posture Audit",
            runner=_runner,
            scan_config=req.model_dump(),
        )
        return {"run_id": run_id, "task_ids": [tid]}

    # --- OWASP OFFAT API ASSESSMENT ---
    def launch_offat_assessment(self, req: OffatScanRequest) -> Dict[str, Any]:
        chk = self.scope_engine.check_target(req.project_id, req.target_url, "web_assessment")
        if not chk.allowed:
            raise ValueError(chk.reason)

        run_id = self._create_run(req.project_id, "offat_api", 1, f"OWASP OFFAT API Security Assessment ({req.target_url})")

        async def _runner(ctx: TaskContext) -> Dict[str, Any]:
            try:
                offat = OffatAdapter(self._get_custom_tool_paths().get("offat"))
                eff_proxy = self.burp.get_active_proxy_url() if self.burp else ""
                spec_dict: Optional[Dict[str, Any]] = None
                if req.openapi_spec_json.strip():
                    import json as _json
                    spec_dict = _json.loads(req.openapi_spec_json)
                elif req.spec_url.strip():
                    chk_s = self.scope_engine.check_target(req.project_id, req.spec_url, "web_assessment")
                    if not chk_s.allowed:
                        raise ValueError(chk_s.reason)
                    sp = await offat.analyze_spec_url_or_dict(spec_url=req.spec_url, base_url=req.target_url, proxy_url=eff_proxy)
                    spec_dict = None
                    src_info = scan_source_routes_static(req.source_dir) if req.source_dir.strip() else None
                    findings = list(sp.get("findings") or [])
                    res_payload: Dict[str, Any] = {"executed_live": False, "spec_analysis": sp, "source_routes": src_info, "findings_created": 0}
                    if req.explicit_live_approval and offat.is_available():
                        # Fetch spec dict for live CLI run when approved
                        import httpx as _hx
                        async with _hx.AsyncClient(verify=False, timeout=10.0) as _cl:
                            raw_spec = (await _cl.get(req.spec_url)).json()
                        live = await offat.run_live_assessment(
                            ctx, raw_spec, req.target_url, explicit_approval=True, rate_limit_rps=req.rate_limit_rps
                        )
                        findings = live["findings"]
                        res_payload["executed_live"] = live["executed_live"]
                    for f in findings:
                        self.findings.upsert_finding(
                            project_id=req.project_id, asset=req.target_url, title=f["title"],
                            description=f["description"], severity=f["severity"], confidence=f["confidence"],
                            cwe=f.get("cwe", ""), owasp_category=f.get("owasp_category", ""),
                            evidence=f["evidence"], affected_endpoint=f["affected_endpoint"],
                            detection_tool=f.get("detection_tool", "offat"), assessment_method="OWASP OFFAT API Security Assessment",
                            recommended_fix=f["recommended_fix"], assessment_run_id=run_id,
                        )
                        res_payload["findings_created"] += 1
                    self._finish_run(req.project_id, run_id, "completed")
                    return res_payload

                if req.source_dir.strip():
                    src_info = scan_source_routes_static(req.source_dir)
                else:
                    src_info = None
                out = await offat.run_live_assessment(
                    ctx,
                    spec_dict or {"openapi": "3.0.0", "info": {"title": "Target API", "version": "1.0"}, "paths": {}},
                    req.target_url,
                    explicit_approval=req.explicit_live_approval,
                    rate_limit_rps=req.rate_limit_rps,
                )
                cnt = 0
                for f in out["findings"]:
                    self.findings.upsert_finding(
                        project_id=req.project_id, asset=req.target_url, title=f["title"],
                        description=f["description"], severity=f["severity"], confidence=f["confidence"],
                        cwe=f.get("cwe", ""), owasp_category=f.get("owasp_category", ""),
                        evidence=f["evidence"], affected_endpoint=f["affected_endpoint"],
                        detection_tool=f.get("detection_tool", "offat"), assessment_method="OWASP OFFAT API Security Assessment",
                        recommended_fix=f["recommended_fix"], assessment_run_id=run_id,
                    )
                    cnt += 1
                self.db.record_tool_execution("offat", status="completed")
                self._finish_run(req.project_id, run_id, "completed")
                return {**out, "source_routes": src_info, "findings_created": cnt}
            except Exception as exc:
                self.db.record_tool_execution("offat", status="failed", error=str(exc))
                self._finish_run(req.project_id, run_id, "failed")
                raise

        tid = self.task_engine.submit_task(
            project_id=req.project_id,
            mode="offat_api",
            target=req.target_url,
            tool="offat",
            operation="OWASP OFFAT API Security Assessment",
            runner=_runner,
            scan_config=req.model_dump(),
        )
        return {"run_id": run_id, "task_ids": [tid]}

    # --- WAPITI STANDALONE ASSESSMENT ---
    def launch_wapiti_scan(self, req: WapitiScanRequest) -> Dict[str, Any]:
        chk = self.scope_engine.check_target(req.project_id, req.target_url, "web_assessment")
        if not chk.allowed:
            raise ValueError(chk.reason)
        from app.adapters.wapiti_adapter import select_wapiti_modules
        # Validate module safety synchronously before queueing task
        select_wapiti_modules(req.modules, approve_intrusive=req.approve_intrusive_modules)

        run_id = self._create_run(req.project_id, "wapiti", 1, f"Wapiti Assessment ({req.target_url})")

        async def _runner(ctx: TaskContext) -> Dict[str, Any]:
            t0 = time.monotonic()
            try:
                wapiti = WapitiAdapter(self._get_custom_tool_paths().get("wapiti"))
                if not wapiti.is_available():
                    self._finish_run(req.project_id, run_id, "completed")
                    return {"installed": False, "error": "Wapiti is not installed on this host."}
                eff_proxy = self.burp.get_active_proxy_url() if self.burp else ""
                extra_wapiti = split_safe_custom_args(str((req.custom_tool_args or {}).get("wapiti") or ""))
                res, w_findings = await wapiti.scan_target(
                    ctx,
                    req.target_url,
                    modules=req.modules,
                    approve_intrusive=req.approve_intrusive_modules,
                    proxy_url=eff_proxy,
                    extra_args=extra_wapiti or None,
                )
                self.db.record_tool_execution("wapiti", status="completed" if res.exit_code == 0 else "failed", error=res.stderr[:200], duration_sec=time.monotonic() - t0)
                self._record_evidence(
                    project_id=req.project_id, task_id=ctx.task_id, artifact_type="wapiti_json",
                    tool="wapiti", tool_version=res.tool_version, target=req.target_url,
                    executed_command=res.command_str, summary=f"Findings={len(w_findings)}, exit={res.exit_code}",
                    raw_output=(res.stdout or "") + (f"\n--- STDERR ---\n{res.stderr}" if res.stderr else ""),
                )
                for wf in w_findings:
                    self.findings.upsert_finding(
                        project_id=req.project_id, asset=req.target_url, title=wf["title"],
                        description=wf["description"], severity=wf["severity"], confidence=wf["confidence"],
                        evidence=wf["evidence"], affected_endpoint=wf["affected_endpoint"],
                        detection_tool="wapiti", tool_version=res.tool_version, assessment_method=res.command_str,
                        recommended_fix=wf["recommended_fix"], references=wf.get("references") or [], assessment_run_id=run_id,
                    )
                self._finish_run(req.project_id, run_id, "completed")
                return {"installed": True, "findings_created": len(w_findings)}
            except Exception as exc:
                self.db.record_tool_execution("wapiti", status="failed", error=str(exc), duration_sec=time.monotonic() - t0)
                self._finish_run(req.project_id, run_id, "failed")
                raise

        tid = self.task_engine.submit_task(
            project_id=req.project_id,
            mode="wapiti",
            target=req.target_url,
            tool="wapiti",
            operation="Wapiti Modular Web Vulnerability Assessment",
            runner=_runner,
            scan_config=req.model_dump(),
        )
        return {"run_id": run_id, "task_ids": [tid]}

    # --- KATANA STANDALONE CRAWLER ---
    def launch_katana_crawl(self, req: KatanaCrawlRequest) -> Dict[str, Any]:
        chk = self.scope_engine.check_target(req.project_id, req.target_url, "web_assessment")
        if not chk.allowed:
            raise ValueError(chk.reason)
        run_id = self._create_run(req.project_id, "katana_crawl", 1, f"Katana Web/JS Endpoint Crawl ({req.target_url})")

        async def _runner(ctx: TaskContext) -> Dict[str, Any]:
            t0 = time.monotonic()
            try:
                katana = KatanaAdapter(self._get_custom_tool_paths().get("katana"))
                eff_proxy = self.burp.get_active_proxy_url() if self.burp else ""
                extra_katana = split_safe_custom_args(str((req.custom_tool_args or {}).get("katana") or ""))
                res = await katana.crawl(
                    ctx, self.rate_governor, req.target_url, depth=req.depth, rate_limit_rps=req.rate_limit_rps, proxy_url=eff_proxy, extra_args=extra_katana or None
                )
                self.db.record_tool_execution(res.get("tool_used") or "katana", status="completed", duration_sec=time.monotonic() - t0)
                ctx.update(urls_discovered=len(res.get("endpoints") or []))
                self._finish_run(req.project_id, run_id, "completed")
                res_copy = dict(res)
                res_copy.pop("execution", None)
                return res_copy
            except Exception as exc:
                self.db.record_tool_execution("katana", status="failed", error=str(exc), duration_sec=time.monotonic() - t0)
                self._finish_run(req.project_id, run_id, "failed")
                raise

        tid = self.task_engine.submit_task(
            project_id=req.project_id,
            mode="katana_crawl",
            target=req.target_url,
            tool="katana",
            operation="Katana Scope-Locked Web & JS Endpoint Crawl",
            runner=_runner,
            scan_config=req.model_dump(),
        )
        return {"run_id": run_id, "task_ids": [tid]}

    def verify_discovered_port_as_web(
        self,
        project_id: str,
        port_id: str,
        *,
        is_web: bool = True,
        scheme: str = "http",
        run_pipeline: bool = True,
    ) -> Dict[str, Any]:
        with self.db.connection() as conn:
            row = row_to_dict(conn.execute("SELECT * FROM discovered_ports WHERE id = ? AND project_id = ?", (port_id, project_id)).fetchone())
        if not row:
            raise ValueError("Discovered port record not found.")

        ip = row["ip_address"]
        port = int(row["port"])
        default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
        url = f"{scheme}://{ip}" if default_port else f"{scheme}://{ip}:{port}"
        self.db.upsert_discovered_port(
            project_id=project_id,
            assessment_run_id=row.get("assessment_run_id") or "",
            ip_address=ip,
            port=port,
            protocol=row.get("protocol", "tcp"),
            state=row.get("state", "open"),
            nmap_service=row.get("nmap_service", ""),
            nmap_version=row.get("nmap_version", ""),
            web_status="yes" if is_web else "no",
            web_scheme=scheme if is_web else "",
            web_url=url if is_web else "",
            web_server=row.get("web_server", "Manual Verification"),
            web_confidence="high",
            manual_verified=1,
            error_detail="",
        )
        launched = None
        if is_web and run_pipeline:
            launched = self.launch_mode3(Mode3ScanRequest(project_id=project_id, raw_urls=url, run_dir_discovery=True, run_nuclei=True, run_katana=True))
        return {"port_id": port_id, "web_url": url if is_web else "", "manual_verified": True, "launched_scan": launched}

    def restart_task(self, task_id: str) -> Dict[str, Any]:
        """Re-queue an individual stopped, cancelled, failed, or completed scan using its saved safe config."""
        task = self.task_engine.get_task(task_id)
        if not task:
            raise ValueError(f"Scan task not found: {task_id}")
        if task.get("status") in {"queued", "running", "paused"}:
            raise ValueError("Cancel or stop an active task before restarting it.")

        raw_cfg = task.get("scan_config_json") or "{}"
        try:
            cfg: Dict[str, Any] = json.loads(raw_cfg) if isinstance(raw_cfg, str) else dict(raw_cfg)
        except Exception as exc:
            raise ValueError(f"Saved scan configuration could not be parsed: {exc}") from exc

        cfg.setdefault("project_id", task["project_id"])
        mode = str(task.get("mode") or "")
        target = str(task.get("target") or "").strip()

        if mode == "mode1_ip":
            if target and not cfg.get("raw_ips"):
                cfg["raw_ips"] = target
            elif target:
                cfg["raw_ips"] = target
            res = self.launch_mode1(Mode1ScanRequest(**cfg))
        elif mode == "mode2_ports":
            if target and cfg.get("raw_records"):
                ip_part = target.split(" ", 1)[0].strip()
                filtered = [ln for ln in str(cfg["raw_records"]).splitlines() if ln.strip().startswith(ip_part)]
                if filtered:
                    cfg["raw_records"] = "\n".join(filtered)
            res = self.launch_mode2(Mode2ScanRequest(**cfg))
        elif mode == "mode3_web":
            if target:
                cfg["raw_urls"] = target
            res = self.launch_mode3(Mode3ScanRequest(**cfg))
        elif mode == "network_audit":
            res = self.launch_network_audit(NetworkAuditRequest(**cfg))
        elif mode.startswith("bruteforce_"):
            res = self.launch_bruteforce_module(BruteForceModuleRequest(**cfg))
        elif mode == "subdomain":
            res = self.launch_subdomain_discovery(SubdomainScanRequest(**cfg))
        elif mode == "cloud":
            res = self.launch_cloud_assessment(CloudScanRequest(**cfg))
        elif mode == "redteam":
            res = self.launch_redteam_recon(RedTeamReconRequest(**cfg))
        elif mode == "auth_posture":
            res = self.launch_auth_posture(AuthPostureRequest(**cfg))
        elif mode == "offat_api":
            res = self.launch_offat_assessment(OffatScanRequest(**cfg))
        elif mode == "wapiti":
            res = self.launch_wapiti_scan(WapitiScanRequest(**cfg))
        elif mode == "katana_crawl":
            res = self.launch_katana_crawl(KatanaCrawlRequest(**cfg))
        elif mode == "api_assessment":
            res = self.launch_api_assessment(ApiAssessmentRequest(**cfg))
        elif mode == "bloodhound":
            res = self.launch_bloodhound_collection(BloodHoundCollectionRequest(**cfg))
        elif mode == "imported_scan_followup":
            res = self.launch_imported_scan_followup(ImportScanLaunchRequest(**cfg))
        else:
            raise ValueError(f"Task mode '{mode}' does not support individual restart.")

        new_task_ids = res.get("task_ids") or []
        return {
            "restarted_from": task_id,
            "mode": mode,
            "new_task_id": new_task_ids[0] if new_task_ids else "",
            **res,
        }

    # --- DEDICATED API SECURITY ASSESSMENT MODULE (v2.0) ---
    def launch_api_assessment(self, req: ApiAssessmentRequest) -> Dict[str, Any]:
        self._require_valid_project(req.project_id)
        validate_risk_request(req.risk_level, req.approve_high_risk_intrusive)
        chk = self.scope_engine.check_target(req.project_id, req.target_url, "web_assessment")
        if not chk.allowed:
            raise ValueError(chk.reason)

        prof = get_risk_profile(req.risk_level)
        run_id = self._create_run(req.project_id, "api_assessment", 1, f"API Security Assessment for {req.target_url}", risk_level=req.risk_level)
        eff_proxy = self.burp.get_active_proxy_url() if self.burp else ""

        async def _runner(ctx: TaskContext) -> Dict[str, Any]:
            try:
                ctx.update(phase="api_spec_and_endpoint_discovery", status="running", tool="flawhawk_api_assessor + kiterunner")
                api_res = await self.api_assessor.assess_api(
                    ctx,
                    base_url=req.target_url,
                    spec_text=req.spec_text,
                    spec_format=req.spec_format,
                    auth_header=req.auth_header,
                    secondary_auth_header=req.secondary_auth_header,
                    run_kiterunner=req.run_kiterunner and prof.enable_kiterunner_discovery,
                    run_js_discovery=False,
                    run_schemathesis=req.run_schemathesis,
                    run_pynt=req.run_pynt,
                    rate_limit_rps=min(self.scope_engine.get_scope(req.project_id).rate_limit_rps, 10.0 if req.risk_level != "low" else 4.0),
                    proxy_url=eff_proxy,
                    wordlist_path=req.custom_wordlist,
                    custom_tool_args=req.custom_tool_args,
                )

                parsed_root = urlparse(req.target_url)
                host = parsed_root.hostname or ""
                port = parsed_root.port or (443 if parsed_root.scheme == "https" else 80)
                findings_cnt = 0

                if req.run_js_discovery:
                    ctx.update(phase="api_js_endpoint_extraction", tool="flawhawk_js_analyzer")
                    js_res = await analyze_target_js_assets(ctx, self.rate_governor, req.target_url, proxy_url=eff_proxy)
                    for jf in js_res.get("findings") or []:
                        self.findings.upsert_finding(
                            project_id=req.project_id,
                            asset=req.target_url,
                            domain=host,
                            port=port,
                            service="api",
                            title=jf["title"],
                            description=jf["description"],
                            severity=jf["severity"],
                            confidence=jf["confidence"],
                            cwe=jf.get("cwe", ""),
                            evidence=jf["evidence"],
                            affected_endpoint=jf.get("affected_endpoint") or req.target_url,
                            detection_tool="flawhawk_js_analyzer",
                            evidence_source_type="js_ts_analysis",
                            finding_category="api",
                            assessment_run_id=run_id,
                        )
                        findings_cnt += 1

                for af in api_res.get("findings") or []:
                    self.findings.upsert_finding(
                        project_id=req.project_id,
                        asset=req.target_url,
                        domain=host,
                        port=port,
                        service="api",
                        title=af["title"],
                        description=af["description"],
                        severity=af["severity"],
                        confidence=af["confidence"],
                        cwe=af.get("cwe", ""),
                        evidence=af["evidence"],
                        affected_endpoint=af.get("affected_endpoint") or req.target_url,
                        detection_tool="flawhawk_api_assessor",
                        tool_version="2.0",
                        assessment_method="OWASP API Security Top 10 & Schema Audit",
                        recommended_fix=af["recommended_fix"],
                        http_request_excerpt=af.get("http_request_excerpt", ""),
                        http_response_excerpt=af.get("http_response_excerpt", ""),
                        finding_category="api",
                        assessment_run_id=run_id,
                    )
                    findings_cnt += 1

                nuclei = NucleiAdapter(self._get_custom_tool_paths().get("nuclei"))
                if req.run_nuclei and nuclei.is_available():
                    ctx.update(phase=f"api_nuclei_{prof.nuclei_mode}", tool="nuclei")
                    try:
                        extra_nuclei = split_safe_custom_args(str((req.custom_tool_args or {}).get("nuclei") or ""))
                        res, n_findings = await nuclei.scan_target(ctx, req.target_url, rate_limit_rps=(float(prof.nuclei_rate_limit) if prof.nuclei_rate_limit is not None else None), risk_level=req.risk_level, extra_args=extra_nuclei or None)
                        for nf in n_findings:
                            self.findings.upsert_finding(
                                project_id=req.project_id,
                                asset=req.target_url,
                                domain=host,
                                port=port,
                                service="api",
                                title=nf.name,
                                description=nf.description or f"Nuclei API detection ({nf.template_id})",
                                severity=nf.severity,
                                confidence="medium",
                                cve=nf.cve,
                                cwe=nf.cwe,
                                evidence=f"Template: {nf.template_id} | Matched: {nf.matched_at}",
                                affected_endpoint=nf.matched_at or req.target_url,
                                detection_tool="nuclei",
                                tool_version=res.tool_version,
                                finding_category="api",
                                assessment_run_id=run_id,
                            )
                            findings_cnt += 1
                    except Exception:
                        pass

                if req.run_sqli_check:
                    ctx.update(phase="api_sqli_non_destructive", tool=req.sqli_engine)
                    for ep in (api_res.get("endpoints") or [])[:2]:
                        if ep.get("parameters"):
                            u_ep = ep.get("url") or req.target_url
                            prm = ep["parameters"][0]
                            sep = "&" if "?" in u_ep else "?"
                            try:
                                sq = await self.sqli.assess_target(ctx, f"{u_ep}{sep}{prm}=1", preferred_engine=req.sqli_engine, parameter=prm, custom_tool_args=req.custom_tool_args)
                                for sqf in sq.get("findings") or []:
                                    self.findings.upsert_finding(
                                        project_id=req.project_id,
                                        asset=req.target_url,
                                        domain=host,
                                        port=port,
                                        service="api",
                                        title=sqf.title,
                                        description=f"API SQL injection finding via {sqf.tool} on '{sqf.parameter}'.",
                                        severity="high",
                                        confidence="high",
                                        cwe="CWE-89",
                                        evidence=sqf.evidence,
                                        affected_endpoint=sqf.url,
                                        detection_tool=sqf.tool,
                                        finding_category="api",
                                        assessment_run_id=run_id,
                                    )
                                    findings_cnt += 1
                            except Exception:
                                pass

                auth_mode = "dual_token" if (req.auth_header.strip() and req.secondary_auth_header.strip()) else ("token" if req.auth_header.strip() else "none")
                saved_rec = self.db.save_api_assessment(
                    project_id=req.project_id,
                    assessment_run_id=run_id,
                    spec_type=str((api_res.get("spec_meta") or {}).get("spec_type") or req.spec_format),
                    base_url=req.target_url,
                    auth_mode=auth_mode,
                    endpoints=api_res.get("endpoints") or [],
                    findings_count=findings_cnt,
                )
                ctx.update(urls_discovered=len(api_res.get("endpoints") or []), findings_discovered=findings_cnt)
                self._finish_run(req.project_id, run_id, "completed")
                return {"assessment": saved_rec, **api_res, "findings_created": findings_cnt}
            except Exception:
                self._finish_run(req.project_id, run_id, "failed")
                raise

        tid = self.task_engine.submit_task(
            project_id=req.project_id,
            mode="api_assessment",
            target=req.target_url,
            tool="api_assessor + kiterunner + js_analyzer",
            operation="Dedicated API Security Assessment",
            runner=_runner,
            scan_config={**req.model_dump(), "auth_header": "[REDACTED]" if req.auth_header else "", "secondary_auth_header": "[REDACTED]" if req.secondary_auth_header else ""},
            risk_level=req.risk_level,
            module="api",
        )
        return {"run_id": run_id, "task_ids": [tid]}

    # --- OPTIONAL BLOODHOUND / BLOODHOUND-PYTHON AD RECON (v2.0) ---
    def launch_bloodhound_collection(self, req: BloodHoundCollectionRequest) -> Dict[str, Any]:
        self._require_valid_project(req.project_id)
        if not req.explicit_authorization:
            raise ValueError("BloodHound AD collection requires explicit scope confirmation and authorization.")
        chk = self.scope_engine.check_target(req.project_id, req.domain, "subdomain_active")
        if not chk.allowed:
            raise ValueError(chk.reason)

        run_id = self._create_run(req.project_id, "bloodhound", 1, f"BloodHound-Python AD Collection ({req.domain})")

        async def _runner(ctx: TaskContext) -> Dict[str, Any]:
            try:
                ctx.update(phase="bloodhound_ad_collection", status="running", tool="bloodhound-python")
                bh_res = await self.bloodhound.collect(
                    ctx,
                    project_id=req.project_id,
                    domain=req.domain,
                    nameserver=req.nameserver,
                    username=req.username,
                    password=req.password,
                    collection_methods=req.collection_methods,
                    explicit_approval=req.explicit_authorization,
                )
                ex = bh_res["execution"]
                parsed = bh_res["parsed"]
                self._record_evidence(
                    project_id=req.project_id,
                    task_id=ctx.task_id,
                    artifact_type="bloodhound_collection",
                    tool="bloodhound_python",
                    tool_version=ex.tool_version,
                    target=req.domain,
                    executed_command=ex.command_str,
                    file_path=bh_res["output_dir"],
                    summary=f"Files={parsed.get('files_parsed', 0)}, findings={len(parsed.get('findings') or [])}",
                    raw_output=(ex.stdout or "") + (f"\n--- STDERR ---\n{ex.stderr}" if ex.stderr else ""),
                )
                f_cnt = 0
                for bf in parsed.get("findings") or []:
                    self.findings.upsert_finding(
                        project_id=req.project_id,
                        asset=req.domain,
                        domain=req.domain,
                        service="active-directory",
                        title=bf["title"],
                        description=bf["description"],
                        severity=bf["severity"],
                        confidence=bf["confidence"],
                        cwe=bf.get("cwe", ""),
                        evidence=bf["evidence"],
                        affected_endpoint=req.domain,
                        detection_tool="bloodhound_python",
                        tool_version=ex.tool_version,
                        assessment_method=ex.command_str,
                        recommended_fix=bf["recommended_fix"],
                        finding_category="redteam_ad",
                        assessment_run_id=run_id,
                    )
                    f_cnt += 1
                ctx.update(findings_discovered=f_cnt)
                self._finish_run(req.project_id, run_id, "completed")
                return {"output_dir": bh_res["output_dir"], "counts": parsed.get("counts"), "findings_created": f_cnt}
            except Exception:
                self._finish_run(req.project_id, run_id, "failed")
                raise

        tid = self.task_engine.submit_task(
            project_id=req.project_id,
            mode="bloodhound",
            target=req.domain,
            tool="bloodhound-python",
            operation="Optional BloodHound AD Reconnaissance",
            runner=_runner,
            scan_config={**req.model_dump(), "password": "[REDACTED]" if req.password else ""},
            module="redteam",
        )
        return {"run_id": run_id, "task_ids": [tid]}

    # --- IMPORTED NMAP (-oN/-oX/-oG) & NESSUS (.csv/.nessus) FOLLOW-UP ---
    def launch_imported_scan_followup(self, req: ImportScanLaunchRequest) -> Dict[str, Any]:
        self._require_valid_project(req.project_id)
        validate_risk_request(req.risk_level, req.approve_high_risk_intrusive)
        validate_cve_ids(req.specific_cve)
        parsed = parse_imported_scan(
            req.raw_content,
            fmt=req.format,
            scope_engine=self.scope_engine,
            project_id=req.project_id,
        )
        if parsed["requires_confirmation"] and not req.confirm_ignore_out_of_scope:
            raise ValueError("Uploaded scan contains out-of-scope hosts; confirm ignoring out-of-scope hosts before proceeding.")
        if not parsed["in_scope_hosts"]:
            raise ValueError("No valid in-scope hosts or ports found in the uploaded scan file.")

        run_id = self._create_run(
            req.project_id,
            f"import_{parsed['detected_format']}",
            len(parsed["in_scope_hosts"]),
            f"Follow-up assessment on {len(parsed['in_scope_hosts'])} host(s) imported from {parsed['detected_format']}",
            risk_level=req.risk_level,
        )
        task_ids: List[str] = []

        for host_rec in parsed["in_scope_hosts"]:
            target_ip = host_rec["host"]
            ports_recs = host_rec.get("ports") or []
            tcp_ports = sorted({int(p["port"]) for p in ports_recs if p.get("protocol", "tcp") == "tcp"})
            port_services = {int(p["port"]): str(p.get("service") or "") for p in ports_recs if p.get("port")}
            imported_findings = host_rec.get("imported_findings") or []

            async def _runner(
                ctx: TaskContext,
                hip: str = target_ip,
                p_recs: List[Dict[str, Any]] = ports_recs,
                t_ports: List[int] = tcp_ports,
                psvc: Dict[int, str] = port_services,
                imp_f: List[Dict[str, Any]] = imported_findings,
            ) -> Dict[str, Any]:
                try:
                    ip_asset_id = self.assets.upsert_asset(
                        project_id=req.project_id,
                        asset_type="ip",
                        value=hip,
                        ip_address=hip,
                        verification_status="verified",
                        discovery_source=f"import_{parsed['detected_format']}",
                    )
                    nmap_ports: List[NmapPortRecord] = []
                    for pr in p_recs:
                        pnum = int(pr["port"])
                        proto = str(pr.get("protocol") or "tcp")
                        svc = str(pr.get("service") or "")
                        ver = str(pr.get("version") or "")
                        self.db.upsert_discovered_port(
                            project_id=req.project_id,
                            assessment_run_id=run_id,
                            ip_address=hip,
                            port=pnum,
                            protocol=proto,
                            state=str(pr.get("state") or "open"),
                            nmap_service=svc,
                            nmap_version=ver,
                            web_status="pending",
                        )
                        svc_id = self.assets.upsert_asset(
                            project_id=req.project_id,
                            asset_type="service",
                            value=f"{hip}:{pnum}/{proto}",
                            ip_address=hip,
                            port=pnum,
                            protocol=proto,
                            service_name=svc,
                            service_version=ver,
                            discovery_source=f"import_{parsed['detected_format']}",
                        )
                        self.assets.add_edge(req.project_id, ip_asset_id, svc_id, "exposes_service")
                        nmap_ports.append(
                            NmapPortRecord(
                                port=pnum,
                                protocol=proto,
                                state="open",
                                service_name=svc,
                                product=svc if ver else "",
                                version=ver,
                            )
                        )

                    for nf in imp_f:
                        self.findings.upsert_finding(
                            project_id=req.project_id,
                            asset=hip,
                            ip_address=hip,
                            port=nf.get("port"),
                            service=nf.get("protocol") or "",
                            title=nf["title"],
                            description=nf.get("description") or nf["title"],
                            severity=nf.get("severity") or "informational",
                            confidence="medium",
                            cve=nf.get("cve") or "",
                            evidence=nf.get("evidence") or "",
                            affected_endpoint=f"{hip}:{nf.get('port') or ''}".rstrip(":"),
                            detection_tool=parsed["detected_format"],
                            assessment_method=f"Imported {parsed['detected_format']} report",
                            recommended_fix=nf.get("recommended_fix") or "Verify and apply vendor remediation.",
                            finding_category="imported",
                            assessment_run_id=run_id,
                        )

                    if nmap_ports:
                        await self._evaluate_nmap_ports_cve_intel(req.project_id, run_id, hip, nmap_ports)

                    collected_net_findings: List[Dict[str, Any]] = []
                    if (req.run_network_audit or parsed["detected_format"].startswith("nessus")) and t_ports:
                        await ctx.checkpoint()
                        ctx.update(phase="imported_network_audit", tool="flawhawk_network_assessor")
                        net_res = await self.network_assessor.audit_targets(
                            ctx, req.project_id, [hip], ports=t_ports, service_map=psvc, risk_level=req.risk_level
                        )
                        for hr in net_res:
                            for f in hr["findings"]:
                                collected_net_findings.append(f)
                                self.findings.upsert_finding(
                                    project_id=req.project_id,
                                    asset=hip,
                                    ip_address=hip,
                                    port=f.get("port"),
                                    service=f.get("service", ""),
                                    title=f["title"],
                                    description=f["description"],
                                    severity=f["severity"],
                                    confidence=f["confidence"],
                                    cwe=f.get("cwe", ""),
                                    evidence=f["evidence"],
                                    affected_endpoint=f"{hip}:{f.get('port', '')}",
                                    detection_tool="flawhawk_network_assessor",
                                    assessment_method=f.get("method", "Protocol Posture Check"),
                                    recommended_fix=f["recommended_fix"],
                                    finding_category="network",
                                    assessment_run_id=run_id,
                                )
                                await self._evaluate_text_banners_and_intel(
                                    project_id=req.project_id, run_id=run_id, asset=target_ip,
                                    raw_text=f"{f.get('title', '')} {f.get('evidence', '')}",
                                    detection_tool="flawhawk_network_assessor",
                                    affected_endpoint=f"{target_ip}:{f.get('port', '')}",
                                    category="network", ip_address=target_ip,
                                    port=f.get("port"), service=f.get("service", ""),
                                    is_web=False, enable_intel=True,
                                )

                    web_urls: List[str] = []
                    if req.run_web_discovery and t_ports:
                        ctx.update(phase="imported_web_detection")
                        eff_proxy = self.burp.get_active_proxy_url() if self.burp else ""
                        for port_num in t_ports:
                            await ctx.checkpoint()
                            known_svc = psvc.get(port_num, "")
                            probe = await self.web_assessor.probe_port_for_web(hip, port_num, known_service=known_svc, proxy_url=eff_proxy)
                            self.db.upsert_discovered_port(
                                project_id=req.project_id,
                                assessment_run_id=run_id,
                                ip_address=hip,
                                port=port_num,
                                protocol="tcp",
                                state="open",
                                nmap_service=known_svc,
                                web_status=probe.get("web_status", "pending"),
                                web_scheme=probe.get("scheme", ""),
                                web_url=probe.get("url", ""),
                                web_server=probe.get("server", ""),
                                web_title=probe.get("title", ""),
                                web_confidence=probe.get("confidence", "low"),
                                error_detail=probe.get("error", ""),
                            )
                            if probe.get("is_web"):
                                web_urls.append(probe["url"])
                                await self._run_web_sequence(
                                    ctx,
                                    req.project_id,
                                    run_id,
                                    probe["url"],
                                    ip_address=hip,
                                    port=port_num,
                                    run_dir=req.run_dir_discovery,
                                    run_nuclei=req.run_nuclei,
                                    run_katana=req.run_katana,
                                    run_wapiti=req.run_wapiti,
                                    custom_wordlist=req.custom_wordlist,
                                    proxy_url=eff_proxy,
                                    parent_asset_id=ip_asset_id,
                                    risk_level=req.risk_level,
                                    custom_tool_args=req.custom_tool_args,
                                )

                    if req.specific_cve.strip():
                        await self._run_specific_cve_audit(ctx, req.project_id, run_id, web_urls or [hip], req.specific_cve)

                    # Automatic live verification & evidence collection for Nessus-reported vulnerabilities
                    if parsed["detected_format"].startswith("nessus") and imp_f:
                        nessus_cves = sorted({
                            cm.upper()
                            for nf in imp_f
                            for cm in re.findall(r"CVE-\d{4}-\d{4,7}", str(nf.get("cve") or ""), re.IGNORECASE)
                        })
                        cve_nuclei_matches: Dict[str, List[Dict[str, Any]]] = {}
                        if nessus_cves:
                            nuclei_chk = NucleiAdapter(self._get_custom_tool_paths().get("nuclei"))
                            cve_tgts = web_urls or [hip]
                            if nuclei_chk.is_available():
                                for tgt_c in cve_tgts[:4]:
                                    try:
                                        nr_res, nr_fnds = await nuclei_chk.scan_specific_cve(ctx, tgt_c, ",".join(nessus_cves[:25]))
                                        self._record_evidence(
                                            project_id=req.project_id, task_id=ctx.task_id, artifact_type="nuclei_nessus_cve_jsonl",
                                            tool="nuclei", tool_version=nr_res.tool_version, target=tgt_c,
                                            executed_command=nr_res.command_str,
                                            summary=f"Nessus CVEs={len(nessus_cves)}, matches={len(nr_fnds)}, exit={nr_res.exit_code}",
                                            raw_output=(nr_res.stdout or "") + (f"\n--- STDERR ---\n{nr_res.stderr}" if nr_res.stderr else ""),
                                        )
                                        for nf_item in nr_fnds:
                                            cid_k = (nf_item.cve or "").upper()
                                            if cid_k:
                                                cve_nuclei_matches.setdefault(cid_k, []).append({"template_id": nf_item.template_id, "matched_at": nf_item.matched_at})
                                    except Exception:
                                        pass
                            elif REDIS_URL:
                                try:
                                    from app.core.celery_app import celery_web_exec_tool
                                    for tgt_c in cve_tgts[:4]:
                                        rem_nc = await self._dispatch_remote_celery(
                                            ctx, celery_web_exec_tool,
                                            args=("nuclei_cve", tgt_c),
                                            kwargs={"kwargs": {"cve_ids": ",".join(nessus_cves[:25])}},
                                            queue="web", tool_label="nuclei_cve", project_id=req.project_id, run_id=run_id,
                                        )
                                        if rem_nc.get("installed") and not rem_nc.get("cancelled_by_user"):
                                            self._record_evidence(
                                                project_id=req.project_id, task_id=ctx.task_id, artifact_type="nuclei_nessus_cve_jsonl",
                                                tool="nuclei", tool_version=str(rem_nc.get("tool_version", "")), target=tgt_c,
                                                executed_command=str(rem_nc.get("command_str", "")),
                                                summary=f"Nessus CVEs={len(nessus_cves)}, matches={len(rem_nc.get('findings') or [])}",
                                                raw_output=str(rem_nc.get("raw_output", "")),
                                            )
                                            for nf_item in (rem_nc.get("findings") or []):
                                                cid_k = str(nf_item.get("cve") or "").upper()
                                                if cid_k:
                                                    cve_nuclei_matches.setdefault(cid_k, []).append({"template_id": nf_item.get("template_id"), "matched_at": nf_item.get("matched_at")})
                                except Exception:
                                    pass
                        await self._collect_nessus_evidence(
                            ctx, req.project_id, run_id, hip, str(host_rec.get("hostname") or ""),
                            imp_f, parsed["detected_format"], web_urls, collected_net_findings, cve_nuclei_matches,
                        )

                    imp_doms = [str(host_rec["hostname"])] if host_rec.get("hostname") else []
                    dns_ips = [hip] if 53 in t_ports else None
                    await self._run_dns_axfr_checks(
                        ctx, req.project_id, run_id, imp_doms, target_ips=[hip], dns_server_ips=dns_ips, category="network"
                    )

                    self._finish_run(req.project_id, run_id, "completed")
                    return {"host": hip, "ports": t_ports, "web_endpoints": web_urls, "imported_findings": len(imp_f)}
                except Exception:
                    self._finish_run(req.project_id, run_id, "failed")
                    raise

            tid = self.task_engine.submit_task(
                project_id=req.project_id,
                mode="imported_scan_followup",
                target=f"{target_ip} ({len(tcp_ports)} ports)",
                tool=f"import:{parsed['detected_format']} + nuclei + web_assessor",
                operation=f"Imported {parsed['detected_format']} Follow-Up Assessment",
                runner=_runner,
                scan_config=req.model_dump(),
                risk_level=req.risk_level,
                module="network",
            )
            task_ids.append(tid)

        return {"run_id": run_id, "task_ids": task_ids, "parsed_summary": parsed}
