"""
Deep Non-Destructive Network Service & DNS/TLS Misconfiguration Assessment Engine:
Supports 25+ protocol categories across ANY open TCP/UDP port using service identification
and specialized CLI/protocol probes (SSH, SMB, NetBIOS/RPC, LDAP/LDAPS, Kerberos, RDP, WinRM,
FTP/FTPS, NFS, Telnet, VNC, SNMP, TFTP, MySQL, PostgreSQL, MSSQL, MongoDB, Redis,
Elasticsearch, Memcached, SMTP/POP3/IMAP, DNS, MQTT, AMQP, SIP, Docker/K8s APIs).
"""

from __future__ import annotations

import asyncio
from typing import Any, Dict, List, Optional

import dns.resolver
import dns.zone
import dns.query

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
    run_testssl_audit,
)
from app.adapters.nmap_adapter import NmapAdapter, build_service_enum_command
from app.core.rate_limiter import HostRateGovernor
from app.core.scope_engine import ScopeEngine
from app.core.task_engine import TaskContext
from app.services.network_probes import (
    probe_amqp_banner,
    probe_dhcp_exposure,
    probe_dns_recursion,
    probe_ftp_posture,
    probe_ftps_posture,
    probe_http_infra_api,
    probe_ike_ipsec_isakmp,
    probe_kerberos_posture,
    probe_ldap_anonymous_bind,
    probe_memcached_posture,
    probe_mongodb_posture,
    probe_mqtt_anonymous,
    probe_mssql_prelogin,
    probe_mysql_greeting,
    probe_netbios_nbns,
    probe_oracle_tns,
    probe_pop3_imap_posture,
    probe_postgresql_posture,
    probe_rdp_posture,
    probe_redis_posture,
    probe_rsync_anonymous,
    probe_sip_options,
    probe_smb_posture,
    probe_smtp_posture,
    probe_snmp_explicit,
    probe_ssh_algorithms,
    probe_telnet_banner,
    probe_tftp_readiness,
    probe_vnc_rfb,
)


def check_dns_zone_transfer(
    domain: str,
    timeout_sec: float = 4.0,
    *,
    explicit_nameservers: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Read-only authoritative NS discovery & DNS zone transfer (AXFR) check with full evidence output."""
    findings: List[Dict[str, Any]] = []
    ns_hosts: List[str] = list(dict.fromkeys(x.strip().rstrip(".") for x in (explicit_nameservers or []) if x and x.strip()))
    raw_lines: List[str] = [f"=== DNS ZONE TRANSFER (AXFR) CHECK: {domain} ==="]
    try:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = timeout_sec
        ans = resolver.resolve(domain, "NS")
        for r in ans:
            ns_val = str(r.target).rstrip(".")
            if ns_val and ns_val not in ns_hosts:
                ns_hosts.append(ns_val)
        raw_lines.append(f"Nameservers: {', '.join(ns_hosts) or 'none'}")
    except Exception as exc:
        raw_lines.append(f"NS lookup warning for {domain}: {exc}")
        if not ns_hosts:
            return {
                "domain": domain,
                "nameservers": [],
                "ns_results": [],
                "axfr_allowed": False,
                "records": [],
                "findings": [],
                "command_str": f"dig NS {domain} && dig AXFR {domain}",
                "raw_output": "\n".join(raw_lines),
            }

    axfr_allowed = False
    ns_results: List[Dict[str, Any]] = []
    all_records: List[str] = []
    cmds: List[str] = []
    for ns in ns_hosts[:8]:
        cmds.append(f"dig @{ns} {domain} AXFR")
        try:
            z = dns.zone.from_xfr(dns.query.xfr(ns, domain, timeout=timeout_sec, lifetime=timeout_sec))
            names = sorted(z.nodes.keys(), key=lambda n: n.to_text())
            if names:
                axfr_allowed = True
                zone_lines: List[str] = []
                for name in names:
                    node = z.nodes[name]
                    for rdataset in node.rdatasets:
                        for rdata in rdataset:
                            fq = domain if name.to_text() == "@" else f"{name.to_text()}.{domain}"
                            rec_line = f"{fq}\t{rdataset.ttl}\tIN\t{dns.rdatatype.to_text(rdataset.rdtype)}\t{rdata.to_text()}"
                            zone_lines.append(rec_line)
                all_records.extend(zone_lines[:500])
                raw_lines.append(f"[VULNERABLE] AXFR ALLOWED on {ns} ({len(names)} node(s), {len(zone_lines)} record(s)):")
                raw_lines.extend(zone_lines[:500])
                if len(zone_lines) > 500:
                    raw_lines.append(f"... ({len(zone_lines) - 500} more record(s) omitted)")
                ns_results.append({"nameserver": ns, "status": "allowed", "nodes": len(names), "records": len(zone_lines)})
                sample_ev = "\n".join(zone_lines[:30])
                findings.append({
                    "title": f"DNS Zone Transfer (AXFR) Permitted on {ns} ({domain})",
                    "severity": "high",
                    "confidence": "high",
                    "cwe": "CWE-200",
                    "affected_endpoint": f"{domain}@{ns}",
                    "evidence": f"AXFR against nameserver {ns} returned {len(names)} DNS node(s) / {len(zone_lines)} record(s).\nSample records:\n{sample_ev}",
                    "description": f"Authoritative nameserver {ns} allows unauthenticated DNS zone transfers (AXFR) for {domain}, exposing internal and external DNS topology.",
                    "recommended_fix": "Restrict AXFR zone transfers (`allow-transfer` / ACLs) exclusively to authorized secondary nameserver IPs and require TSIG authentication.",
                })
            else:
                raw_lines.append(f"[OK] AXFR returned 0 records on {ns}")
                ns_results.append({"nameserver": ns, "status": "empty", "nodes": 0, "records": 0})
        except Exception as exc:
            raw_lines.append(f"[OK/REFUSED] AXFR denied or unreachable on {ns}: {exc}")
            ns_results.append({"nameserver": ns, "status": "refused_or_error", "error": str(exc)[:160]})

    return {
        "domain": domain,
        "nameservers": ns_hosts,
        "ns_results": ns_results,
        "axfr_allowed": axfr_allowed,
        "records": all_records[:500],
        "findings": findings,
        "command_str": " && ".join(cmds) if cmds else f"dig AXFR {domain}",
        "raw_output": "\n".join(raw_lines),
    }


class NetworkAssessor:
    """Orchestrates protocol-aware, non-destructive service auditing across arbitrary ports."""

    def __init__(self, scope_engine: ScopeEngine, rate_governor: HostRateGovernor) -> None:
        self.scope_engine = scope_engine
        self.rate_governor = rate_governor

    def _service_matches(self, port: int, svc: str, default_ports: tuple[int, ...], keywords: tuple[str, ...]) -> bool:
        return (port in default_ports) or any(k in svc for k in keywords)

    async def audit_targets(
        self,
        ctx: Optional[TaskContext],
        project_id: str,
        targets: List[str],
        *,
        ports: Optional[List[int]] = None,
        service_map: Optional[Dict[int, str]] = None,
        explicit_snmp_communities: Optional[List[str]] = None,
        checks: Optional[List[str]] = None,
        risk_level: str = "medium",
    ) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        active_checks = set(
            checks
            or [
                "ssh", "smb", "netbios", "ldap", "kerberos", "snmp", "ftp", "ftps", "nfs", "rpc",
                "rdp", "winrm", "telnet", "vnc", "databases", "oracle", "messaging", "infra_apis",
                "tls", "dns", "tftp", "dhcp", "vpn",
            ]
        )
        port_list = ports or [
            21, 22, 23, 25, 53, 67, 69, 80, 88, 110, 111, 137, 139, 143, 161, 389,
            443, 445, 500, 636, 873, 990, 1433, 1521, 1883, 2049, 2375, 3306, 3389,
            5060, 5432, 5672, 5900, 5985, 6379, 8080, 8443, 9200, 11211, 27017,
        ]
        svc_hints = {k: (v or "").lower() for k, v in (service_map or {}).items()}
        risk_norm = (risk_level or "medium").lower().strip()

        ssh_audit_bin = _find(["ssh-audit"])
        sslscan_bin = _find(["sslscan"])
        testssl_bin = _find(["testssl.sh", "testssl"])
        smbclient_bin = _find(["smbclient"])
        netexec_bin = _find(["nxc", "netexec"])
        enum4linux_bin = _find(["enum4linux-ng"])
        rpcclient_bin = _find(["rpcclient"])
        ldapsearch_bin = _find(["ldapsearch"])
        showmount_bin = _find(["showmount"])
        rpcinfo_bin = _find(["rpcinfo"])
        snmpwalk_bin = _find(["snmpwalk"])

        from app.config import REDIS_URL

        async def _dispatch_net_probe(tool_name: str, host: str, port: int = 0, **kw: Any) -> Optional[Dict[str, Any]]:
            if not REDIS_URL or ctx is None:
                return None
            try:
                from app.core.celery_app import celery_network_exec_probe

                return await asyncio.to_thread(
                    lambda: celery_network_exec_probe.apply_async(
                        args=(tool_name, host, port),
                        kwargs={"kwargs": kw},
                        queue="network",
                    ).get(timeout=90)
                )
            except Exception:
                return None

        for target in targets:
            if ctx:
                await ctx.checkpoint()
            chk = self.scope_engine.check_target(project_id, target, "network_audit")
            if not chk.allowed:
                if ctx:
                    ctx.log(f"Skipping network audit on {target}: {chk.reason}", level="WARN")
                continue

            host_findings: List[Dict[str, Any]] = []
            checks_run: List[str] = []

            for p in port_list:
                if ctx:
                    await ctx.checkpoint()
                svc = svc_hints.get(p, "")

                # 1. SSH / SFTP
                if "ssh" in active_checks and self._service_matches(p, svc, (22,), ("ssh", "sftp")):
                    async with self.rate_governor.throttle(target, per_host_rps=2.0):
                        ssh_res = await asyncio.to_thread(probe_ssh_algorithms, target, p)
                    if ssh_res.get("is_ssh"):
                        checks_run.append(f"ssh:{p}")
                        weak_all = (ssh_res.get("weak_kex") or []) + (ssh_res.get("weak_ciphers") or []) + (ssh_res.get("weak_macs") or [])
                        if weak_all:
                            host_findings.append({
                                "title": f"SSH Weak Cryptographic Algorithms Offered (Port {p})",
                                "severity": "medium",
                                "confidence": "high",
                                "cwe": "CWE-327",
                                "port": p,
                                "service": "ssh",
                                "evidence": f"Banner: {ssh_res.get('banner')} | Weak KEX/Ciphers/MACs: {', '.join(weak_all)}",
                                "description": "SSH server advertises deprecated key-exchange, CBC cipher, or weak MAC algorithms.",
                                "recommended_fix": "Disable CBC ciphers, SHA-1/MD5 MACs, and weak Diffie-Hellman groups in sshd_config.",
                                "method": "FlawHawk SSH_MSG_KEXINIT Handshake Audit",
                            })
                        if ssh_audit_bin:
                            try:
                                _, sa_f = await run_ssh_audit(ctx, ssh_audit_bin, target, p)
                                host_findings.extend(sa_f)
                            except Exception:
                                pass
                        elif REDIS_URL:
                            rem = await _dispatch_net_probe("ssh_audit", target, p)
                            if rem and rem.get("installed"):
                                host_findings.extend(rem.get("findings") or [])

                # 2. FTP
                if "ftp" in active_checks and self._service_matches(p, svc, (21,), ("ftp",)):
                    async with self.rate_governor.throttle(target, per_host_rps=2.0):
                        ftp_res = await asyncio.to_thread(probe_ftp_posture, target, p)
                    if ftp_res.get("is_ftp"):
                        checks_run.append(f"ftp:{p}")
                        if ftp_res.get("anonymous_allowed"):
                            host_findings.append({
                                "title": f"Anonymous FTP Login Enabled (Port {p})",
                                "severity": "medium",
                                "confidence": "high",
                                "cwe": "CWE-284",
                                "port": p,
                                "service": "ftp",
                                "evidence": ftp_res.get("raw", ""),
                                "description": "FTP server allows unauthenticated anonymous logins.",
                                "recommended_fix": "Disable anonymous FTP access unless strictly required for public distribution.",
                                "method": "FlawHawk FTP Anonymous Configuration Check",
                            })
                        if not ftp_res.get("has_tls"):
                            host_findings.append({
                                "title": f"FTP Service Without AUTH TLS Encryption (Port {p})",
                                "severity": "medium",
                                "confidence": "high",
                                "cwe": "CWE-319",
                                "port": p,
                                "service": "ftp",
                                "evidence": f"FEAT response lacked AUTH TLS: {ftp_res.get('banner', '')}",
                                "description": "FTP service does not advertise FTPS (AUTH TLS) encryption.",
                                "recommended_fix": "Require FTPS (AUTH TLS) or migrate file transfers to SFTP.",
                                "method": "FlawHawk FTP FEAT TLS Inspection",
                            })
                        if ftp_res.get("bounce_possible"):
                            host_findings.append({
                                "title": f"FTP Bounce Attack Vector (Third-Party PORT Accepted, Port {p})",
                                "severity": "high",
                                "confidence": "high",
                                "cwe": "CWE-441",
                                "port": p,
                                "service": "ftp",
                                "evidence": f"PORT 192,0,2,1,4,1 returned: {ftp_res.get('bounce_response', '')}\n{ftp_res.get('raw', '')}",
                                "description": "FTP server accepted a third-party PORT command (RFC 5737 test IP) instead of restricting data connections to the control client IP, enabling potential FTP bounce proxying.",
                                "recommended_fix": "Disable foreign-address PORT/EPRT commands (`port_enable=NO` or strict client-IP validation in FTP server config).",
                                "method": "FlawHawk Non-Destructive FTP Bounce Check (PORT 192.0.2.1)",
                            })

                # 3. LDAP / LDAPS
                if "ldap" in active_checks and self._service_matches(p, svc, (389, 636, 3268, 3269), ("ldap",)):
                    use_tls = p in (636, 3269) or "ldaps" in svc or "ssl" in svc
                    async with self.rate_governor.throttle(target, per_host_rps=2.0):
                        ldap_res = await asyncio.to_thread(probe_ldap_anonymous_bind, target, p, 4.0, use_tls)
                    if ldap_res.get("is_ldap"):
                        checks_run.append(f"ldap:{p}")
                        if ldap_res.get("anonymous_bind_accepted"):
                            host_findings.append({
                                "title": f"LDAP Anonymous Bind Permitted (Port {p})",
                                "severity": "medium",
                                "confidence": "high",
                                "cwe": "CWE-287",
                                "port": p,
                                "service": "ldaps" if use_tls else "ldap",
                                "evidence": f"LDAPv3 anonymous BindRequest returned resultCode=0 (tls={use_tls}, hex={ldap_res.get('raw_hex')}).",
                                "description": "Directory server accepted an unauthenticated LDAP anonymous bind.",
                                "recommended_fix": "Disable anonymous LDAP binds and enforce authenticated LDAPS/StartTLS access.",
                                "method": "FlawHawk LDAPv3 Anonymous Bind Check",
                            })
                        if ldapsearch_bin:
                            try:
                                ls_res = await run_ldapsearch_rootdse(ctx, ldapsearch_bin, target, p, use_tls=use_tls)
                                if ls_res.get("anonymous_rootdse") and ls_res.get("naming_contexts"):
                                    host_findings.append({
                                        "title": f"LDAP RootDSE NamingContexts Exposed (Port {p})",
                                        "severity": "low",
                                        "confidence": "high",
                                        "cwe": "CWE-200",
                                        "port": p,
                                        "service": "ldaps" if use_tls else "ldap",
                                        "evidence": f"ldapsearch exposed contexts: {', '.join(ls_res['naming_contexts'][:5])}",
                                        "description": "Unauthenticated ldapsearch enumerated directory namingContexts.",
                                        "recommended_fix": "Restrict unauthenticated LDAP directory queries.",
                                        "method": "ldapsearch -x -s base",
                                    })
                                if ls_res.get("base_read_allowed"):
                                    host_findings.append({
                                        "title": f"LDAP Anonymous Base Context Read Permitted (Port {p})",
                                        "severity": "medium",
                                        "confidence": "high",
                                        "cwe": "CWE-200",
                                        "port": p,
                                        "service": "ldaps" if use_tls else "ldap",
                                        "evidence": f"Anonymous ldapsearch read base DN '{ls_res.get('base_dn_checked')}' with result=0.",
                                        "description": "Directory server allowed unauthenticated reading of the base namingContext.",
                                        "recommended_fix": "Disable anonymous directory search permissions and enforce authenticated LDAPS binds.",
                                        "method": f"ldapsearch -x -b {ls_res.get('base_dn_checked')} -s base -z 5",
                                    })
                            except Exception:
                                pass
                        elif REDIS_URL:
                            rem_ls = await _dispatch_net_probe("ldapsearch", target, p, use_tls=use_tls)
                            if rem_ls and rem_ls.get("anonymous_rootdse") and rem_ls.get("naming_contexts"):
                                host_findings.append({
                                    "title": f"LDAP RootDSE NamingContexts Exposed (Port {p})",
                                    "severity": "low",
                                    "confidence": "high",
                                    "cwe": "CWE-200",
                                    "port": p,
                                    "service": "ldaps" if use_tls else "ldap",
                                    "evidence": f"worker-network ldapsearch contexts: {', '.join((rem_ls.get('naming_contexts') or [])[:5])}",
                                    "description": "Unauthenticated ldapsearch enumerated directory namingContexts.",
                                    "recommended_fix": "Restrict unauthenticated LDAP directory queries.",
                                    "method": "ldapsearch -x -s base",
                                })
                            if rem_ls and rem_ls.get("base_read_allowed"):
                                host_findings.append({
                                    "title": f"LDAP Anonymous Base Context Read Permitted (Port {p})",
                                    "severity": "medium",
                                    "confidence": "high",
                                    "cwe": "CWE-200",
                                    "port": p,
                                    "service": "ldaps" if use_tls else "ldap",
                                    "evidence": f"worker-network anonymous ldapsearch read base DN '{rem_ls.get('base_dn_checked')}'.",
                                    "description": "Directory server allowed unauthenticated reading of the base namingContext.",
                                    "recommended_fix": "Disable anonymous directory search permissions and enforce authenticated LDAPS binds.",
                                    "method": str(rem_ls.get("command_str") or "ldapsearch -x -s base"),
                                })

                # 4. SMB & smbclient anonymous shares
                if "smb" in active_checks and self._service_matches(p, svc, (445, 139), ("smb", "microsoft-ds", "netbios")):
                    async with self.rate_governor.throttle(target, per_host_rps=2.0):
                        smb_res = await asyncio.to_thread(probe_smb_posture, target, p)
                    if smb_res.get("is_smb"):
                        checks_run.append(f"smb:{p}")
                        if not smb_res.get("signing_required"):
                            host_findings.append({
                                "title": f"SMB Message Signing Not Required (Port {p})",
                                "severity": "medium",
                                "confidence": "high",
                                "cwe": "CWE-311",
                                "port": p,
                                "service": "smb",
                                "evidence": f"SMB Negotiate dialect={smb_res.get('dialect_hex')}, signing_enabled={smb_res.get('signing_enabled')}, signing_required=False",
                                "description": "SMB server does not enforce mandatory packet signing, exposing sessions to relay risks.",
                                "recommended_fix": "Enforce SMB signing ('RequireSecuritySignature = 1' / 'server signing = mandatory').",
                                "method": "FlawHawk SMB Negotiate SecurityMode Check",
                            })
                        if smbclient_bin:
                            try:
                                smbc = await run_smbclient_anon_shares(ctx, smbclient_bin, target, p)
                                if smbc.get("anonymous_listed"):
                                    host_findings.append({
                                        "title": f"SMB Anonymous Share Enumeration Permitted (Port {p})",
                                        "severity": "medium",
                                        "confidence": "high",
                                        "cwe": "CWE-284",
                                        "port": p,
                                        "service": "smb",
                                        "evidence": f"smbclient -N -L shares: {', '.join(smbc['shares'][:10])}",
                                        "description": "SMB service permitted unauthenticated null-session share listing.",
                                        "recommended_fix": "Disable anonymous SMB/IPC share enumeration and RestrictAnonymous.",
                                        "method": "smbclient -N -L",
                                    })
                            except Exception:
                                pass
                        elif REDIS_URL:
                            rem_smb = await _dispatch_net_probe("smbclient", target, p)
                            if rem_smb and rem_smb.get("anonymous_listed"):
                                host_findings.append({
                                    "title": f"SMB Anonymous Share Enumeration Permitted (Port {p})",
                                    "severity": "medium",
                                    "confidence": "high",
                                    "cwe": "CWE-284",
                                    "port": p,
                                    "service": "smb",
                                    "evidence": f"worker-network smbclient shares: {', '.join((rem_smb.get('shares') or [])[:10])}",
                                    "description": "SMB service permitted unauthenticated null-session share listing.",
                                    "recommended_fix": "Disable anonymous SMB/IPC share enumeration and RestrictAnonymous.",
                                    "method": "smbclient -N -L",
                                })
                        nxc_out: Optional[Dict[str, Any]] = None
                        if netexec_bin:
                            try:
                                nxc_out = await run_netexec_smb_audit(ctx, netexec_bin, target, p)
                            except Exception:
                                nxc_out = None
                        elif REDIS_URL:
                            rem_nxc = await _dispatch_net_probe("netexec", target, p)
                            if rem_nxc and rem_nxc.get("installed"):
                                nxc_out = rem_nxc
                        if nxc_out:
                            if nxc_out.get("null_auth_allowed"):
                                host_findings.append({
                                    "title": f"SMB Null Session Authentication Permitted (NetExec, Port {p})",
                                    "severity": "medium",
                                    "confidence": "high",
                                    "cwe": "CWE-287",
                                    "port": p,
                                    "service": "smb",
                                    "evidence": f"nxc smb {target} --port {p} -u '' -p '' --shares succeeded ([+]).",
                                    "description": "NetExec confirmed unauthenticated null-session SMB logon succeeded.",
                                    "recommended_fix": "Disable anonymous/null SMB logons via RestrictAnonymous and Samba map to guest = never.",
                                    "method": f"nxc smb {target} --port {p} -u '' -p '' --shares",
                                })
                            if nxc_out.get("guest_login_allowed"):
                                host_findings.append({
                                    "title": f"SMB Guest User Login Permitted (NetExec, Port {p})",
                                    "severity": "medium",
                                    "confidence": "high",
                                    "cwe": "CWE-287",
                                    "port": p,
                                    "service": "smb",
                                    "evidence": f"nxc smb {target} --port {p} -u 'guest' -p '' --shares succeeded ([+]).",
                                    "description": "NetExec confirmed blank-password Guest SMB authentication succeeded.",
                                    "recommended_fix": "Disable the Guest account and disallow guest SMB access in group policy / Samba config.",
                                    "method": f"nxc smb {target} --port {p} -u 'guest' -p '' --shares",
                                })
                            open_sh = nxc_out.get("open_shares") or []
                            writable = [s for s in open_sh if "WRITE" in str(s.get("permissions", "")).upper()]
                            readable = [s for s in open_sh if "READ" in str(s.get("permissions", "")).upper() and str(s.get("name", "")).upper() != "IPC$"]
                            if writable or readable:
                                sh_desc = ", ".join(f"{s['name']} ({s['permissions']}, {s['source']})" for s in open_sh[:20])
                                host_findings.append({
                                    "title": f"SMB Open Shares Accessible Without Valid Credentials (Port {p})",
                                    "severity": "high" if writable else "medium",
                                    "confidence": "high",
                                    "cwe": "CWE-732",
                                    "port": p,
                                    "service": "smb",
                                    "evidence": f"NetExec open shares: {sh_desc}",
                                    "description": "NetExec identified readable or writable SMB shares accessible via null/guest session.",
                                    "recommended_fix": "Remove anonymous/Everyone/Guest READ and WRITE permissions on SMB shares immediately.",
                                    "method": f"nxc smb {target} --port {p} -u ''/'guest' -p '' --shares",
                                })
                            elif nxc_out.get("anonymous_shares"):
                                host_findings.append({
                                    "title": f"NetExec Confirmed Anonymous SMB Shares (Port {p})",
                                    "severity": "medium",
                                    "confidence": "high",
                                    "cwe": "CWE-284",
                                    "port": p,
                                    "service": "smb",
                                    "evidence": f"nxc smb --shares: {', '.join((nxc_out.get('shares') or [])[:15])}",
                                    "description": "NetExec enumerated SMB shares without valid credentials.",
                                    "recommended_fix": "Restrict guest/null SMB sessions and enforce least-privilege share ACLs.",
                                    "method": f"nxc smb {target} --port {p} -u ''/'guest' -p '' --shares",
                                })
                            if nxc_out.get("smbv1_enabled"):
                                host_findings.append({
                                    "title": f"Legacy SMBv1 Protocol Enabled (NetExec, Port {p})",
                                    "severity": "high",
                                    "confidence": "high",
                                    "cwe": "CWE-327",
                                    "port": p,
                                    "service": "smb",
                                    "evidence": f"nxc smb {target} --port {p} reported SMBv1:True.",
                                    "description": "SMBv1 is deprecated and exposed to known critical vulnerabilities (e.g., MS17-010).",
                                    "recommended_fix": "Disable SMBv1 immediately and enforce SMBv2/SMBv3 with message signing.",
                                    "method": f"nxc smb {target} --port {p}",
                                })
                        if rpcclient_bin:
                            try:
                                rpcc = await run_rpcclient_null_check(ctx, rpcclient_bin, target)
                                if rpcc.get("null_session_allowed"):
                                    host_findings.append({
                                        "title": f"RPC Null Session Permitted (srvinfo, Port {p})",
                                        "severity": "medium",
                                        "confidence": "high",
                                        "cwe": "CWE-287",
                                        "port": p,
                                        "service": "smb/rpc",
                                        "evidence": rpcc.get("srvinfo", ""),
                                        "description": "Unauthenticated rpcclient null session retrieved server metadata.",
                                        "recommended_fix": "Disable anonymous RPC/SAMR access via RestrictAnonymous.",
                                        "method": "rpcclient -U '' -N -c srvinfo",
                                    })
                            except Exception:
                                pass
                        elif REDIS_URL:
                            rem_rpc = await _dispatch_net_probe("rpcclient", target, p)
                            if rem_rpc and rem_rpc.get("null_session_allowed"):
                                host_findings.append({
                                    "title": f"RPC Null Session Permitted (srvinfo, Port {p})",
                                    "severity": "medium",
                                    "confidence": "high",
                                    "cwe": "CWE-287",
                                    "port": p,
                                    "service": "smb/rpc",
                                    "evidence": str(rem_rpc.get("srvinfo", "")),
                                    "description": "Unauthenticated rpcclient null session retrieved server metadata.",
                                    "recommended_fix": "Disable anonymous RPC/SAMR access via RestrictAnonymous.",
                                    "method": "rpcclient -U '' -N -c srvinfo",
                                })
                        e4l: Optional[Dict[str, Any]] = None
                        if enum4linux_bin and risk_norm in ("medium", "high"):
                            try:
                                e4l = await run_enum4linux_ng_safe(ctx, enum4linux_bin, target)
                            except Exception:
                                e4l = None
                        elif REDIS_URL and risk_norm in ("medium", "high"):
                            rem_e4l = await _dispatch_net_probe("enum4linux_ng", target, p)
                            if rem_e4l and rem_e4l.get("installed"):
                                e4l = rem_e4l
                        if e4l and e4l.get("shares"):
                            host_findings.append({
                                "title": f"Enum4linux-ng SMB Metadata Exposure (Port {p})",
                                "severity": "low",
                                "confidence": "medium",
                                "cwe": "CWE-200",
                                "port": p,
                                "service": "smb",
                                "evidence": f"Shares exposed: {', '.join((e4l.get('shares') or [])[:15])}",
                                "description": "Unauthenticated enum4linux-ng enumerated SMB share names or OS details.",
                                "recommended_fix": "Harden Samba/Windows SMB anonymous enumeration policies.",
                                "method": "enum4linux-ng -S -O",
                            })

                # 5. RDP (NLA check)
                if "rdp" in active_checks and self._service_matches(p, svc, (3389,), ("ms-wbt-server", "rdp")):
                    rdp_res = await asyncio.to_thread(probe_rdp_posture, target, p)
                    if rdp_res.get("is_rdp"):
                        checks_run.append(f"rdp:{p}")
                        if not rdp_res.get("nla_enforced"):
                            host_findings.append({
                                "title": f"RDP Network Level Authentication (NLA) Not Enforced (Port {p})",
                                "severity": "medium",
                                "confidence": "high",
                                "cwe": "CWE-287",
                                "port": p,
                                "service": "rdp",
                                "evidence": f"X.224 RDP handshake accepted connection without Hybrid NLA (raw={rdp_res.get('raw_hex')}).",
                                "description": "RDP listener allows pre-authentication sessions without NLA/CredSSP.",
                                "recommended_fix": "Enable 'Require user authentication for remote connections by using Network Level Authentication'.",
                                "method": "FlawHawk X.224 RDP NLA Check",
                            })

                # 6. Telnet / VNC
                if "telnet" in active_checks and self._service_matches(p, svc, (23,), ("telnet",)):
                    t_res = await asyncio.to_thread(probe_telnet_banner, target, p)
                    if t_res.get("is_telnet") or t_res.get("tcp_open") or "telnet" in svc:
                        checks_run.append(f"telnet:{p}")
                        banner_ok = bool(t_res.get("banner_confirmed"))
                        host_findings.append({
                            "title": f"Cleartext Telnet Service Exposed (Port {p})" if banner_ok else f"Open Telnet Port Exposed (Port {p})",
                            "severity": "high",
                            "confidence": "high" if banner_ok else "medium",
                            "cwe": "CWE-319",
                            "port": p,
                            "service": "telnet",
                            "evidence": t_res.get("banner") or f"Telnet TCP port {p} is open on {target} (nmap_service={svc or 'telnet'}).",
                            "description": "Telnet transmits authentication credentials and administrative sessions in cleartext without encryption.",
                            "recommended_fix": "Disable Telnet immediately and migrate administrative access to SSHv2 with key-based authentication.",
                            "method": "FlawHawk Telnet Port & Banner Exposure Check",
                        })

                if "vnc" in active_checks and self._service_matches(p, svc, (5900, 5901, 5902), ("vnc", "rfb")):
                    v_res = await asyncio.to_thread(probe_vnc_rfb, target, p)
                    if v_res.get("is_vnc"):
                        checks_run.append(f"vnc:{p}")
                        if v_res.get("none_auth_allowed"):
                            host_findings.append({
                                "title": f"Unauthenticated VNC Service Exposed (Port {p})",
                                "severity": "critical",
                                "confidence": "high",
                                "cwe": "CWE-306",
                                "port": p,
                                "service": "vnc",
                                "evidence": f"RFB {v_res.get('rfb_version')} advertised security type 1 (None): {v_res.get('security_types')}",
                                "description": "VNC server allows unauthenticated remote framebuffer sessions.",
                                "recommended_fix": "Disable SecurityType=None, require strong VNC/VeNCrypt authentication, and restrict network ACLs.",
                                "method": "FlawHawk RFB Security-Type Handshake",
                            })

                # 7. Databases (Redis / Memcached / MongoDB / MySQL / PostgreSQL / MSSQL / Elasticsearch)
                if "databases" in active_checks:
                    if self._service_matches(p, svc, (6379,), ("redis",)):
                        r_res = await asyncio.to_thread(probe_redis_posture, target, p)
                        if r_res.get("is_redis"):
                            checks_run.append(f"redis:{p}")
                            if r_res.get("unauthenticated"):
                                host_findings.append({
                                    "title": f"Unauthenticated Redis Instance Exposed (Port {p})",
                                    "severity": "critical",
                                    "confidence": "high",
                                    "cwe": "CWE-306",
                                    "port": p,
                                    "service": "redis",
                                    "evidence": r_res.get("evidence", "+PONG"),
                                    "description": "Redis answered PING without authentication (`requirepass` / ACL).",
                                    "recommended_fix": "Bind Redis to localhost/private VLAN, enable ACLs/requirepass, and protect port 6379.",
                                    "method": "FlawHawk Redis PING Authentication Check",
                                })
                    if self._service_matches(p, svc, (11211,), ("memcache",)):
                        m_res = await asyncio.to_thread(probe_memcached_posture, target, p)
                        if m_res.get("is_memcached"):
                            checks_run.append(f"memcached:{p}")
                            host_findings.append({
                                "title": f"Unauthenticated Memcached Instance Exposed (Port {p})",
                                "severity": "high",
                                "confidence": "high",
                                "cwe": "CWE-306",
                                "port": p,
                                "service": "memcached",
                                "evidence": m_res.get("version", "VERSION"),
                                "description": "Memcached exposed version/cache metadata over unauthenticated TCP.",
                                "recommended_fix": "Bind Memcached to 127.0.0.1 and enforce SASL/firewall isolation.",
                                "method": "FlawHawk Memcached Version Check",
                            })
                    if self._service_matches(p, svc, (27017,), ("mongod", "mongodb")):
                        mg_res = await asyncio.to_thread(probe_mongodb_posture, target, p)
                        if mg_res.get("is_mongodb"):
                            checks_run.append(f"mongodb:{p}")
                            if mg_res.get("unauthenticated"):
                                host_findings.append({
                                    "title": f"Unauthenticated MongoDB Service Exposed (Port {p})",
                                    "severity": "critical",
                                    "confidence": "high",
                                    "cwe": "CWE-306",
                                    "port": p,
                                    "service": "mongodb",
                                    "evidence": mg_res.get("evidence", "listDatabases succeeded"),
                                    "description": "MongoDB permitted unauthenticated database metadata enumeration.",
                                    "recommended_fix": "Enable MongoDB authorization (`security.authorization: enabled`) and bind to internal networks.",
                                    "method": "FlawHawk MongoDB Wire Protocol Check",
                                })
                    if self._service_matches(p, svc, (3306,), ("mysql", "mariadb")):
                        my_res = await asyncio.to_thread(probe_mysql_greeting, target, p)
                        if my_res.get("is_mysql"):
                            checks_run.append(f"mysql:{p}")
                            if not my_res.get("ssl_supported"):
                                host_findings.append({
                                    "title": f"MySQL/MariaDB TLS Capability Not Advertised (Port {p})",
                                    "severity": "medium",
                                    "confidence": "medium",
                                    "cwe": "CWE-319",
                                    "port": p,
                                    "service": "mysql",
                                    "evidence": f"MySQL greeting version={my_res.get('version')}, CLIENT_SSL flag absent.",
                                    "description": "MySQL/MariaDB server greeting does not advertise SSL/TLS encryption support.",
                                    "recommended_fix": "Configure require_secure_transport=ON with valid TLS certificates.",
                                    "method": "FlawHawk MySQL Greeting Handshake",
                                })
                    if self._service_matches(p, svc, (5432,), ("postgres",)):
                        pg_res = await asyncio.to_thread(probe_postgresql_posture, target, p)
                        if pg_res.get("is_postgres"):
                            checks_run.append(f"postgres:{p}")
                            if not pg_res.get("ssl_accepted"):
                                host_findings.append({
                                    "title": f"PostgreSQL TLS / SSL Not Enabled (Port {p})",
                                    "severity": "medium",
                                    "confidence": "high",
                                    "cwe": "CWE-319",
                                    "port": p,
                                    "service": "postgresql",
                                    "evidence": "PostgreSQL SSLRequest rejected ('N').",
                                    "description": "PostgreSQL server does not accept encrypted TLS connections.",
                                    "recommended_fix": "Enable ssl = on in postgresql.conf and enforce hostssl rules in pg_hba.conf.",
                                    "method": "FlawHawk PostgreSQL SSLRequest Probe",
                                })
                    if self._service_matches(p, svc, (1433,), ("ms-sql", "mssql")):
                        ms_res = await asyncio.to_thread(probe_mssql_prelogin, target, p)
                        if ms_res.get("is_mssql"):
                            checks_run.append(f"mssql:{p}")
                    if self._service_matches(p, svc, (9200,), ("elasticsearch",)):
                        es = await asyncio.to_thread(probe_http_infra_api, target, p, "elasticsearch")
                        if es.get("responded") and es.get("status_code") == 200 and "cluster_name" in es.get("body", ""):
                            checks_run.append(f"elasticsearch:{p}")
                            host_findings.append({
                                "title": f"Unauthenticated Elasticsearch Cluster API Exposed (Port {p})",
                                "severity": "high",
                                "confidence": "high",
                                "cwe": "CWE-306",
                                "port": p,
                                "service": "elasticsearch",
                                "evidence": es.get("body", ""),
                                "description": "Elasticsearch /_cluster/health returned live cluster state without authentication.",
                                "recommended_fix": "Enable X-Pack / OpenSearch TLS and role-based authentication.",
                                "method": "FlawHawk Elasticsearch API Check",
                            })

                # 8. Messaging (SMTP / POP3 / IMAP / MQTT / AMQP / SIP)
                if "messaging" in active_checks:
                    if self._service_matches(p, svc, (25, 587), ("smtp", "submission")):
                        sm = await asyncio.to_thread(probe_smtp_posture, target, p)
                        if sm.get("is_smtp"):
                            checks_run.append(f"smtp:{p}")
                            if not sm.get("has_starttls"):
                                host_findings.append({
                                    "title": f"SMTP Service Missing STARTTLS Extension (Port {p})",
                                    "severity": "medium",
                                    "confidence": "high",
                                    "cwe": "CWE-319",
                                    "port": p,
                                    "service": "smtp",
                                    "evidence": sm.get("raw", ""),
                                    "description": "SMTP listener did not advertise STARTTLS after EHLO.",
                                    "recommended_fix": "Configure STARTTLS certificates in MTA settings.",
                                    "method": "FlawHawk SMTP EHLO Audit",
                                })
                            if sm.get("vrfy_enabled"):
                                host_findings.append({
                                    "title": f"SMTP VRFY Command Enabled (Port {p})",
                                    "severity": "low",
                                    "confidence": "high",
                                    "cwe": "CWE-200",
                                    "port": p,
                                    "service": "smtp",
                                    "evidence": sm.get("raw", ""),
                                    "description": "SMTP VRFY can disclose valid local mailbox accounts.",
                                    "recommended_fix": "Set disable_vrfy_command = yes in MTA configuration.",
                                    "method": "FlawHawk SMTP VRFY Check",
                                })
                            if sm.get("expn_enabled"):
                                host_findings.append({
                                    "title": f"SMTP EXPN Command Enabled (Port {p})",
                                    "severity": "low",
                                    "confidence": "high",
                                    "cwe": "CWE-200",
                                    "port": p,
                                    "service": "smtp",
                                    "evidence": sm.get("raw", ""),
                                    "description": "SMTP EXPN expands mailing-list memberships to unauthenticated clients.",
                                    "recommended_fix": "Disable EXPN in MTA configuration (`noexpn` / Postfix restrictions).",
                                    "method": "FlawHawk SMTP EXPN Check",
                                })
                    if self._service_matches(p, svc, (110, 143), ("pop3", "imap")):
                        kind = "pop3" if (p == 110 or "pop3" in svc) else "imap"
                        pm = await asyncio.to_thread(probe_pop3_imap_posture, target, p, kind)
                        if pm.get("matched"):
                            checks_run.append(f"{kind}:{p}")
                            if not pm.get("has_starttls"):
                                host_findings.append({
                                    "title": f"{kind.upper()} Service Missing STARTTLS/STLS Encryption (Port {p})",
                                    "severity": "medium",
                                    "confidence": "high",
                                    "cwe": "CWE-319",
                                    "port": p,
                                    "service": kind,
                                    "evidence": pm.get("raw", ""),
                                    "description": f"{kind.upper()} service allows unencrypted capability advertisement without STARTTLS/STLS.",
                                    "recommended_fix": "Require TLS (IMAPS/POP3S or mandatory STARTTLS).",
                                    "method": f"FlawHawk {kind.upper()} CAPA/CAPABILITY Check",
                                })
                    if self._service_matches(p, svc, (1883,), ("mqtt",)):
                        mq = await asyncio.to_thread(probe_mqtt_anonymous, target, p)
                        if mq.get("is_mqtt"):
                            checks_run.append(f"mqtt:{p}")
                            if mq.get("anonymous_allowed"):
                                host_findings.append({
                                    "title": f"MQTT Broker Allows Anonymous Connections (Port {p})",
                                    "severity": "high",
                                    "confidence": "high",
                                    "cwe": "CWE-306",
                                    "port": p,
                                    "service": "mqtt",
                                    "evidence": f"MQTT 3.1.1 CONNECT without credentials received CONNACK returnCode={mq.get('connack_rc')}",
                                    "description": "MQTT IoT message broker accepts unauthenticated anonymous client connections.",
                                    "recommended_fix": "Set allow_anonymous false, enforce TLS 8883, and configure client ACLs.",
                                    "method": "FlawHawk MQTT CONNECT Auth Check",
                                })
                    if self._service_matches(p, svc, (5672,), ("amqp",)):
                        am = await asyncio.to_thread(probe_amqp_banner, target, p)
                        if am.get("is_amqp"):
                            checks_run.append(f"amqp:{p}")
                    if self._service_matches(p, svc, (5060,), ("sip",)):
                        sp = await asyncio.to_thread(probe_sip_options, target, p)
                        if sp.get("is_sip"):
                            checks_run.append(f"sip:{p}")

                # 9. Infrastructure APIs (Docker API / Kubernetes API / WinRM)
                if "infra_apis" in active_checks:
                    if self._service_matches(p, svc, (2375, 2376), ("docker",)):
                        dk = await asyncio.to_thread(probe_http_infra_api, target, p, "docker")
                        if dk.get("responded") and dk.get("status_code") == 200 and "ApiVersion" in dk.get("body", ""):
                            checks_run.append(f"docker_api:{p}")
                            host_findings.append({
                                "title": f"Unauthenticated Docker Engine API Exposed (Port {p})",
                                "severity": "critical",
                                "confidence": "high",
                                "cwe": "CWE-306",
                                "port": p,
                                "service": "docker",
                                "evidence": dk.get("body", ""),
                                "description": "Docker daemon REST API is reachable without mutual TLS authentication.",
                                "recommended_fix": "Disable plaintext TCP socket 2375 and require mTLS (--tlsverify).",
                                "method": "FlawHawk Docker API /version Probe",
                            })
                    if self._service_matches(p, svc, (6443, 10250), ("kubernetes", "kubelet")):
                        kb = await asyncio.to_thread(probe_http_infra_api, target, p, "kubernetes")
                        if kb.get("responded") and kb.get("status_code") == 200 and "gitVersion" in kb.get("body", ""):
                            checks_run.append(f"k8s_api:{p}")
                            host_findings.append({
                                "title": f"Kubernetes API Version Metadata Unauthenticated (Port {p})",
                                "severity": "low",
                                "confidence": "high",
                                "cwe": "CWE-200",
                                "port": p,
                                "service": "kubernetes",
                                "evidence": kb.get("body", ""),
                                "description": "Kubernetes control-plane endpoint discloses version JSON unauthenticated.",
                                "recommended_fix": "Disable anonymous-auth on API server and restrict kube-apiserver firewall ACLs.",
                                "method": "FlawHawk Kubernetes /version Probe",
                            })
                    if self._service_matches(p, svc, (5985,), ("wsman", "winrm")):
                        wr = await asyncio.to_thread(probe_http_infra_api, target, p, "winrm")
                        if wr.get("responded"):
                            checks_run.append(f"winrm:{p}")
                            host_findings.append({
                                "title": f"Plaintext HTTP WinRM Endpoint Listening (Port {p})",
                                "severity": "medium",
                                "confidence": "high",
                                "cwe": "CWE-319",
                                "port": p,
                                "service": "winrm",
                                "evidence": f"WinRM HTTP listener on port {p} responded HTTP {wr.get('status_code')}.",
                                "description": "WinRM HTTP listener (5985) exposed; HTTPS WinRM (5986) is strongly preferred.",
                                "recommended_fix": "Disable WinRM HTTP listener 5985 and enforce HTTPS WinRM 5986 with Kerberos.",
                                "method": "FlawHawk WinRM HTTP Check",
                            })

                # 10. TLS External Scanner Checks (sslscan / testssl.sh)
                if "tls" in active_checks and (p in (443, 636, 993, 995, 4443, 8443, 9443) or "https" in svc or "ssl" in svc):
                    if sslscan_bin:
                        try:
                            _, ss_f = await run_sslscan_audit(ctx, sslscan_bin, target, p)
                            host_findings.extend(ss_f)
                            checks_run.append(f"sslscan:{p}")
                        except Exception:
                            pass
                    elif testssl_bin:
                        try:
                            _, ts_f = await run_testssl_audit(ctx, testssl_bin, target, p)
                            host_findings.extend(ts_f)
                            checks_run.append(f"testssl:{p}")
                        except Exception:
                            pass
                    elif REDIS_URL:
                        rem_ssl = await _dispatch_net_probe("sslscan", target, p)
                        if rem_ssl and rem_ssl.get("installed"):
                            host_findings.extend(rem_ssl.get("findings") or [])
                            checks_run.append(f"sslscan:{p}")

            # 11. NFS / RPC enumeration (showmount / rpcinfo / Nmap NSE)
            if "rpc" in active_checks and any(p in port_list for p in (111, 135, 2049)):
                if rpcinfo_bin:
                    try:
                        ri = await run_rpcinfo_probe(ctx, rpcinfo_bin, target)
                        if ri.get("services"):
                            checks_run.append("rpcinfo:111")
                    except Exception:
                        pass
                elif REDIS_URL:
                    rem_ri = await _dispatch_net_probe("rpcinfo", target, 111)
                    if rem_ri and rem_ri.get("services"):
                        checks_run.append("rpcinfo:111")

            if "nfs" in active_checks and any(p in port_list for p in (111, 2049)):
                sm_ex = None
                if showmount_bin:
                    try:
                        sm_ex = await run_showmount_exports(ctx, showmount_bin, target)
                    except Exception:
                        pass
                elif REDIS_URL:
                    sm_ex = await _dispatch_net_probe("showmount", target, 2049)
                if sm_ex and sm_ex.get("exports"):
                    checks_run.append("showmount:2049")
                    host_findings.append({
                        "title": "NFS Exports Exposed (showmount -e)",
                        "severity": "medium",
                        "confidence": "high",
                        "cwe": "CWE-284",
                        "port": 2049,
                        "service": "nfs",
                        "evidence": "\n".join(sm_ex["exports"][:10]),
                        "description": "NFS mountd advertised exported filesystem shares.",
                        "recommended_fix": "Restrict /etc/exports to trusted IP ranges with root_squash.",
                        "method": "showmount -e",
                    })

            # 12. Explicit SNMP (user-supplied community string ONLY)
            if "snmp" in active_checks and explicit_snmp_communities:
                for comm in explicit_snmp_communities[:5]:
                    sres = await asyncio.to_thread(probe_snmp_explicit, target, 161, comm)
                    if sres.get("responded"):
                        host_findings.append({
                            "title": "SNMP Read-Only Community String Responded (Port 161)",
                            "severity": "medium",
                            "confidence": "high",
                            "cwe": "CWE-287",
                            "port": 161,
                            "service": "snmp",
                            "evidence": f"SNMPv2c sysDescr.0 GetRequest returned {sres.get('response_bytes')} bytes.",
                            "description": "SNMPv2c unencrypted community authentication responded to supplied string.",
                            "recommended_fix": "Upgrade to SNMPv3 with authPriv and restrict management ACLs.",
                            "method": "FlawHawk Explicit SNMPv2c Configuration Check",
                        })
                    elif snmpwalk_bin:
                        try:
                            sw = await run_snmpwalk_explicit(ctx, snmpwalk_bin, target, 161, comm)
                            if sw.get("responded"):
                                host_findings.append({
                                    "title": "SNMP MIB Responded via snmpwalk (Port 161)",
                                    "severity": "medium",
                                    "confidence": "high",
                                    "cwe": "CWE-287",
                                    "port": 161,
                                    "service": "snmp",
                                    "evidence": sw["execution"].stdout[:400],
                                    "description": "SNMP MIB information was readable using supplied community string.",
                                    "recommended_fix": "Upgrade to SNMPv3 with authPriv and restrict ACLs.",
                                    "method": sw["execution"].command_str,
                                })
                        except Exception:
                            pass

            # 13. Extended v2.0 protocol coverage across LOW / MEDIUM / HIGH (FTPS, DNS recursion, NetBIOS, Kerberos, Oracle, TFTP, VPN/IKE, DHCP)
            for p in port_list:
                svc = svc_hints.get(p, "")
                if "ftps" in active_checks and self._service_matches(p, svc, (990,), ("ftps",)):
                    ftps = await asyncio.to_thread(probe_ftps_posture, target, p)
                    if ftps.get("is_ftps"):
                        checks_run.append(f"ftps:{p}")
                        if ftps.get("tls_version") in ("TLSv1", "TLSv1.1", "SSLv3"):
                            host_findings.append({
                                "title": f"FTPS Deprecated TLS Version ({ftps.get('tls_version')}) (Port {p})",
                                "severity": "medium",
                                "confidence": "high",
                                "cwe": "CWE-326",
                                "port": p,
                                "service": "ftps",
                                "evidence": str(ftps),
                                "description": "Implicit FTPS service accepts deprecated SSL/TLS protocol versions.",
                                "recommended_fix": "Disable TLS 1.0/1.1 on the FTPS listener.",
                                "method": "FlawHawk FTPS Handshake Audit",
                            })
                if "dns" in active_checks and self._service_matches(p, svc, (53,), ("domain", "dns")):
                    dns_rec = await asyncio.to_thread(probe_dns_recursion, target, p)
                    if dns_rec.get("is_dns"):
                        checks_run.append(f"dns:{p}")
                        if dns_rec.get("recursion_available"):
                            host_findings.append({
                                "title": f"Open DNS Recursion Enabled (Port {p})",
                                "severity": "medium",
                                "confidence": "high",
                                "cwe": "CWE-284",
                                "port": p,
                                "service": "dns",
                                "evidence": f"DNS RD=1 query to {target}:{p} returned RA=1 (rcode=0).",
                                "description": "Nameserver permits recursive DNS resolution from untrusted hosts.",
                                "recommended_fix": "Restrict DNS recursion strictly to internal authorized resolvers.",
                                "method": "FlawHawk DNS Recursion Check",
                            })
                if "netbios" in active_checks and self._service_matches(p, svc, (137,), ("netbios", "nbns")):
                    nb = await asyncio.to_thread(probe_netbios_nbns, target, p)
                    if nb.get("is_nbns"):
                        checks_run.append(f"netbios:{p}")
                        host_findings.append({
                            "title": f"NetBIOS Name Service (NBNS) Responding (UDP/{p})",
                            "severity": "low",
                            "confidence": "high",
                            "cwe": "CWE-200",
                            "port": p,
                            "service": "netbios",
                            "evidence": f"NBSTAT response ({nb.get('response_bytes')} bytes) from {target}:{p}.",
                            "description": "Legacy NetBIOS Name Service responds to node status queries.",
                            "recommended_fix": "Disable NetBIOS over TCP/IP unless strictly required by legacy Windows systems.",
                            "method": "FlawHawk NBSTAT UDP Probe",
                        })
                if "kerberos" in active_checks and self._service_matches(p, svc, (88,), ("kerberos", "kpasswd")):
                    krb = await asyncio.to_thread(probe_kerberos_posture, target, p)
                    if krb.get("is_kerberos_open"):
                        checks_run.append(f"kerberos:{p}")
                if "oracle" in active_checks and self._service_matches(p, svc, (1521,), ("oracle", "tns")):
                    ora = await asyncio.to_thread(probe_oracle_tns, target, p)
                    if ora.get("is_oracle_tns"):
                        checks_run.append(f"oracle:{p}")
                        host_findings.append({
                            "title": f"Oracle TNS Listener Exposed (Port {p})",
                            "severity": "medium",
                            "confidence": "high",
                            "cwe": "CWE-284",
                            "port": p,
                            "service": "oracle-tns",
                            "evidence": f"Oracle TNS listener responded ({ora})",
                            "description": "Oracle Database TNS listener is network reachable; restrict via ACL (`VALIDNODE_CHECKING`).",
                            "recommended_fix": "Restrict TNS listener IP access via `TCP.VALIDNODE_CHECKING` and encrypt connections with TCPS.",
                            "method": "FlawHawk Oracle TNS Probe",
                        })
                if "tftp" in active_checks and self._service_matches(p, svc, (69,), ("tftp",)):
                    tftp = await asyncio.to_thread(probe_tftp_readiness, target, p)
                    if tftp.get("is_tftp"):
                        checks_run.append(f"tftp:{p}")
                        host_findings.append({
                            "title": f"Unauthenticated TFTP Service Exposed (UDP/{p})",
                            "severity": "medium",
                            "confidence": "high",
                            "cwe": "CWE-306",
                            "port": p,
                            "service": "tftp",
                            "evidence": f"TFTP server responded to probe RRQ on {target}:{p}: {tftp.get('error_msg')}",
                            "description": "TFTP lacks built-in authentication or encryption.",
                            "recommended_fix": "Disable TFTP or replace with SFTP/HTTPS for provisioning.",
                            "method": "FlawHawk TFTP UDP Probe",
                        })
                if "vpn" in active_checks and self._service_matches(p, svc, (500, 4500), ("isakmp", "ike", "ipsec", "openvpn", "wireguard")):
                    ike = await asyncio.to_thread(probe_ike_ipsec_isakmp, target, p)
                    if ike.get("is_ike_vpn"):
                        checks_run.append(f"vpn:{p}")
                if "dhcp" in active_checks and self._service_matches(p, svc, (67,), ("dhcp", "bootp")):
                    dhcp = await asyncio.to_thread(probe_dhcp_exposure, target, p)
                    if dhcp.get("responded"):
                        checks_run.append(f"dhcp:{p}")
                if self._service_matches(p, svc, (873,), ("rsync",)):
                    rs = await asyncio.to_thread(probe_rsync_anonymous, target, p)
                    if rs.get("is_rsync"):
                        checks_run.append(f"rsync:{p}")
                        if rs.get("anonymous_listed"):
                            host_findings.append({
                                "title": f"Anonymous Rsync Module Listing Permitted (Port {p})",
                                "severity": "medium",
                                "confidence": "high",
                                "cwe": "CWE-284",
                                "port": p,
                                "service": "rsync",
                                "evidence": f"Modules exposed: {', '.join(rs.get('modules') or [])}\n{rs.get('raw', '')[:400]}",
                                "description": "Rsync daemon allows unauthenticated listing of exposed backup/file modules.",
                                "recommended_fix": "Set `list = no`, require `auth users` / `secrets file`, and restrict `hosts allow` in rsyncd.conf.",
                                "method": "FlawHawk Rsync Anonymous Module Check",
                            })

            # 14. Non-destructive Nmap NSE vuln/safe follow-up (always excludes brute/dos/exploit)
            nmap = NmapAdapter()
            if nmap.is_available() and port_list:
                nse_ports = sorted({int(p) for p in port_list if 1 <= int(p) <= 65535})[:40]
                if nse_ports:
                    try:
                        from app.adapters.nmap_adapter import analyze_http_enum_output
                        args = build_service_enum_command(
                            nmap.binary,  # type: ignore[arg-type]
                            target,
                            nse_ports,
                            risk_level=risk_norm,
                        )
                        _, hosts = await nmap.run_scan(ctx, args, timeout_sec=240.0)
                        for h in hosts:
                            for pr in h.ports:
                                for sc in pr.scripts:
                                    sid = sc.get("id", "")
                                    out_s = (sc.get("output") or "").strip()
                                    if not out_s:
                                        continue
                                    if sid == "http-enum":
                                        fp_chk = analyze_http_enum_output(out_s)
                                        if fp_chk["count"] > 0:
                                            host_findings.append({
                                                "title": (
                                                    f"Nmap http-enum Returned {fp_chk['count']} Paths (Likely False Positive) — Port {pr.port}"
                                                    if fp_chk["likely_false_positive"]
                                                    else f"Nmap http-enum Discovered Paths ({fp_chk['count']}) — Port {pr.port}"
                                                ),
                                                "severity": "informational",
                                                "confidence": fp_chk["confidence"],
                                                "cwe": "CWE-200",
                                                "port": pr.port,
                                                "service": pr.service_name or "http",
                                                "evidence": out_s[:800],
                                                "description": (
                                                    fp_chk["reason"]
                                                    if fp_chk["likely_false_positive"]
                                                    else "Nmap http-enum reported potential web paths; confirm manually."
                                                ),
                                                "recommended_fix": (
                                                    "Verify against a known nonexistent URL (soft-404 baseline) and cross-check with PathPlunderer before treating paths as valid exposures."
                                                ),
                                                "method": "nmap --script http-enum (FP-checked)",
                                            })
                                    elif sid == "nfs-showmount":
                                        host_findings.append({
                                            "title": f"NFS Exports Advertised (Port {pr.port})",
                                            "severity": "medium",
                                            "confidence": "high",
                                            "cwe": "CWE-284",
                                            "port": pr.port,
                                            "service": "nfs",
                                            "evidence": out_s[:600],
                                            "description": "NFS server lists exported filesystems via rpc.mountd.",
                                            "recommended_fix": "Restrict /etc/exports to explicit host IPs with root_squash enabled.",
                                            "method": "nmap --script nfs-showmount",
                                        })
                                    elif "vulnerable" in out_s.lower() and "not vulnerable" not in out_s.lower():
                                        likely_only = "likely vulnerable" in out_s.lower()
                                        host_findings.append({
                                            "title": f"Nmap NSE Potential Vulnerability: {sid} (Port {pr.port})",
                                            "severity": "medium" if likely_only else "high",
                                            "confidence": "low" if likely_only else "medium",
                                            "cwe": "",
                                            "port": pr.port,
                                            "service": pr.service_name or "",
                                            "evidence": out_s[:800],
                                            "description": f"Nmap NSE script '{sid}' reported a potential vulnerability indicator (safe vuln mode, brute/dos/exploit excluded).",
                                            "recommended_fix": "Review the affected service version and confirm the finding manually before remediating or upgrading.",
                                            "method": f"nmap --script {sid}",
                                        })
                    except Exception:
                        pass

            results.append({"target": target, "risk_level": risk_norm, "checks_run": sorted(set(checks_run)), "findings": host_findings})
        return results
