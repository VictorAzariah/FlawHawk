"""
Structured External Tool Adapters for Section 2D Web, TLS, DNS, Recon, and Network Utilities:
- httpx (ProjectDiscovery), WhatWeb, Nikto, testssl.sh, sslscan, ssh-audit
- dnsx, Subfinder, Amass
- smbclient, rpcclient, enum4linux-ng, ldapsearch, snmpwalk, showmount, rpcinfo
Every command is array-built, scope-gated, rate/timeout-controlled, and non-destructive.
"""

from __future__ import annotations

import json
import platform
import re
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.adapters.base import ExecutionResult, probe_version, run_managed_subprocess
from app.config import find_executable, venv_script_candidates
from app.core.task_engine import TaskContext


def _find(names: List[str], custom_path: Optional[str] = None) -> Optional[str]:
    extras = [Path(custom_path)] if custom_path else []
    extras.extend(venv_script_candidates(names))
    for n in names:
        extras.extend([
            Path.home() / "go" / "bin" / (f"{n}.exe" if platform.system() == "Windows" else n),
            Path(f"/usr/bin/{n}"),
            Path(f"/usr/sbin/{n}"),
            Path(f"/usr/local/bin/{n}"),
        ])
    return find_executable(names, extras, prefer_extras=True)


# --- HTTPX / WHATWEB / NIKTO ---

def parse_httpx_jsonl(raw_output: str) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    for line in raw_output.splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        records.append({
            "url": str(obj.get("url") or obj.get("input") or ""),
            "status_code": obj.get("status_code") or obj.get("status-code"),
            "title": str(obj.get("title") or ""),
            "webserver": str(obj.get("webserver") or ""),
            "technologies": list(obj.get("tech") or []),
            "content_type": str(obj.get("content_type") or obj.get("content-type") or ""),
            "tls": obj.get("tls") or {},
        })
    return records


async def run_httpx_probe(
    ctx: Optional[TaskContext],
    httpx_bin: str,
    target_url: str,
    *,
    proxy_url: str = "",
) -> tuple[ExecutionResult, List[Dict[str, Any]]]:
    args = [httpx_bin, "-u", target_url, "-td", "-title", "-status-code", "-tls-grab", "-json", "-silent", "-nc"]
    if proxy_url:
        args.extend(["-http-proxy", proxy_url])
    ver = (await probe_version(httpx_bin, ["-version"])) or "unknown"
    with tempfile.TemporaryDirectory(prefix="flawhawk_httpx_") as tmpdir:
        res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=60.0, tool_version=ver)
    return res, parse_httpx_jsonl(res.stdout)


def parse_whatweb_json(raw_output: str) -> List[str]:
    techs: List[str] = []
    for line in raw_output.splitlines():
        line = line.strip()
        if not line or not (line.startswith("{") or line.startswith("[")):
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        entries = data if isinstance(data, list) else [data]
        for entry in entries:
            plugins = entry.get("plugins") if isinstance(entry, dict) else {}
            if isinstance(plugins, dict):
                for p_name, meta in plugins.items():
                    if p_name in ("Title", "IP", "Country", "HTTPServer", "HTML5", "Script"):
                        continue
                    vers = meta.get("version") if isinstance(meta, dict) else []
                    v_str = f" {vers[0]}" if isinstance(vers, list) and vers else ""
                    techs.append(f"{p_name}{v_str}".strip())
    return sorted(set(techs))


async def run_whatweb_fingerprint(
    ctx: Optional[TaskContext],
    whatweb_bin: str,
    target_url: str,
) -> tuple[ExecutionResult, List[str]]:
    ver = (await probe_version(whatweb_bin, ["--version"])) or "unknown"
    with tempfile.TemporaryDirectory(prefix="flawhawk_whatweb_") as tmpdir:
        out_json = Path(tmpdir) / "whatweb.json"
        args = [whatweb_bin, "-a", "1", "--color=never", f"--log-json={out_json}", target_url]
        res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=None, tool_version=ver)
        raw = out_json.read_text(encoding="utf-8", errors="ignore") if out_json.is_file() else res.stdout
    return res, parse_whatweb_json(raw)


_NIKTO_STDOUT_RE = re.compile(r"^\+\s+\[([^\]]+)\]\s+(\S*?):\s+(.+)$")


def _nikto_finding_dict(item_id: str, url: str, msg: str, method: str, target_url: str) -> Optional[Dict[str, Any]]:
    clean_id = str(item_id or "misconfig").strip()
    clean_msg = str(msg or "").strip()
    if not clean_msg or clean_id.upper() == "FAIL" or "cannot resolve hostname" in clean_msg.lower():
        return None
    low_m = clean_msg.lower()
    sev = "medium" if any(k in low_m for k in ("rfc-1918", "private ip", "internal ip", "cve-", "directory indexing", "password", "backup", "sql", "rce")) else "low"
    rel = str(url or "/")
    ep = rel if rel.startswith("http") else f"{target_url.rstrip('/')}/{rel.lstrip('/')}"
    return {
        "title": f"Nikto Web Finding ({clean_id})",
        "severity": sev,
        "confidence": "medium",
        "cwe": "CWE-200" if any(k in low_m for k in ("ip", "disclos", "banner", "directory indexing")) else "CWE-16",
        "evidence": f"{method or 'GET'} {rel} — {clean_msg[:400]}",
        "affected_endpoint": ep,
        "description": clean_msg,
        "recommended_fix": "Review server configuration or remove unnecessary exposed resource.",
        "detection_tool": "nikto",
    }


def parse_nikto_stdout(raw_stdout: str, target_url: str) -> List[Dict[str, Any]]:
    """Fallback parser for Nikto stdout `+ [ID] /path: msg` lines when JSON output is incomplete/aborted."""
    findings: List[Dict[str, Any]] = []
    seen: set[str] = set()
    for line in (raw_stdout or "").splitlines():
        m = _NIKTO_STDOUT_RE.match(line.strip())
        if not m:
            continue
        item_id, rel_path, msg = m.group(1), m.group(2), m.group(3)
        f = _nikto_finding_dict(item_id, rel_path or "/", msg, "GET", target_url)
        if f and f["evidence"] not in seen:
            seen.add(f["evidence"])
            findings.append(f)
    return findings


def parse_nikto_json(raw_text: str, target_url: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    if not raw_text.strip():
        return findings
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError:
        return findings
    hosts = data if isinstance(data, list) else [data]
    seen: set[str] = set()
    for h in hosts:
        if not isinstance(h, dict):
            continue
        vulns = h.get("vulnerabilities") or []
        for v in vulns[:50]:
            if not isinstance(v, dict):
                continue
            f = _nikto_finding_dict(str(v.get("id", "misconfig")), str(v.get("url") or "/"), str(v.get("msg") or ""), str(v.get("method", "GET")), target_url)
            if f and f["evidence"] not in seen:
                seen.add(f["evidence"])
                findings.append(f)
    return findings


async def run_nikto_safe(
    ctx: Optional[TaskContext],
    nikto_bin: str,
    target_url: str,
    *,
    risk_level: str = "medium",
    timeout_sec: Optional[float] = 900.0,
) -> tuple[ExecutionResult, List[Dict[str, Any]]]:
    ver = (await probe_version(nikto_bin, ["-Version"])) or "unknown"
    r_lvl = (risk_level or "medium").lower().strip()
    eff_timeout = 900.0 if timeout_sec is None or timeout_sec <= 0 else min(float(timeout_sec), 900.0)
    with tempfile.TemporaryDirectory(prefix="flawhawk_nikto_") as tmpdir:
        out_path = Path(tmpdir) / "nikto.json"
        if r_lvl == "low":
            args = [nikto_bin, "-h", target_url, "-Tuning", "12", "-Pause", "1", "-maxtime", "90s", "-Format", "json", "-o", str(out_path)]
        else:
            # Standard comprehensive Nikto tuning excluding category 6 (Denial of Service); 15-minute cap
            args = [nikto_bin, "-h", target_url, "-Tuning", "12345789abc", "-maxtime", "900s", "-Format", "json", "-o", str(out_path)]
        res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=eff_timeout, tool_version=ver)
        raw = out_path.read_text(encoding="utf-8", errors="ignore") if out_path.is_file() else ""
        findings = parse_nikto_json(raw, target_url)
        seen = {f["evidence"] for f in findings}
        for sf in parse_nikto_stdout(res.stdout, target_url):
            if sf["evidence"] not in seen:
                seen.add(sf["evidence"])
                findings.append(sf)
        return res, findings


# --- TLS & SSH AUDIT TOOLS ---

def parse_sslscan_xml(xml_text: str, host: str, port: int) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    if not xml_text or "<document" not in xml_text:
        return findings
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return findings

    deprecated_protos: List[str] = []
    weak_ciphers: List[str] = []
    for proto_el in root.findall(".//protocol"):
        if proto_el.attrib.get("enabled") == "1":
            pname = f"{proto_el.attrib.get('type', '')} {proto_el.attrib.get('version', '')}".strip()
            if any(bad in pname.lower() for bad in ("ssl", "1.0", "1.1")):
                deprecated_protos.append(pname)
    for c_el in root.findall(".//cipher"):
        cipher_name = c_el.attrib.get("cipher", "")
        strength = c_el.attrib.get("strength", "")
        if strength in ("weak", "insecure") or any(x in cipher_name.upper() for x in ("RC4", "DES", "EXPORT", "NULL")):
            weak_ciphers.append(f"{cipher_name} ({c_el.attrib.get('sslversion', '')})")

    if deprecated_protos:
        findings.append({
            "title": f"Deprecated TLS/SSL Protocols Enabled (Port {port})",
            "severity": "medium",
            "confidence": "high",
            "cwe": "CWE-326",
            "port": port,
            "service": "tls",
            "evidence": f"sslscan confirmed deprecated protocols enabled: {', '.join(sorted(set(deprecated_protos)))}",
            "description": "Legacy SSLv2/SSLv3/TLS 1.0/TLS 1.1 protocols remain accepted by the listener.",
            "recommended_fix": "Disable SSLv3, TLS 1.0, and TLS 1.1 and enforce TLS 1.2 / TLS 1.3.",
            "method": "sslscan --xml",
        })
    if weak_ciphers:
        findings.append({
            "title": f"Weak TLS Cipher Suites Accepted (Port {port})",
            "severity": "medium",
            "confidence": "high",
            "cwe": "CWE-327",
            "port": port,
            "service": "tls",
            "evidence": f"sslscan weak ciphers: {', '.join(weak_ciphers[:8])}",
            "description": "Server negotiated weak/deprecated TLS cipher suites.",
            "recommended_fix": "Restrict cipher suites to AEAD TLS 1.2/1.3 suites (AES-GCM / ChaCha20-Poly1305).",
            "method": "sslscan --xml",
        })
    return findings


async def run_sslscan_audit(ctx: Optional[TaskContext], sslscan_bin: str, host: str, port: int) -> tuple[ExecutionResult, List[Dict[str, Any]]]:
    ver = (await probe_version(sslscan_bin, ["--version"])) or "unknown"
    with tempfile.TemporaryDirectory(prefix="flawhawk_sslscan_") as tmpdir:
        xml_path = Path(tmpdir) / "sslscan.xml"
        args = [sslscan_bin, "--no-colour", f"--xml={xml_path}", f"{host}:{port}"]
        res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=60.0, tool_version=ver)
        xml_txt = xml_path.read_text(encoding="utf-8", errors="ignore") if xml_path.is_file() else ""
        return res, parse_sslscan_xml(xml_txt, host, port)


def parse_testssl_json(raw_json: str, port: int) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    if not raw_json.strip():
        return findings
    try:
        entries = json.loads(raw_json)
    except json.JSONDecodeError:
        return findings
    if not isinstance(entries, list):
        return findings
    for item in entries:
        if not isinstance(item, dict):
            continue
        sev_raw = str(item.get("severity") or "").upper()
        if sev_raw not in ("CRITICAL", "HIGH", "MEDIUM"):
            continue
        findings.append({
            "title": f"TLS Weakness ({item.get('id', 'testssl')}, Port {port})",
            "severity": sev_raw.lower(),
            "confidence": "high",
            "cwe": str(item.get("cwe") or "CWE-326"),
            "cve": str(item.get("cve") or ""),
            "port": port,
            "service": "tls",
            "evidence": f"testssl.sh {item.get('id')}: {item.get('finding', '')}",
            "description": f"testssl.sh reported {sev_raw} TLS finding ({item.get('id')}): {item.get('finding', '')}",
            "recommended_fix": "Update TLS listener policy to TLS 1.2/1.3 AEAD ciphers and remediate certificate warnings.",
            "method": "testssl.sh --jsonfile",
        })
    return findings[:15]


async def run_testssl_audit(ctx: Optional[TaskContext], testssl_bin: str, host: str, port: int) -> tuple[ExecutionResult, List[Dict[str, Any]]]:
    ver = (await probe_version(testssl_bin, ["--version"])) or "unknown"
    with tempfile.TemporaryDirectory(prefix="flawhawk_testssl_") as tmpdir:
        out_file = Path(tmpdir) / "testssl.json"
        args = [testssl_bin, "--quiet", "--fast", "--jsonfile", str(out_file), f"{host}:{port}"]
        res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=None, tool_version=ver)
        raw = out_file.read_text(encoding="utf-8", errors="ignore") if out_file.is_file() else ""
        return res, parse_testssl_json(raw, port)


def parse_ssh_audit_json(raw_json: str, port: int) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    if not raw_json.strip():
        return findings
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError:
        return findings

    weak_items: List[str] = []
    for section in ("kex", "key", "enc", "mac"):
        for item in data.get(section) or []:
            if not isinstance(item, dict):
                continue
            notes = item.get("notes") or {}
            if isinstance(notes, dict) and (notes.get("fail") or notes.get("warn")):
                weak_items.append(f"{section}:{item.get('algorithm', '')}")
    cves = [c.get("name", "") for c in (data.get("cves") or []) if isinstance(c, dict) and c.get("name")]

    if weak_items or cves:
        ev = []
        if weak_items:
            ev.append(f"Weak/warn algorithms: {', '.join(weak_items[:10])}")
        if cves:
            ev.append(f"Version-matched CVEs: {', '.join(cves[:6])}")
        findings.append({
            "title": f"ssh-audit Weak Cryptographic Posture / CVEs (Port {port})",
            "severity": "high" if any(isinstance(c, dict) and float(c.get("cvssv2", 0) or 0) >= 7.0 for c in (data.get("cves") or [])) else "medium",
            "confidence": "high",
            "cwe": "CWE-327",
            "cve": ", ".join(cves[:3]),
            "port": port,
            "service": "ssh",
            "evidence": " | ".join(ev),
            "description": "ssh-audit detected deprecated SSH key-exchange/encryption/MAC algorithms or affected banner signatures.",
            "recommended_fix": "Harden sshd_config to modern curve25519 KEX, chacha20-poly1305/AES-GCM ciphers, and ETM MACs.",
            "method": "ssh-audit -j",
        })
    return findings


async def run_ssh_audit(ctx: Optional[TaskContext], bin_path: str, host: str, port: int) -> tuple[ExecutionResult, List[Dict[str, Any]]]:
    ver = (await probe_version(bin_path, ["--version"])) or "3.x"
    args = [bin_path, "-j", "-p", str(port), host]
    with tempfile.TemporaryDirectory(prefix="flawhawk_sshaudit_") as tmpdir:
        res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=30.0, tool_version=ver)
    return res, parse_ssh_audit_json(res.stdout, port)


# --- DNS & PASSIVE SUBDOMAIN TOOLS ---

def parse_dnsx_jsonl(raw_output: str) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    for line in raw_output.splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        records.append({
            "host": str(obj.get("host") or ""),
            "a": list(obj.get("a") or []),
            "aaaa": list(obj.get("aaaa") or []),
            "cname": list(obj.get("cname") or []),
            "mx": list(obj.get("mx") or []),
            "ns": list(obj.get("ns") or []),
            "txt": list(obj.get("txt") or []),
            "status_code": str(obj.get("status_code") or ""),
        })
    return records


def parse_subfinder_jsonl(raw_output: str) -> List[str]:
    hosts: List[str] = []
    for line in raw_output.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("{"):
            try:
                obj = json.loads(line)
                h = str(obj.get("host") or "").strip().lower()
                if h:
                    hosts.append(h)
            except json.JSONDecodeError:
                continue
        else:
            hosts.append(line.lower())
    return sorted(set(hosts))


async def run_subfinder_passive(ctx: Optional[TaskContext], bin_path: str, domain: str) -> tuple[ExecutionResult, List[str]]:
    ver = (await probe_version(bin_path, ["-version"])) or "unknown"
    args = [bin_path, "-d", domain, "-oJ", "-silent"]
    with tempfile.TemporaryDirectory(prefix="flawhawk_subfinder_") as tmpdir:
        res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=120.0, tool_version=ver)
    return res, parse_subfinder_jsonl(res.stdout)


async def run_dnsx_records(ctx: Optional[TaskContext], bin_path: str, domain: str) -> tuple[ExecutionResult, List[Dict[str, Any]]]:
    ver = (await probe_version(bin_path, ["-version"])) or "unknown"
    with tempfile.TemporaryDirectory(prefix="flawhawk_dnsx_") as tmpdir:
        domains_file = Path(tmpdir) / "domains.txt"
        domains_file.write_text(f"{domain.strip()}\n", encoding="utf-8")
        args = [bin_path, "-l", str(domains_file), "-a", "-aaaa", "-cname", "-mx", "-ns", "-txt", "-resp", "-json", "-silent"]
        res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=60.0, tool_version=ver)
    return res, parse_dnsx_jsonl(res.stdout)


async def run_amass_passive(ctx: Optional[TaskContext], bin_path: str, domain: str) -> tuple[ExecutionResult, List[str]]:
    ver = (await probe_version(bin_path, ["-version"])) or "unknown"
    args = [bin_path, "enum", "-passive", "-d", domain, "-timeout", "2"]
    with tempfile.TemporaryDirectory(prefix="flawhawk_amass_") as tmpdir:
        res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=150.0, tool_version=ver)
    subs = sorted({ln.strip().lower() for ln in res.stdout.splitlines() if ln.strip().endswith(domain.lower()) and " " not in ln.strip()})
    return res, subs


# --- WINDOWS / LINUX / INFRASTRUCTURE NETWORK CLI ADAPTERS ---

async def run_smbclient_anon_shares(ctx: Optional[TaskContext], bin_path: str, host: str, port: int = 445) -> Dict[str, Any]:
    ver = (await probe_version(bin_path, ["--version"])) or "unknown"
    args = [bin_path, "-N", "-L", f"//{host}", "-p", str(port)]
    with tempfile.TemporaryDirectory(prefix="flawhawk_smbclient_") as tmpdir:
        res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=20.0, tool_version=ver)
    shares = [ln.strip().split()[0] for ln in res.stdout.splitlines() if ("Disk" in ln or "IPC" in ln or "Printer" in ln) and ln.strip()]
    return {"execution": res, "shares": shares, "anonymous_listed": res.exit_code == 0 and len(shares) > 0}


async def run_ldapsearch_rootdse(ctx: Optional[TaskContext], bin_path: str, host: str, port: int = 389, use_tls: bool = False) -> Dict[str, Any]:
    scheme = "ldaps" if use_tls else "ldap"
    args = [bin_path, "-x", "-H", f"{scheme}://{host}:{port}", "-s", "base", "(objectClass=*)", "namingContexts", "defaultNamingContext", "supportedSASLMechanisms"]
    ver = (await probe_version(bin_path, ["-VV"])) or "openldap"
    raw_parts: List[str] = []
    cmds = [" ".join(args)]
    with tempfile.TemporaryDirectory(prefix="flawhawk_ldap_") as tmpdir:
        res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=20.0, tool_version=ver)
        raw_parts.append(f"=== LDAP ANONYMOUS BIND (ROOTDSE) ===\n{res.stdout or ''}" + (f"\n--- STDERR ---\n{res.stderr}" if res.stderr else ""))
        naming: List[str] = []
        default_nc = ""
        for ln in res.stdout.splitlines():
            low_ln = ln.lower()
            if low_ln.startswith("namingcontexts:"):
                naming.append(ln.split(":", 1)[1].strip())
            elif low_ln.startswith("defaultnamingcontext:") and not default_nc:
                default_nc = ln.split(":", 1)[1].strip()
        anon_rootdse = res.exit_code == 0 and ("dn:" in res.stdout.lower() or len(naming) > 0)
        base_dn = default_nc or (naming[0] if naming else "")
        base_read_allowed = False
        if anon_rootdse and base_dn:
            # Safe capped read of base DN only (no user/attribute dumping)
            base_args = [bin_path, "-x", "-H", f"{scheme}://{host}:{port}", "-b", base_dn, "-s", "base", "-z", "5", "(objectClass=*)", "dn"]
            cmds.append(" ".join(base_args))
            res_base = await run_managed_subprocess(ctx, base_args, cwd=tmpdir, timeout_sec=20.0, tool_version=ver)
            raw_parts.append(f"=== LDAP ANONYMOUS BASE READ ({base_dn}) ===\n{res_base.stdout or ''}" + (f"\n--- STDERR ---\n{res_base.stderr}" if res_base.stderr else ""))
            base_read_allowed = res_base.exit_code == 0 and "dn:" in res_base.stdout.lower()
    res.command_str = " && ".join(cmds)
    return {
        "execution": res,
        "anonymous_rootdse": anon_rootdse,
        "base_read_allowed": base_read_allowed,
        "base_dn_checked": base_dn,
        "naming_contexts": naming,
        "raw_output": "\n\n".join(raw_parts),
    }


async def run_showmount_exports(ctx: Optional[TaskContext], bin_path: str, host: str) -> Dict[str, Any]:
    ver = (await probe_version(bin_path, ["--version"])) or "nfs-common"
    args = [bin_path, "-e", host]
    with tempfile.TemporaryDirectory(prefix="flawhawk_showmount_") as tmpdir:
        res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=15.0, tool_version=ver)
    exports = [ln.strip() for ln in res.stdout.splitlines() if ln.strip().startswith("/")]
    return {"execution": res, "exports": exports}


async def run_rpcinfo_probe(ctx: Optional[TaskContext], bin_path: str, host: str) -> Dict[str, Any]:
    args = [bin_path, "-p", host]
    with tempfile.TemporaryDirectory(prefix="flawhawk_rpcinfo_") as tmpdir:
        res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=15.0, tool_version="rpcbind")
    services = [ln.strip() for ln in res.stdout.splitlines()[1:] if ln.strip()] if res.exit_code == 0 else []
    return {"execution": res, "services": services}


async def run_snmpwalk_explicit(ctx: Optional[TaskContext], bin_path: str, host: str, port: int, community: str) -> Dict[str, Any]:
    if not community:
        return {"checked": False, "responded": False}
    ver = (await probe_version(bin_path, ["-V"])) or "net-snmp"
    args = [bin_path, "-v2c", "-c", community, f"{host}:{port}", "1.3.6.1.2.1.1"]
    with tempfile.TemporaryDirectory(prefix="flawhawk_snmp_") as tmpdir:
        res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=15.0, tool_version=ver)
    return {"checked": True, "execution": res, "responded": res.exit_code == 0 and len(res.stdout.strip()) > 0}


# --- EXTENDED NETWORK, PARAMETER, ZAP & SCOPED CLOUD WRAPPERS ---

def _parse_nxc_smb_output(stdout: str, source_label: str) -> Dict[str, Any]:
    auth_ok = False
    open_shares: List[Dict[str, str]] = []
    share_names: List[str] = []
    signing_false = False
    smbv1_true = False
    in_shares_table = False
    for raw_ln in (stdout or "").splitlines():
        ln = raw_ln.strip()
        if not ln:
            continue
        up = ln.upper()
        if "SIGNING:FALSE" in up or "SIGNING: FALSE" in up:
            signing_false = True
        if "SMBV1:TRUE" in up or "SMBV1: TRUE" in up:
            smbv1_true = True
        if "[+]" in ln and not any(bad in up for bad in ("STATUS_ACCESS_DENIED", "STATUS_LOGON_FAILURE", "STATUS_ACCOUNT_DISABLED", "STATUS_LOGON_TYPE_NOT_GRANTED")):
            auth_ok = True
        if "-----" in ln and in_shares_table:
            continue
        if "SHARE" in up and "PERMISSIONS" in up:
            in_shares_table = True
            continue
        if in_shares_table or ("READ" in up or "WRITE" in up):
            m = re.search(r"^\s*SMB\s+\S+\s+\d+\s+\S+\s+(\S+)\s+(READ(?:,WRITE)?|WRITE(?:,READ)?)\b", ln, re.IGNORECASE)
            if m:
                sname, perms = m.group(1), m.group(2).upper()
                share_names.append(sname)
                open_shares.append({"name": sname, "permissions": perms, "source": source_label})
            elif re.search(r"\b(IPC\$|ADMIN\$|C\$|NETLOGON|SYSVOL)\b", up):
                parts = ln.split()
                if len(parts) >= 5:
                    share_names.append(parts[4])
    return {
        "auth_ok": auth_ok,
        "shares": sorted(set(share_names)),
        "open_shares": open_shares,
        "signing_disabled": signing_false,
        "smbv1_enabled": smbv1_true,
    }


async def run_netexec_smb_audit(ctx: Optional[TaskContext], bin_path: str, host: str, port: int = 445) -> Dict[str, Any]:
    """Read-only NetExec (`nxc`/`netexec`) null-session, guest-login, signing, SMBv1 & open-share audit (zero brute force)."""
    ver = (await probe_version(bin_path, ["--version"])) or "nxc"
    args_null = [bin_path, "smb", host, "--port", str(port), "-u", "", "-p", "", "--shares"]
    args_guest = [bin_path, "smb", host, "--port", str(port), "-u", "guest", "-p", "", "--shares"]
    with tempfile.TemporaryDirectory(prefix="flawhawk_nxc_") as tmpdir:
        res_null = await run_managed_subprocess(ctx, args_null, cwd=tmpdir, timeout_sec=35.0, tool_version=ver)
        res_guest = await run_managed_subprocess(ctx, args_guest, cwd=tmpdir, timeout_sec=35.0, tool_version=ver)
    p_null = _parse_nxc_smb_output(res_null.stdout or "", "null")
    p_guest = _parse_nxc_smb_output(res_guest.stdout or "", "guest")

    seen_open: set[tuple[str, str, str]] = set()
    open_shares: List[Dict[str, str]] = []
    for sh in p_null["open_shares"] + p_guest["open_shares"]:
        k = (sh["name"].lower(), sh["permissions"], sh["source"])
        if k not in seen_open:
            seen_open.add(k)
            open_shares.append(sh)

    all_shares = sorted(set(p_null["shares"] + p_guest["shares"]))
    raw_output = (
        f"=== NXC SMB NULL SESSION ({res_null.command_str}) ===\n{res_null.stdout or ''}"
        + (f"\n--- STDERR ---\n{res_null.stderr}" if res_null.stderr else "")
        + f"\n\n=== NXC SMB GUEST LOGIN ({res_guest.command_str}) ===\n{res_guest.stdout or ''}"
        + (f"\n--- STDERR ---\n{res_guest.stderr}" if res_guest.stderr else "")
    )
    res_null.command_str = f"{res_null.command_str} && {res_guest.command_str}"
    return {
        "execution": res_null,
        "null_auth_allowed": p_null["auth_ok"],
        "guest_login_allowed": p_guest["auth_ok"],
        "shares": all_shares,
        "open_shares": open_shares,
        "signing_disabled": p_null["signing_disabled"] or p_guest["signing_disabled"],
        "smbv1_enabled": p_null["smbv1_enabled"] or p_guest["smbv1_enabled"],
        "anonymous_shares": len(all_shares) > 0 or len(open_shares) > 0,
        "raw_output": raw_output,
    }


async def run_enum4linux_ng_safe(ctx: Optional[TaskContext], bin_path: str, host: str) -> Dict[str, Any]:
    """Unauthenticated read-only enum4linux-ng SMB share/OS/domain metadata check."""
    ver = (await probe_version(bin_path, ["-h"])) or "enum4linux-ng"
    with tempfile.TemporaryDirectory(prefix="flawhawk_e4l_") as tmpdir:
        out_base = Path(tmpdir) / "e4l"
        args = [bin_path, "-S", "-O", "-oJ", str(out_base), host]
        res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=45.0, tool_version=ver)
        out_json = out_base.with_suffix(".json")
        shares: List[str] = []
        os_info: Dict[str, Any] = {}
        if out_json.is_file():
            try:
                data = json.loads(out_json.read_text(encoding="utf-8", errors="ignore"))
                os_info = data.get("os info") or {}
                raw_shares = data.get("shares") or {}
                if isinstance(raw_shares, dict):
                    shares = sorted(raw_shares.keys())
            except Exception:
                pass
        return {"execution": res, "shares": shares, "os_info": os_info}


async def run_rpcclient_null_check(ctx: Optional[TaskContext], bin_path: str, host: str) -> Dict[str, Any]:
    """Non-destructive null-session RPC server-info check (`rpcclient -U '' -N -c srvinfo`)."""
    args = [bin_path, "-U", "", "-N", "-c", "srvinfo", host]
    with tempfile.TemporaryDirectory(prefix="flawhawk_rpc_") as tmpdir:
        res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=15.0, tool_version="rpcclient")
    out = res.stdout.strip()
    allowed = res.exit_code == 0 and bool(out) and "ACCESS_DENIED" not in out.upper() and "LOGON_FAILURE" not in out.upper()
    return {"execution": res, "null_session_allowed": allowed, "srvinfo": out[:400]}


def parse_arjun_json(raw_json: str) -> List[str]:
    if not raw_json.strip():
        return []
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError:
        return []
    params: List[str] = []
    if isinstance(data, dict):
        for val in data.values():
            if isinstance(val, list):
                params.extend(str(p).strip() for p in val if str(p).strip())
            elif isinstance(val, dict) and isinstance(val.get("params"), list):
                params.extend(str(p).strip() for p in val["params"] if str(p).strip())
    return sorted(set(params))


async def run_arjun_discovery(
    ctx: Optional[TaskContext],
    bin_path: str,
    target_url: str,
    *,
    rate_limit_rps: float = 2.0,
    timeout_sec: Optional[float] = None,
) -> Dict[str, Any]:
    """Rate-limited hidden HTTP/API query parameter discovery using Arjun."""
    ver = (await probe_version(bin_path, ["-h"])) or "arjun"
    with tempfile.TemporaryDirectory(prefix="flawhawk_arjun_") as tmpdir:
        out_file = Path(tmpdir) / "arjun.json"
        delay = round(max(0.1, 1.0 / max(rate_limit_rps, 0.5)), 2)
        rl = max(1, min(int(round(rate_limit_rps)), 10))
        args = [bin_path, "-u", target_url, "-t", "2", "-d", str(delay), "--rate-limit", str(rl), "-T", "8", "-oJ", str(out_file)]
        res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=timeout_sec, tool_version=ver)
        raw = out_file.read_text(encoding="utf-8", errors="ignore") if out_file.is_file() else ""
        return {"execution": res, "parameters": parse_arjun_json(raw)}


def parse_zap_json(raw_json: str, target_url: str) -> List[Dict[str, Any]]:
    if not raw_json.strip():
        return []
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError:
        return []
    findings: List[Dict[str, Any]] = []
    risk_map = {"3": "high", "2": "medium", "1": "low", "0": "informational"}
    for site in data.get("site") or []:
        if not isinstance(site, dict):
            continue
        for alert in (site.get("alerts") or [])[:25]:
            if not isinstance(alert, dict):
                continue
            code = str(alert.get("riskcode", "1"))
            findings.append({
                "title": str(alert.get("name") or alert.get("alert") or "OWASP ZAP Alert"),
                "severity": risk_map.get(code, "low"),
                "confidence": "medium",
                "cwe": f"CWE-{alert['cweid']}" if str(alert.get("cweid", "")).isdigit() and int(alert["cweid"]) > 0 else "",
                "affected_endpoint": target_url,
                "evidence": str(alert.get("desc") or "")[:400],
                "description": str(alert.get("desc") or ""),
                "recommended_fix": str(alert.get("solution") or "Review OWASP ZAP remediation guidance."),
                "detection_tool": "zap",
            })
    return findings


async def run_zap_baseline_safe(ctx: Optional[TaskContext], bin_path: str, target_url: str) -> Dict[str, Any]:
    """Optional passive/baseline OWASP ZAP assessment (never executes active destructive attacks)."""
    with tempfile.TemporaryDirectory(prefix="flawhawk_zap_") as tmpdir:
        out_json = Path(tmpdir) / "zap.json"
        name_low = Path(bin_path).name.lower()
        if "baseline" in name_low:
            args = [bin_path, "-t", target_url, "-m", "3", "-I", "-J", str(out_json)]
        else:
            args = [bin_path, "-cmd", "-quickurl", target_url, "-quickout", str(out_json)]
        res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=180.0, tool_version="zap")
        raw = out_json.read_text(encoding="utf-8", errors="ignore") if out_json.is_file() else ""
        return {"execution": res, "findings": parse_zap_json(raw, target_url)}


async def run_cloud_enum_scoped(
    ctx: Optional[TaskContext],
    bin_path: str,
    keyword: str,
    *,
    authorized: bool = False,
) -> Dict[str, Any]:
    """Scoped passive cloud asset discovery via cloud_enum (always classified unverified until approved)."""
    if not authorized:
        return {"executed": False, "reason": "Explicit authorization required before keyword-based cloud_enum discovery.", "assets": []}
    clean_kw = "".join(ch for ch in keyword.strip().lower() if ch.isalnum() or ch in ("-", "."))
    if not clean_kw:
        return {"executed": False, "reason": "Invalid cloud keyword.", "assets": []}
    args = [bin_path, "-k", clean_kw, "-qs"]
    with tempfile.TemporaryDirectory(prefix="flawhawk_cloudenum_") as tmpdir:
        res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=120.0, tool_version="cloud_enum")
    assets = sorted({ln.strip() for ln in res.stdout.splitlines() if ("http://" in ln or "https://" in ln) and " " not in ln.strip()})[:50]
    return {"executed": True, "execution": res, "assets": assets}


def describe_lazys3_policy() -> Dict[str, Any]:
    """LazyS3 blind brute-forcing is intentionally replaced by scoped read-only HEAD metadata checks."""
    return {
        "blind_bucket_bruteforce_enabled": False,
        "replacement": "FlawHawk CloudAssessor.check_scoped_storage_metadata",
        "note": "Blind third-party S3 bucket brute-forcing is disabled by safety policy; supply explicit in-scope bucket URLs for read-only metadata auditing.",
    }

