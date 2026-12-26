"""
Parsers for Nmap (-oN, -oX, -oG) and Nessus (.csv, .nessus XML) scan exports.
Extracts hosts, open ports, service versions, and imported findings with strict scope verification.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import re
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional

from app.adapters.nmap_adapter import NmapHostResult, NmapPortRecord, parse_nmap_xml
from app.core.scope_engine import ScopeEngine

_NMAP_REPORT_RE = re.compile(r"^Nmap scan report for\s+(?:(?P<host>[^\s(]+)\s+\((?P<ip>[^)]+)\)|(?P<bare>\S+))")
_NMAP_PORT_RE = re.compile(
    r"^(?P<port>\d+)/(?P<proto>tcp|udp)\s+(?P<state>open(?:\|filtered)?|filtered|closed)\s+(?P<service>\S+)(?:\s+(?P<version>.*))?$"
)
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def _normalize_host(raw: str) -> str:
    txt = (raw or "").strip().strip("[]()")
    try:
        return str(ipaddress.ip_address(txt))
    except ValueError:
        return txt.lower().rstrip(".")


def parse_nmap_normal_output(text: str) -> List[Dict[str, Any]]:
    """Parse `nmap -oN` text output into structured host/port/service dictionaries."""
    hosts: Dict[str, Dict[str, Any]] = {}
    current_ip = ""
    current_host = ""

    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        m_rep = _NMAP_REPORT_RE.match(line)
        if m_rep:
            if m_rep.group("ip"):
                current_host = _normalize_host(m_rep.group("host"))
                current_ip = _normalize_host(m_rep.group("ip"))
            else:
                bare = _normalize_host(m_rep.group("bare"))
                current_ip = bare
                current_host = bare
            if current_ip and current_ip not in hosts:
                hosts[current_ip] = {
                    "host": current_ip,
                    "hostname": current_host if current_host != current_ip else "",
                    "ports": [],
                    "imported_findings": [],
                }
            continue

        m_port = _NMAP_PORT_RE.match(line)
        if m_port and current_ip:
            state = m_port.group("state").lower()
            if "open" not in state:
                continue
            p_num = int(m_port.group("port"))
            proto = m_port.group("proto").lower()
            svc = m_port.group("service").strip()
            ver = (m_port.group("version") or "").strip()
            # Filter noisy trailing nmap reason markers if `-oN` came from `--reason`
            ver_clean = re.sub(r"\s+\([^)]*ttl\s+\d+[^)]*\)\s*$", "", ver).strip()
            hosts[current_ip]["ports"].append({
                "port": p_num,
                "protocol": proto,
                "state": state,
                "service": svc,
                "version": ver_clean,
            })

    return list(hosts.values())


def parse_nmap_grepable_output(text: str) -> List[Dict[str, Any]]:
    """Parse `nmap -oG` grepable output into structured host/port dictionaries."""
    hosts: Dict[str, Dict[str, Any]] = {}
    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line.startswith("Host:") or "Ports:" not in line:
            continue
        m_host = re.search(r"Host:\s+(\S+)", line)
        m_ports = re.search(r"Ports:\s+(.+?)(?:\t|$)", line)
        if not m_host or not m_ports:
            continue
        ip = _normalize_host(m_host.group(1))
        entry = hosts.setdefault(ip, {"host": ip, "hostname": "", "ports": [], "imported_findings": []})
        for chunk in m_ports.group(1).split(","):
            parts = [p.strip() for p in chunk.strip().split("/")]
            if len(parts) >= 5 and parts[0].isdigit() and "open" in parts[1]:
                entry["ports"].append({
                    "port": int(parts[0]),
                    "protocol": parts[2].lower() or "tcp",
                    "state": parts[1],
                    "service": parts[4] or "unknown",
                    "version": parts[6] if len(parts) > 6 else "",
                })
    return list(hosts.values())


def parse_nessus_csv(text: str) -> List[Dict[str, Any]]:
    """Parse Nessus CSV export (`Host`, `Port`, `Protocol`, `Name`, `Risk`, `CVE`, `Plugin Output`)."""
    hosts: Dict[str, Dict[str, Any]] = {}
    seen_ports: Dict[str, set[tuple[int, str]]] = {}
    reader = csv.DictReader(io.StringIO((text or "").lstrip("\ufeff")))
    if not reader.fieldnames:
        return []

    def _pick(row: Dict[str, Any], *keys: str) -> str:
        low_map = {str(k).strip().lower(): str(v or "").strip() for k, v in row.items() if k is not None}
        for k in keys:
            if k in low_map and low_map[k]:
                return low_map[k]
        return ""

    for row in reader:
        host = _normalize_host(_pick(row, "host", "ip", "ip address", "dns name", "asset"))
        if not host:
            continue
        port_raw = _pick(row, "port")
        proto = (_pick(row, "protocol") or "tcp").lower()
        risk = (_pick(row, "risk", "severity") or "informational").lower()
        if risk == "none":
            risk = "informational"
        plugin_id = _pick(row, "plugin id", "plugin_id", "pluginid", "id")
        name = _pick(row, "name", "plugin name", "title")
        cve = _pick(row, "cve")
        cvss_raw = _pick(row, "cvss v3.0 base score", "cvss3 base score", "cvss v3 base score", "cvss", "cvss base score")
        try:
            cvss_val: Optional[float] = float(cvss_raw) if cvss_raw else None
        except ValueError:
            cvss_val = None
        svc = _pick(row, "service", "svc_name")
        desc = _pick(row, "synopsis", "description")
        sol = _pick(row, "solution", "remediation")
        see_also = _pick(row, "see also", "references")
        output = _pick(row, "plugin output", "output")
        fqdn = _pick(row, "dns name", "fqdn", "hostname")

        entry = hosts.setdefault(host, {"host": host, "hostname": _normalize_host(fqdn) if fqdn and _normalize_host(fqdn) != host else "", "ports": [], "imported_findings": []})
        if fqdn and not entry.get("hostname") and _normalize_host(fqdn) != host:
            entry["hostname"] = _normalize_host(fqdn)
        p_set = seen_ports.setdefault(host, set())

        port_num: Optional[int] = int(port_raw) if port_raw.isdigit() and 1 <= int(port_raw) <= 65535 else None
        if port_num and (port_num, proto) not in p_set:
            p_set.add((port_num, proto))
            entry["ports"].append({
                "port": port_num,
                "protocol": proto,
                "state": "open",
                "service": svc or "",
                "version": "",
            })

        if name and (risk in ("critical", "high", "medium", "low") or cve):
            refs = [u.strip() for u in re.split(r"[\s,;]+", see_also) if u.strip().startswith(("http://", "https://"))]
            entry["imported_findings"].append({
                "plugin_id": plugin_id,
                "title": name,
                "severity": risk if risk in ("critical", "high", "medium", "low") else "informational",
                "port": port_num,
                "protocol": proto,
                "service": svc or "",
                "cve": cve,
                "cvss": cvss_val,
                "references": refs,
                "description": desc,
                "recommended_fix": sol,
                "plugin_output": output,
                "evidence": output or f"Imported from Nessus CSV ({name}, Plugin ID={plugin_id or 'n/a'}, CVE={cve or 'none'}).",
            })
    return list(hosts.values())


def parse_nessus_xml(text: str) -> List[Dict[str, Any]]:
    """Parse `.nessus` XML v2 report files."""
    hosts: Dict[str, Dict[str, Any]] = {}
    seen_ports: Dict[str, set[tuple[int, str]]] = {}
    root = ET.fromstring(text)
    for rhost in root.findall(".//ReportHost"):
        host = _normalize_host(rhost.attrib.get("name", ""))
        fqdn = ""
        for tp in rhost.findall("./HostProperties/tag"):
            tname = tp.attrib.get("name")
            if tname == "host-ip" and tp.text:
                host = _normalize_host(tp.text)
            elif tname in ("host-fqdn", "netbios-name") and tp.text and not fqdn:
                fqdn = _normalize_host(tp.text)
        if not host:
            continue
        entry = hosts.setdefault(host, {"host": host, "hostname": fqdn if fqdn and fqdn != host else "", "ports": [], "imported_findings": []})
        if fqdn and not entry.get("hostname") and fqdn != host:
            entry["hostname"] = fqdn
        p_set = seen_ports.setdefault(host, set())
        for item in rhost.findall("./ReportItem"):
            port_s = item.attrib.get("port", "0")
            proto = (item.attrib.get("protocol", "tcp") or "tcp").lower()
            svc = item.attrib.get("svc_name", "") or ""
            plugin_id = item.attrib.get("pluginID", "") or ""
            pname = item.attrib.get("pluginName", "") or ""
            sev_num = int(item.attrib.get("severity", "0") or 0)
            sev_map = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "informational"}
            sev = sev_map.get(sev_num, "informational")
            cves = [c.text.strip() for c in item.findall("cve") if c.text]
            cvss_raw = (item.findtext("cvss3_base_score") or item.findtext("cvss_base_score") or "").strip()
            try:
                cvss_val: Optional[float] = float(cvss_raw) if cvss_raw else None
            except ValueError:
                cvss_val = None
            see_also_txt = (item.findtext("see_also") or "").strip()
            refs = [u.strip() for u in see_also_txt.splitlines() if u.strip().startswith(("http://", "https://"))]
            port_num = int(port_s) if port_s.isdigit() and 1 <= int(port_s) <= 65535 else None
            if port_num and (port_num, proto) not in p_set:
                p_set.add((port_num, proto))
                entry["ports"].append({
                    "port": port_num,
                    "protocol": proto,
                    "state": "open",
                    "service": svc,
                    "version": "",
                })
            if pname and (sev_num >= 1 or cves):
                desc = (item.findtext("description") or item.findtext("synopsis") or "").strip()
                sol = (item.findtext("solution") or "").strip()
                out = (item.findtext("plugin_output") or "").strip()
                entry["imported_findings"].append({
                    "plugin_id": plugin_id,
                    "title": pname,
                    "severity": sev,
                    "port": port_num,
                    "protocol": proto,
                    "service": svc,
                    "cve": ", ".join(cves),
                    "cvss": cvss_val,
                    "references": refs,
                    "description": desc,
                    "recommended_fix": sol,
                    "plugin_output": out,
                    "evidence": out or f"Imported from .nessus XML ({pname}, Plugin ID={plugin_id or 'n/a'}). ",
                })
    return list(hosts.values())


def detect_import_format(raw_text: str, fmt: str = "auto") -> str:
    if fmt and fmt != "auto":
        return fmt
    stripped = (raw_text or "").lstrip()
    if "<NessusClientData" in stripped or "<ReportHost" in stripped:
        return "nessus_xml"
    if "<nmaprun" in stripped:
        return "nmap_xml"
    if "Host:" in stripped and "Ports:" in stripped:
        return "nmap_gnmap"
    if "Nmap scan report for" in stripped or re.search(r"^\d+/(tcp|udp)\s+open", stripped, re.MULTILINE):
        return "nmap_on"
    first_line = stripped.splitlines()[0].lower() if stripped.splitlines() else ""
    if "," in first_line and any(col in first_line for col in ("host", "plugin", "risk", "port", "cve")):
        return "nessus_csv"
    return "nmap_on"


def parse_imported_scan(
    raw_text: str,
    *,
    fmt: str = "auto",
    scope_engine: Optional[ScopeEngine] = None,
    project_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Parse uploaded Nmap/Nessus export and validate every host against authorized project scope."""
    detected = detect_import_format(raw_text, fmt)
    parsed_hosts: List[Dict[str, Any]] = []

    if detected == "nmap_xml":
        nmap_hosts: List[NmapHostResult] = parse_nmap_xml(raw_text)
        for h in nmap_hosts:
            parsed_hosts.append({
                "host": _normalize_host(h.ip),
                "hostname": _normalize_host(h.hostname) if h.hostname else "",
                "ports": [
                    {
                        "port": p.port,
                        "protocol": p.protocol,
                        "state": p.state,
                        "service": p.service_name,
                        "version": f"{p.product} {p.version}".strip(),
                    }
                    for p in h.ports
                    if "open" in p.state
                ],
                "imported_findings": [],
            })
    elif detected == "nmap_gnmap":
        parsed_hosts = parse_nmap_grepable_output(raw_text)
    elif detected == "nessus_csv":
        parsed_hosts = parse_nessus_csv(raw_text)
    elif detected == "nessus_xml":
        parsed_hosts = parse_nessus_xml(raw_text)
    else:
        parsed_hosts = parse_nmap_normal_output(raw_text)

    in_scope_hosts: List[Dict[str, Any]] = []
    out_of_scope_hosts: List[Dict[str, Any]] = []

    for h in parsed_hosts:
        host_val = h["host"]
        if scope_engine is not None:
            chk = scope_engine.check_target(project_id or "", host_val, "service_enum")
            if not chk.allowed:
                out_of_scope_hosts.append({"host": host_val, "reason": chk.reason, "ports_count": len(h["ports"])})
                continue
        in_scope_hosts.append(h)

    return {
        "detected_format": detected,
        "total_hosts": len(parsed_hosts),
        "in_scope_hosts": in_scope_hosts,
        "out_of_scope_hosts": out_of_scope_hosts,
        "valid_records_text": "\n".join(
            f"{h['host']}|{','.join(str(p['port']) for p in h['ports'] if p.get('protocol', 'tcp') == 'tcp')}"
            for h in in_scope_hosts
            if any(p.get("protocol", "tcp") == "tcp" for p in h["ports"])
        ),
        "total_open_ports": sum(len(h["ports"]) for h in in_scope_hosts),
        "total_imported_findings": sum(len(h["imported_findings"]) for h in in_scope_hosts),
        "requires_confirmation": bool(out_of_scope_hosts),
    }
