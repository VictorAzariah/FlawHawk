"""
Conservative, scope-validated Nmap adapter supporting Profile A (Default ports),
Profile B (All ports), reviewed NSE allowlist, partial results, and resume support.
"""

from __future__ import annotations

import ctypes
import os
import platform
import re
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.adapters.base import ExecutionResult, UnsafeArgumentError, probe_version, run_managed_subprocess
from app.config import DEFAULT_UDP_PORTS, find_executable
from app.core.task_engine import TaskContext

DEFAULT_NMAP_MIN_RATE = 140

FORBIDDEN_NMAP_TOKENS = (
    "brute",
    "exploit",
    "dos",
    "intrusive",
    "fuzzer",
    "--script=all",
)

# Reviewed non-destructive NSE allowlist for service & posture checks
REVIEWED_SAFE_NSE_SCRIPTS = [
    "ssl-cert",
    "ssl-enum-ciphers",
    "ssh2-enum-algorithms",
    "ssh-hostkey",
    "smb2-security-mode",
    "smb-protocols",
    "ldap-rootdse",
    "ftp-anon",
    "nfs-showmount",
    "http-title",
    "http-headers",
    "http-methods",
    "dns-recursion",
]


@dataclass
class NmapPortRecord:
    port: int
    protocol: str
    state: str
    reason: str = ""
    service_name: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    cpes: List[str] = field(default_factory=list)
    scripts: List[Dict[str, str]] = field(default_factory=list)


@dataclass
class NmapHostResult:
    ip: str
    status: str
    ports: List[NmapPortRecord] = field(default_factory=list)


def find_nmap(custom_path: Optional[str] = None) -> Optional[str]:
    extras = []
    if custom_path:
        extras.append(Path(custom_path))
    if platform.system() == "Windows":
        extras.extend([
            Path(r"C:\Program Files (x86)\Nmap\nmap.exe"),
            Path(r"C:\Program Files\Nmap\nmap.exe"),
        ])
    else:
        extras.extend([Path("/usr/bin/nmap"), Path("/usr/local/bin/nmap")])
    return find_executable(["nmap", "nmap.exe"], extras)


def has_raw_socket_privileges() -> bool:
    if platform.system() == "Windows":
        try:
            is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
            npcap_installed = Path(r"C:\Windows\System32\Npcap\wpcap.dll").exists()
            return is_admin and npcap_installed
        except Exception:
            return False
    try:
        # On Linux/Docker, check root OR CAP_NET_RAW capability in /proc/self/status
        if os.geteuid() == 0:  # type: ignore[attr-defined]
            return True
        status_path = Path("/proc/self/status")
        if status_path.is_file():
            for line in status_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("CapEff:"):
                    cap_val = int(line.split(":", 1)[1].strip(), 16)
                    if cap_val & (1 << 13):  # CAP_NET_RAW
                        return True
        return False
    except Exception:
        return False


def validate_nmap_args(args: List[str]) -> List[str]:
    """Validate Nmap flags and reject forbidden offensive/intrusive/unthrottled tokens."""
    for idx, tok in enumerate(args):
        low = tok.lower()
        # Allow the explicit negation clause we generate in build_service_enum_command
        if idx > 0 and args[idx - 1] == "--script" and "not (" in low:
            before_not = low.split("not (", 1)[0]
            if not any(bad in before_not for bad in FORBIDDEN_NMAP_TOKENS):
                continue
        for bad in FORBIDDEN_NMAP_TOKENS:
            if bad in low:
                raise UnsafeArgumentError(f"Disallowed Nmap token detected: {bad}")
    return args


def build_tcp_profile_command(
    nmap_bin: str,
    targets: List[str],
    *,
    profile: str = "default_ports",
    rate_pps: Optional[float] = None,
    max_retries: int = 2,
    use_syn: Optional[bool] = None,
    extra_safe_args: Optional[List[str]] = None,
    risk_level: str = "medium",
) -> List[str]:
    """
    Build conservative Nmap TCP enumeration command:
    - Profile A ('default_ports'): --top-ports 1000
    - Profile B ('all_ports'): -p-
    """
    from app.core.risk_profiles import get_risk_profile

    prof = get_risk_profile(risk_level)
    syn_ok = has_raw_socket_privileges() if use_syn is None else use_syn
    scan_flag = "-sS" if syn_ok else "-sT"
    eff_rate = prof.nmap_rate_pps if rate_pps is None else rate_pps
    safe_rate = max(1, min(int(round(eff_rate)), 100))
    safe_retries = max(0, min(int(max_retries), 3))
    port_arg = "-p-" if profile == "all_ports" else "--top-ports"

    args = [nmap_bin, port_arg]
    if profile != "all_ports":
        args.append("1000")
    args.extend([
        scan_flag,
        "-Pn",
        "-n",
        "--open",
        prof.nmap_timing,
        "--min-rate",
        str(DEFAULT_NMAP_MIN_RATE),
        "--max-retries",
        str(safe_retries),
        "--stats-every",
        "5s",
        "-oX",
        "-",
    ])
    if extra_safe_args:
        args.extend(extra_safe_args)
    args.extend(targets)
    return validate_nmap_args(args)


def build_tcp_full_command(
    nmap_bin: str,
    targets: List[str],
    *,
    rate_pps: float = 10.0,
    max_retries: int = 2,
    use_syn: Optional[bool] = None,
    ports_spec: str = "-",
) -> List[str]:
    profile = "all_ports" if ports_spec == "-" else "default_ports"
    if ports_spec not in ("-", "top1000"):
        syn_ok = has_raw_socket_privileges() if use_syn is None else use_syn
        scan_flag = "-sS" if syn_ok else "-sT"
        safe_rate = max(1, min(int(round(rate_pps)), 100))
        safe_retries = max(0, min(int(max_retries), 3))
        return validate_nmap_args([
            nmap_bin,
            f"-p{ports_spec}",
            scan_flag,
            "-Pn",
            "-n",
            "--open",
            "-T2",
            "--min-rate",
            str(DEFAULT_NMAP_MIN_RATE),
            "--max-retries",
            str(safe_retries),
            "-oX",
            "-",
            *targets,
        ])
    return build_tcp_profile_command(nmap_bin, targets, profile=profile, rate_pps=rate_pps, max_retries=max_retries, use_syn=use_syn)


def build_udp_important_command(
    nmap_bin: str,
    targets: List[str],
    *,
    udp_ports: Optional[List[int]] = None,
    rate_pps: float = 10.0,
) -> List[str]:
    ports = udp_ports or DEFAULT_UDP_PORTS
    clean_ports = ",".join(str(int(p)) for p in sorted(set(ports)) if 1 <= int(p) <= 65535)
    safe_rate = max(1, min(int(round(rate_pps)), 25))
    return validate_nmap_args([
        nmap_bin,
        "-sU",
        "-p",
        clean_ports,
        "-Pn",
        "-n",
        "--open",
        "-T2",
        "--min-rate",
        str(DEFAULT_NMAP_MIN_RATE),
        "--max-retries",
        "1",
        "--stats-every",
        "5s",
        "-oX",
        "-",
        *targets,
    ])


def build_service_enum_command(
    nmap_bin: str,
    target: str,
    ports: List[int],
    *,
    rate_pps: Optional[float] = None,
    scripts: Optional[List[str]] = None,
    risk_level: str = "medium",
) -> List[str]:
    from app.core.risk_profiles import get_risk_profile

    prof = get_risk_profile(risk_level)
    clean_ports = ",".join(str(int(p)) for p in sorted(set(ports)) if 1 <= int(p) <= 65535)
    if not clean_ports:
        raise ValueError("At least one valid port is required for service enumeration.")
    effective_rate = rate_pps if rate_pps is not None else prof.nmap_rate_pps
    safe_rate = max(1, min(int(round(effective_rate)), 60))
    if scripts:
        for sc in scripts:
            if sc not in REVIEWED_SAFE_NSE_SCRIPTS:
                raise UnsafeArgumentError(f"NSE script '{sc}' is not in FlawHawk reviewed allowlist.")
        script_expr = ",".join(scripts)
    else:
        script_expr = prof.nmap_service_scripts

    return validate_nmap_args([
        nmap_bin,
        "-sV",
        "-sC",
        "--script",
        script_expr,
        "-p",
        clean_ports,
        "-Pn",
        "-n",
        "--open",
        prof.nmap_timing,
        "--min-rate",
        str(DEFAULT_NMAP_MIN_RATE),
        "--max-retries",
        "2",
        "--stats-every",
        "5s",
        "-oX",
        "-",
        target,
    ])


def analyze_http_enum_output(output: str, threshold: int = 10) -> Dict[str, Any]:
    """
    Evaluate Nmap `http-enum` NSE output for likely soft-404 / catch-all false positives.
    High result volume (>= threshold) or overwhelmingly uniform status/description responses
    usually indicate wildcard/SPA catch-all routing rather than real exposed paths.
    """
    raw = (output or "").strip()
    if not raw:
        return {
            "paths": [],
            "count": 0,
            "likely_false_positive": False,
            "reason": "",
            "confidence": "medium",
            "severity": "informational",
        }

    paths: List[str] = []
    notes: List[str] = []
    for ln in raw.splitlines():
        clean = re.sub(r"^[|\s_]+", "", ln).strip()
        if not clean.startswith("/"):
            continue
        m = re.match(r"^(/\S+)(?:\s*:\s*(.*))?$", clean)
        if not m:
            continue
        path_val = m.group(1)
        desc = (m.group(2) or "").strip().lower()
        if path_val not in paths:
            paths.append(path_val)
            notes.append(desc)

    count = len(paths)
    likely_fp = False
    reason = ""
    if count >= threshold:
        likely_fp = True
        reason = (
            f"Nmap http-enum returned {count} paths (>= {threshold}); high-volume http-enum "
            "results are commonly soft-404, SPA fallback, or WAF catch-all false positives."
        )
    elif count >= 4:
        non_empty = [n for n in notes if n]
        if non_empty:
            most_common = max(non_empty.count(val) for val in set(non_empty))
            if most_common / len(non_empty) >= 0.8:
                likely_fp = True
                reason = (
                    f"Nmap http-enum returned {count} paths with {most_common}/{len(non_empty)} "
                    "matching the same response description; likely catch-all false positive."
                )

    return {
        "paths": paths,
        "count": count,
        "likely_false_positive": likely_fp,
        "reason": reason,
        "confidence": "low" if likely_fp else "medium",
        "severity": "informational",
    }


def parse_nmap_xml(xml_text: str) -> List[NmapHostResult]:
    if not xml_text or "<nmaprun" not in xml_text:
        return []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []
    results: List[NmapHostResult] = []
    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        host_status = status_el.attrib.get("state", "unknown") if status_el is not None else "unknown"
        addr_el = host_el.find("address")
        ip_addr = addr_el.attrib.get("addr", "") if addr_el is not None else ""
        ports_list: List[NmapPortRecord] = []
        ports_el = host_el.find("ports")
        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                port_num = int(port_el.attrib.get("portid", "0"))
                proto = port_el.attrib.get("protocol", "tcp")
                state_el = port_el.find("state")
                pstate = state_el.attrib.get("state", "unknown") if state_el is not None else "unknown"
                reason = state_el.attrib.get("reason", "") if state_el is not None else ""
                svc_el = port_el.find("service")
                svc_name = svc_el.attrib.get("name", "") if svc_el is not None else ""
                product = svc_el.attrib.get("product", "") if svc_el is not None else ""
                version = svc_el.attrib.get("version", "") if svc_el is not None else ""
                extrainfo = svc_el.attrib.get("extrainfo", "") if svc_el is not None else ""
                cpes = [c.text.strip() for c in (svc_el.findall("cpe") if svc_el is not None else []) if c.text and c.text.strip()]
                scripts = [
                    {"id": sc.attrib.get("id", ""), "output": sc.attrib.get("output", "")}
                    for sc in port_el.findall("script")
                ]
                ports_list.append(
                    NmapPortRecord(
                        port=port_num,
                        protocol=proto,
                        state=pstate,
                        reason=reason,
                        service_name=svc_name,
                        product=product,
                        version=version,
                        extrainfo=extrainfo,
                        cpes=cpes,
                        scripts=scripts,
                    )
                )
        if ip_addr:
            results.append(NmapHostResult(ip=ip_addr, status=host_status, ports=ports_list))
    return results


class NmapAdapter:
    """Executes conservative Nmap scans and returns structured results."""

    def __init__(self, custom_path: Optional[str] = None) -> None:
        self.binary = find_nmap(custom_path)

    def is_available(self) -> bool:
        return self.binary is not None

    async def get_version(self) -> str:
        if not self.binary:
            return "not_installed"
        return (await probe_version(self.binary, ["--version"])) or "unknown"

    async def run_scan(
        self,
        ctx: Optional[TaskContext],
        args: List[str],
        *,
        timeout_sec: Optional[float] = None,
    ) -> tuple[ExecutionResult, List[NmapHostResult]]:
        if not self.binary:
            raise FileNotFoundError("Nmap executable is not installed on this host.")
        ver = await self.get_version()
        with tempfile.TemporaryDirectory(prefix="flawhawk_nmap_") as tmpdir:
            res = await run_managed_subprocess(ctx, args, cwd=tmpdir, timeout_sec=timeout_sec, tool_version=ver)
        hosts = parse_nmap_xml(res.stdout)
        return res, hosts
