"""
Optional Web Reconnaissance Tools (httpx, OWASP ZAP baseline/passive, CMS hygiene checks)
and Validated Custom Command Preview Builder.
"""

from __future__ import annotations

import platform
import re
import shlex
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin

import httpx

from app.adapters.api_tools import find_pynt, find_schemathesis
from app.adapters.base import UnsafeArgumentError, format_command_display, probe_version, run_managed_subprocess
from app.adapters.endpoint_galaxy import build_passive_endpoint_galaxy_command, find_endpoint_galaxy
from app.adapters.kiterunner_adapter import default_api_wordlist
from app.adapters.nmap_adapter import build_tcp_profile_command, find_nmap
from app.adapters.nuclei_adapter import build_safe_nuclei_command, find_nuclei
from app.adapters.path_discovery import (
    build_safe_feroxbuster_command,
    build_safe_gobuster_command,
    build_safe_pathplunderer_command,
    find_feroxbuster,
    find_gobuster,
    find_pathplunderer,
)
from app.adapters.trivy_adapter import build_trivy_command, find_trivy
from app.adapters.prowler_adapter import build_prowler_command, find_prowler
from app.config import detect_common_wordlist, find_executable
from app.core.task_engine import TaskContext

_FORBIDDEN_CUSTOM_FLAGS = {
    "--dump", "--dump-all", "--os-shell", "--os-pwn", "--sql-shell", "--brute",
    "--ddos", "--dos", "-oS", "--exploit", "--eval",
}


def split_safe_custom_args(raw_args: str) -> List[str]:
    """Parse user-entered optional tool flags safely without shell metacharacters or destructive switches."""
    clean = (raw_args or "").strip()
    if not clean:
        return []
    if any(ch in clean for ch in (";", "&", "|", "`", "$", "\n", "\r", ">", "<")):
        raise UnsafeArgumentError("Shell metacharacters (`;`, `&`, `|`, `` ` ``, `$`, `<`, `>`) are forbidden in optional arguments.")
    try:
        tokens = shlex.split(clean)
    except ValueError as exc:
        raise UnsafeArgumentError(f"Malformed custom command flags: {exc}") from exc
    for tok in tokens:
        low = tok.lower().split("=")[0]
        if low in _FORBIDDEN_CUSTOM_FLAGS:
            raise UnsafeArgumentError(f"Disallowed destructive/exploit flag rejected: {tok}")
    return tokens


TOOL_COMMAND_PRESETS: Dict[str, List[Dict[str, Any]]] = {
    "nmap": [
        {"id": "light", "label": "Light (Top 1000 Safe)", "description": "Conservative -T2 top 1000 TCP scan at 10 pps", "options": {"profile": "default_ports", "rate_limit_rps": 10}, "extra_args": []},
        {"id": "normal", "label": "Normal (Default + Service Enum)", "description": "Standard -T2/-sV -sC service version discovery", "options": {"profile": "default_ports", "rate_limit_rps": 15}, "extra_args": ["-sV", "-sC"]},
        {"id": "aggressive", "label": "Aggressive (All 65535 Ports, Safe Vuln NSE)", "description": "Full -p- port sweep with safe vuln NSE checks excluding brute/dos/exploit (-T3)", "options": {"profile": "all_ports", "rate_limit_rps": 25}, "extra_args": ["-sV", "--script", "(default or safe or vuln) and not (dos or exploit or brute)"]},
    ],
    "nuclei": [
        {"id": "light", "label": "Light (Default Templates @ 3 rps)", "description": "Default `nuclei -u` vulnerability templates (excludes dos/exploit/brute/fuzz) at 3 req/s", "options": {"risk_level": "low", "rate_limit_rps": 3}, "extra_args": []},
        {"id": "normal", "label": "Normal (Default Templates @ 10 rps)", "description": "Default `nuclei -u` vulnerability templates (excludes dos/exploit/brute/fuzz) at 10 req/s", "options": {"risk_level": "medium", "rate_limit_rps": 10}, "extra_args": []},
        {"id": "aggressive", "label": "Aggressive (Default Templates @ 15 rps)", "description": "Default `nuclei -u` vulnerability templates (excludes dos/exploit/brute) at 15 req/s", "options": {"risk_level": "high", "rate_limit_rps": 15}, "extra_args": ["-stats"]},
        {"id": "cve_lookup", "label": "Specific CVE Check (-id)", "description": "Test a specific CVE template (`-id CVE-YYYY-NNNN`)", "options": {"risk_level": "medium", "rate_limit_rps": 5}, "extra_args": ["-id", "CVE-2024-6387"]},
    ],
    "pathplunderer": [
        {"id": "light", "label": "Light (common.txt @ 2 rps)", "description": "Rate-limited common.txt discovery without recursion", "options": {"rate_limit_rps": 2, "threads": 1}, "extra_args": []},
        {"id": "normal", "label": "Normal (common.txt + Extensions)", "description": "Standard PathPlunderer run with backup/config suffixes", "options": {"rate_limit_rps": 4, "threads": 2}, "extra_args": ["-e", "php,html,json,txt"]},
        {"id": "aggressive", "label": "Aggressive (Fast Bounded Sweep)", "description": "Higher concurrency bounded directory sweep", "options": {"rate_limit_rps": 8, "threads": 4}, "extra_args": ["-e", "php,bak,old,env,json,yml"]},
        {"id": "wayback", "label": "Wayback Archive (--wayback)", "description": "Query historical Wayback URLs alongside PathPlunderer discovery", "options": {"rate_limit_rps": 3, "threads": 2}, "extra_args": ["--wayback"]},
    ],
    "katana": [
        {"id": "light", "label": "Light (Depth 1 Passive JS)", "description": "Shallow depth-1 origin-locked crawl", "options": {"depth": 1, "rate_limit_rps": 2}, "extra_args": []},
        {"id": "normal", "label": "Normal (Depth 2 + JS)", "description": "Standard scope-locked JS and endpoint crawl", "options": {"depth": 2, "rate_limit_rps": 3}, "extra_args": []},
        {"id": "aggressive", "label": "Aggressive (Depth 4 + Forms)", "description": "Deep origin-locked crawl including form extraction", "options": {"depth": 4, "rate_limit_rps": 6}, "extra_args": ["-fx"]},
        {"id": "wayback", "label": "Wayback Archive (-wayback)", "description": "Include known archive endpoints alongside crawl", "options": {"depth": 2, "rate_limit_rps": 3}, "extra_args": ["-known-files", "all"]},
    ],
    "kiterunner": [
        {"id": "light", "label": "Light (routes-small.kite @ 1 conn)", "description": "Conservative Kiterunner API probe using bundled routes-small.kite", "options": {"rate_limit_rps": 2}, "extra_args": ["-x", "1"]},
        {"id": "normal", "label": "Normal (routes-small.kite Standard)", "description": "Bundled `routes-small.kite` discovery at balanced concurrency", "options": {"rate_limit_rps": 4}, "extra_args": ["-x", "2"]},
        {"id": "aggressive", "label": "Aggressive (routes-large.kite)", "description": "Higher bounded route throughput using bundled `routes-large.kite`", "options": {"rate_limit_rps": 8, "wordlist": "wordlists/kiterunner/routes-large.kite"}, "extra_args": ["-x", "4", "--timeout", "10s"]},
    ],
    "prowler": [
        {"id": "light", "label": "Light (IaC Critical/High)", "description": "Local Terraform/Dockerfile/K8s scan filtered to critical/high via Trivy backend", "options": {"provider": "iac", "severity": ["critical", "high"]}, "extra_args": []},
        {"id": "normal", "label": "Normal (Full IaC / CSPM)", "description": "Standard Prowler v5 read-only OCSF JSON audit", "options": {"provider": "iac"}, "extra_args": []},
        {"id": "aggressive", "label": "Aggressive (All Checks + Compliance)", "description": "Full non-destructive CSPM audit across all severities", "options": {"provider": "aws", "severity": ["critical", "high", "medium", "low"]}, "extra_args": []},
        {"id": "iac", "label": "IaC Local Repository (Zero Creds)", "description": "Scan local IaC templates & Dockerfiles without cloud keys", "options": {"provider": "iac"}, "extra_args": []},
    ],
}


def find_httpx_bin(custom_path: Optional[str] = None) -> Optional[str]:
    import subprocess

    extras = [Path(custom_path)] if custom_path else []
    extras.extend([
        Path("/usr/bin/httpx-toolkit"),
        Path("/usr/local/bin/httpx"),
        Path.home() / "go" / "bin" / ("httpx.exe" if platform.system() == "Windows" else "httpx"),
    ])
    names_to_try = [["httpx-toolkit"], ["httpx"], ["httpx.exe"]]
    for name_group in names_to_try:
        candidate = find_executable(name_group, extras)
        if not candidate:
            continue
        # Distinguish ProjectDiscovery Go `httpx` from Python's pip `httpx` CLI
        try:
            proc = subprocess.run([candidate, "-version"], capture_output=True, text=True, timeout=3.0)
            combined = (proc.stdout + proc.stderr).lower()
            if "the httpx command line" in combined or "usage: httpx" in combined:
                continue
            if "projectdiscovery" in combined or "current version" in combined or proc.returncode == 0:
                return candidate
        except Exception:
            continue
    return None


def find_zap_bin(custom_path: Optional[str] = None) -> Optional[str]:
    extras = [Path(custom_path)] if custom_path else []
    extras.extend([
        Path("/usr/share/zaproxy/zap.sh"),
        Path("/opt/zaproxy/zap.sh"),
        Path(r"C:\Program Files\ZAP\Zed Attack Proxy\zap.bat"),
    ])
    return find_executable(["zap.sh", "zap-baseline.py", "zaproxy"], extras)


def find_wpscan_bin(custom_path: Optional[str] = None) -> Optional[str]:
    extras = [Path(custom_path)] if custom_path else []
    return find_executable(["wpscan"], extras)


async def run_cms_passive_hygiene(base_url: str, client: httpx.AsyncClient) -> List[Dict[str, Any]]:
    """
    Non-destructive CMS configuration & exposure checks for WordPress and Drupal
    without brute-forcing or exploitation.
    """
    findings: List[Dict[str, Any]] = []
    root = base_url.rstrip("/") + "/"

    # WordPress passive hygiene checks
    try:
        r_wp = await client.get(urljoin(root, "wp-json/wp/v2/users"), follow_redirects=False)
        if r_wp.status_code == 200 and '"slug"' in r_wp.text:
            findings.append({
                "title": "WordPress REST API User Enumeration Exposed",
                "severity": "low",
                "confidence": "high",
                "cwe": "CWE-200",
                "affected_endpoint": urljoin(root, "wp-json/wp/v2/users"),
                "evidence": f"HTTP 200 JSON user list exposed ({len(r_wp.content)} bytes).",
                "description": "The public WordPress REST endpoint exposes registered usernames.",
                "recommended_fix": "Restrict wp/v2/users endpoint to authenticated administrative roles.",
            })
    except httpx.HTTPError:
        pass

    try:
        r_readme = await client.get(urljoin(root, "readme.html"), follow_redirects=False)
        if r_readme.status_code == 200 and "wordpress" in r_readme.text.lower():
            ver_match = re.search(r"Version\s+([0-9.]+)", r_readme.text, re.I)
            findings.append({
                "title": "WordPress Core readme.html Version Disclosure",
                "severity": "informational",
                "confidence": "high",
                "cwe": "CWE-200",
                "affected_endpoint": urljoin(root, "readme.html"),
                "evidence": f"Exposed WordPress readme.html ({ver_match.group(0) if ver_match else 'version metadata'}).",
                "description": "Default WordPress readme.html file discloses installation metadata.",
                "recommended_fix": "Remove or deny external access to default readme.html and license.txt files.",
            })
    except httpx.HTTPError:
        pass

    # Drupal passive hygiene checks
    try:
        r_dr = await client.get(urljoin(root, "CHANGELOG.txt"), follow_redirects=False)
        if r_dr.status_code == 200 and "drupal" in r_dr.text.lower():
            findings.append({
                "title": "Drupal CHANGELOG.txt Version Disclosure",
                "severity": "low",
                "confidence": "high",
                "cwe": "CWE-200",
                "affected_endpoint": urljoin(root, "CHANGELOG.txt"),
                "evidence": f"Exposed Drupal CHANGELOG.txt ({r_dr.text.splitlines()[0][:80]}).",
                "description": "Public Drupal CHANGELOG.txt discloses exact core patch level.",
                "recommended_fix": "Remove CHANGELOG.txt or block access at the web server configuration.",
            })
    except httpx.HTTPError:
        pass

    return findings


def get_tool_presets_catalog() -> Dict[str, List[Dict[str, Any]]]:
    """Return ready-made Light/Normal/Aggressive/(special) command presets for every integrated tool."""
    default_tools = [
        "nmap", "nuclei", "pathplunderer", "endpointgalaxy", "katana", "wapiti", "offat",
        "httpx", "whatweb", "nikto", "testssl", "sslscan", "ssh_audit", "dnsx", "subfinder",
        "sqlmap", "ghauri", "kiterunner", "arjun", "schemathesis", "pynt", "gobuster",
        "feroxbuster", "trivy", "prowler", "zap", "gcloud", "bloodhound_python",
    ]
    out: Dict[str, List[Dict[str, Any]]] = {}
    for t in default_tools:
        if t in TOOL_COMMAND_PRESETS:
            out[t] = TOOL_COMMAND_PRESETS[t]
        else:
            out[t] = [
                {"id": "light", "label": "Light (Conservative)", "description": f"Minimal-impact conservative {t} run", "options": {"rate_limit_rps": 1}, "extra_args": []},
                {"id": "normal", "label": "Normal (Balanced)", "description": f"Recommended default {t} assessment", "options": {"rate_limit_rps": 3}, "extra_args": []},
                {"id": "aggressive", "label": "Aggressive (Thorough Non-DoS)", "description": f"Broader safe non-destructive {t} coverage", "options": {"rate_limit_rps": 6}, "extra_args": []},
            ]
    return out


def build_validated_custom_command(tool: str, target: str, options: Dict[str, Any]) -> Dict[str, Any]:
    """
    Construct a structured, validated argument array for preview/execution.
    Applies ready-made presets (`light`, `normal`, `aggressive`, `wayback`, `cve_lookup`, `full_ports`)
    and optional `custom_args` while blocking shell injection and destructive/exploit flags.
    """
    t = target.strip()
    if not t or any(ch in t for ch in (";", "&", "|", "`", "$", "\n", "\r")):
        raise UnsafeArgumentError("Invalid characters in target.")

    preset_id = str(options.get("preset") or "normal").lower()
    preset_entry = next((p for p in get_tool_presets_catalog().get(tool, []) if p["id"] == preset_id), None)
    eff_opts = {**(preset_entry.get("options", {}) if preset_entry else {}), **options}
    preset_extra = list(preset_entry.get("extra_args", [])) if preset_entry else []
    user_extra = split_safe_custom_args(str(options.get("custom_args") or ""))
    combined_extra = preset_extra + user_extra

    wl = detect_common_wordlist(eff_opts.get("wordlist")).get("path") or "wordlists/pathplunderer/common.txt"
    rate = float(eff_opts.get("rate_limit_rps", 2.0))
    rate = max(0.5, min(rate, 25.0))

    if tool == "nmap":
        b = find_nmap() or "nmap"
        prof = "all_ports" if (eff_opts.get("profile") == "all_ports" or preset_id in ("aggressive", "full_ports")) else "default_ports"
        args = build_tcp_profile_command(b, [t], profile=prof, rate_pps=rate, use_syn=False)
    elif tool == "nuclei":
        b = find_nuclei() or "nuclei"
        r_lvl = str(eff_opts.get("risk_level") or ("low" if preset_id == "light" else ("high" if preset_id == "aggressive" else "medium")))
        args = build_safe_nuclei_command(b, t, rate_limit_rps=min(rate, 8.0), risk_level=r_lvl)
    elif tool == "pathplunderer":
        b = find_pathplunderer() or "pathplunderer"
        args = build_safe_pathplunderer_command(b, t, wl, "pp_out.txt", rate_limit_rps=min(rate, 10.0), threads=min(int(eff_opts.get("threads", 2)), 4))
    elif tool in ("endpointgalaxy", "endpoint_galaxy"):
        b = find_endpoint_galaxy() or "endpointgalaxy"
        args = build_passive_endpoint_galaxy_command(b, t, str(eff_opts.get("company", "")))
    elif tool == "trivy":
        b = find_trivy() or "trivy"
        ttype = str(eff_opts.get("target_type", "fs"))
        args = build_trivy_command(b, ttype, t)
    elif tool == "prowler":
        b = find_prowler() or "prowler"
        prov = str(eff_opts.get("provider") or ("iac" if preset_id in ("light", "normal", "iac") else "aws"))
        args = build_prowler_command(b, prov, target_path=t, severity=eff_opts.get("severity"))
    elif tool == "gobuster":
        b = find_gobuster() or "gobuster"
        args = build_safe_gobuster_command(b, t, wl, rate_limit_rps=min(rate, 10.0))
    elif tool == "feroxbuster":
        b = find_feroxbuster() or "feroxbuster"
        args = build_safe_feroxbuster_command(b, t, wl, rate_limit_rps=min(rate, 10.0))
    elif tool == "httpx":
        b = find_httpx_bin() or "httpx"
        args = [b, "-u", t, "-title", "-tech-detect", "-status-code", "-rl", str(int(max(1, min(rate, 10)))), "-silent", "-json"]
    elif tool == "zap":
        b = find_zap_bin() or "zap-baseline.py"
        args = [b, "-t", t, "-m", "5" if preset_id == "aggressive" else "3", "-I"]
    elif tool == "katana":
        from app.adapters.katana_adapter import build_safe_katana_command, find_katana
        b = find_katana() or "katana"
        args = build_safe_katana_command(b, t, depth=int(eff_opts.get("depth", 2)), rate_limit_rps=min(rate, 10.0))
    elif tool == "wapiti":
        from app.adapters.wapiti_adapter import build_safe_wapiti_command, find_wapiti
        b = find_wapiti() or "wapiti"
        args = build_safe_wapiti_command(b, t, "wapiti.json", modules=eff_opts.get("modules"), approve_intrusive=False)
    elif tool == "offat":
        from app.adapters.offat_adapter import find_offat
        b = find_offat() or "offat"
        args = [b, "-f", str(eff_opts.get("spec_file") or "openapi.json"), "--server", t, "-of", "json", "-o", "offat.json"]
    elif tool == "ssh_audit":
        args = ["ssh-audit", "-j", "-p", str(int(eff_opts.get("port", 22))), t]
    elif tool == "sslscan":
        args = ["sslscan", "--no-colour", f"{t}:{int(eff_opts.get('port', 443))}"]
    elif tool == "testssl":
        t_bin = find_executable(["testssl.sh", "testssl"]) or "testssl"
        args = [t_bin, "--fast", t] if preset_id == "light" else [t_bin, "--severity", "LOW", t]
    elif tool == "nikto":
        args = ["nikto", "-h", t, "-maxtime", "120s" if preset_id == "light" else "240s", "-Format", "json"]
    elif tool == "subfinder":
        args = ["subfinder", "-d", t, "-oJ", "-silent"] + (["-all"] if preset_id == "aggressive" else [])
    elif tool == "dnsx":
        args = ["dnsx", "-l", "domains.txt", "-a", "-aaaa", "-cname", "-mx", "-ns", "-txt", "-resp", "-json", "-silent"]
    elif tool == "whatweb":
        args = ["whatweb", "-a", "3" if preset_id == "aggressive" else "1", "--color=never", "--log-json=whatweb.json", t]
    elif tool == "sqlmap":
        from app.adapters.sqli_adapter import build_safe_sqlmap_command, find_sqlmap
        b = find_sqlmap() or "sqlmap"
        args = build_safe_sqlmap_command(b, t, parameter=str(eff_opts.get("parameter") or ""))
    elif tool == "ghauri":
        from app.adapters.sqli_adapter import build_safe_ghauri_command, find_ghauri
        b = find_ghauri() or "ghauri"
        args = build_safe_ghauri_command(b, t, parameter=str(eff_opts.get("parameter") or ""))
    elif tool == "kiterunner":
        from app.adapters.kiterunner_adapter import build_safe_kiterunner_command, find_kiterunner
        b = find_kiterunner() or "kr"
        kr_wl = str(eff_opts.get("wordlist") or default_api_wordlist(prefer_kite=True) or "wordlists/kiterunner/routes-small.kite")
        args = build_safe_kiterunner_command(b, t, kr_wl, max_conn_per_host=4 if preset_id == "aggressive" else 2)
    elif tool == "arjun":
        args = ["arjun", "-u", t, "-t", "4" if preset_id == "aggressive" else "2", "--rate-limit", str(int(min(rate, 5))), "-oJ", "arjun.json"]
    elif tool == "schemathesis":
        b = find_schemathesis() or "schemathesis"
        args = [b, "run", t, "--checks", "not_a_server_error,status_code_conformance", "--workers", "2" if preset_id == "aggressive" else "1", "--max-examples", "20" if preset_id == "aggressive" else "10"]
    elif tool == "pynt":
        b = find_pynt() or "pynt"
        args = [b, "newman", "--collection", str(eff_opts.get("collection") or "postman_collection.json"), "--no-proxy-export"]
    elif tool == "gcloud":
        args = ["gcloud", "storage", "ls", t]
    elif tool == "bloodhound_python":
        from app.adapters.bloodhound_adapter import build_safe_bloodhound_python_command, find_bloodhound_python
        b = find_bloodhound_python() or "bloodhound-python"
        args = build_safe_bloodhound_python_command(b, domain=t, collection_methods=str(eff_opts.get("collection_methods") or "DCOnly"), output_dir=".")
    elif tool == "amass":
        args = ["amass", "enum", "-passive", "-d", t]
    elif tool == "smbclient":
        args = ["smbclient", "-N", "-L", f"//{t}"]
    elif tool == "rpcclient":
        args = ["rpcclient", "-U", "", "-N", t, "-c", "srvinfo"]
    elif tool == "ldapsearch":
        args = ["ldapsearch", "-x", "-H", f"ldap://{t}", "-s", "base", "-b", ""]
    elif tool == "snmpwalk":
        args = ["snmpwalk", "-v2c", "-c", "<explicit-community>", t]
    elif tool == "showmount":
        args = ["showmount", "-e", t]
    elif tool == "rpcinfo":
        args = ["rpcinfo", "-p", t]
    elif tool == "netexec":
        args = ["nxc", "smb", t]
    elif tool == "enum4linux_ng":
        args = ["enum4linux-ng", "-A", t]
    elif tool == "cloud_enum":
        args = ["cloud_enum", "-k", t, "--disable-brute"]
    elif tool == "lazys3":
        args = ["lazys3-metadata-check", t]
    elif tool == "wpscan":
        args = ["wpscan", "--url", t, "--no-update", "--enumerate", "vp"]
    else:
        raise ValueError(f"Unsupported tool: {tool}")

    if combined_extra:
        args.extend(combined_extra)

    if tool == "nmap":
        from app.adapters.nmap_adapter import validate_nmap_args
        validate_nmap_args(args)

    return {
        "tool": tool,
        "preset": preset_id,
        "argv": args,
        "command_preview": format_command_display(args),
        "safety_enforced": True,
    }
