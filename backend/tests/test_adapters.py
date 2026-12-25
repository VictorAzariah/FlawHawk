"""Unit tests for external tool adapters, argument safety guardrails, parsers, and ToolManager."""

from __future__ import annotations

import pytest

from app.adapters.base import UnsafeArgumentError
from app.adapters.endpoint_galaxy import build_passive_endpoint_galaxy_command
from app.adapters.nmap_adapter import (
    build_service_enum_command,
    build_tcp_full_command,
    build_udp_important_command,
    parse_nmap_xml,
    validate_nmap_args,
)
from app.adapters.nuclei_adapter import build_safe_nuclei_command, parse_nuclei_jsonl
from app.adapters.path_discovery import build_safe_pathplunderer_command
from app.adapters.tool_manager import ToolManager
from app.adapters.trivy_adapter import build_trivy_command, parse_trivy_json
from app.config import detect_common_wordlist


def test_nmap_command_builders_and_xml_parser():
    tcp_cmd = build_tcp_full_command("nmap", ["127.0.0.1"], rate_pps=10.0, use_syn=False)
    assert "-p-" in tcp_cmd
    assert "-sT" in tcp_cmd
    assert "--min-rate" in tcp_cmd and "140" in tcp_cmd
    assert "--max-rate" not in tcp_cmd

    udp_cmd = build_udp_important_command("nmap", ["127.0.0.1"], udp_ports=[53, 161])
    assert "-sU" in udp_cmd and "53,161" in udp_cmd
    assert "--min-rate" in udp_cmd and "140" in udp_cmd and "--max-rate" not in udp_cmd

    svc_cmd = build_service_enum_command("nmap", "127.0.0.1", [80, 443])
    assert "-sV" in svc_cmd and "-sC" in svc_cmd
    assert "(default or safe or vuln) and not (dos or exploit or brute)" in " ".join(svc_cmd)
    assert "-T3" in svc_cmd and "--min-rate" in svc_cmd and "140" in svc_cmd and "--max-rate" not in svc_cmd

    svc_low = build_service_enum_command("nmap", "127.0.0.1", [80, 443], risk_level="low")
    assert "(default or safe or vuln) and not (dos or exploit or brute)" in " ".join(svc_low)

    with pytest.raises(UnsafeArgumentError):
        validate_nmap_args(["nmap", "--script", "exploit", "127.0.0.1"])
    with pytest.raises(UnsafeArgumentError):
        validate_nmap_args(["nmap", "--script", "brute", "127.0.0.1"])
    with pytest.raises(UnsafeArgumentError):
        validate_nmap_args(["nmap", "--script", "dos", "127.0.0.1"])

    from app.adapters.nmap_adapter import analyze_http_enum_output
    fp_many = analyze_http_enum_output(
        "\n".join(f"  /path{i}/: Possible admin folder" for i in range(12))
    )
    assert fp_many["likely_false_positive"] is True
    assert fp_many["count"] == 12
    assert fp_many["confidence"] == "low"
    assert fp_many["severity"] == "informational"

    fp_uniform = analyze_http_enum_output(
        "  /admin/: Potentially interesting folder\n"
        "  /login/: Potentially interesting folder\n"
        "  /backup/: Potentially interesting folder\n"
        "  /test/: Potentially interesting folder\n"
    )
    assert fp_uniform["likely_false_positive"] is True

    fp_few = analyze_http_enum_output(
        "  /robots.txt: Robots file\n"
        "  /.git/HEAD: Git repo exposed\n"
    )
    assert fp_few["likely_false_positive"] is False
    assert fp_few["count"] == 2

    sample_xml = """<?xml version="1.0"?>
    <nmaprun>
      <host>
        <status state="up"/>
        <address addr="127.0.0.1" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="8080">
            <state state="open" reason="syn-ack"/>
            <service name="http" product="nginx" version="1.24.0"/>
          </port>
          <port protocol="udp" portid="161">
            <state state="open|filtered" reason="no-response"/>
            <service name="snmp"/>
          </port>
        </ports>
      </host>
    </nmaprun>"""
    hosts = parse_nmap_xml(sample_xml)
    assert len(hosts) == 1
    assert hosts[0].ports[0].port == 8080
    assert hosts[0].ports[0].product == "nginx"
    assert hosts[0].ports[1].state == "open|filtered"


def test_nuclei_safe_tags_and_jsonl_parser():
    cmd_default = build_safe_nuclei_command("nuclei", "http://127.0.0.1:8080")
    assert "-tags" not in cmd_default
    assert "-etags" in cmd_default
    etags_default = cmd_default[cmd_default.index("-etags") + 1]
    assert etags_default == "dos,exploit,bruteforce,brute-force"
    assert "-rl" not in cmd_default

    cmd_low = build_safe_nuclei_command("nuclei", "http://127.0.0.1:8080", risk_level="low")
    assert "-tags" in cmd_low
    assert "-etags" in cmd_low
    etags_low = cmd_low[cmd_low.index("-etags") + 1]
    assert "dos" in etags_low and "exploit" in etags_low and "bruteforce" in etags_low
    assert "-rl" in cmd_low and "1" in cmd_low

    with pytest.raises(UnsafeArgumentError):
        build_safe_nuclei_command("nuclei", "http://127.0.0.1:8080", tags=["exploit"])

    jsonl = '{"template-id":"http-missing-security-headers","info":{"name":"Missing Security Headers","severity":"info","description":"Missing CSP","tags":["misconfig"]},"host":"http://127.0.0.1:8080","matched-at":"http://127.0.0.1:8080"}'
    recs = parse_nuclei_jsonl(jsonl)
    assert len(recs) == 1
    assert recs[0].template_id == "http-missing-security-headers"


def test_pathplunderer_and_endpoint_galaxy_safe_commands():
    cmd = build_safe_pathplunderer_command(
        "PathPlunderer.py", "http://127.0.0.1:8080", "common.txt", "out.txt", rate_limit_rps=2.0, threads=2
    )
    assert "-m" in cmd and "dir" in cmd
    assert "--no-recurse" in cmd
    assert "--no-crawl" in cmd
    assert "--rate-limit" in cmd
    assert "--bypass-403" not in cmd
    assert "--secrets" not in cmd

    eg_cmd = build_passive_endpoint_galaxy_command("endpoint_galaxy.py", "example.com", "Example Corp")
    assert "--no-external-tools" in eg_cmd
    assert "--no-bruteforce" in eg_cmd
    assert "--no-zone-transfer" in eg_cmd


def test_trivy_parser_and_tool_manager():
    cmd = build_trivy_command("trivy", "fs", ".")
    assert cmd == ["trivy", "fs", "--format", "json", "--quiet", "."]
    sample = '{"Results":[{"Target":"requirements.txt","Vulnerabilities":[{"VulnerabilityID":"CVE-2024-0001","Title":"Test Vuln","Severity":"HIGH","PkgName":"demo","InstalledVersion":"1.0","FixedVersion":"1.1"}]}]}'
    recs = parse_trivy_json(sample)
    assert len(recs) == 1
    assert recs[0].vuln_id == "CVE-2024-0001"


@pytest.mark.asyncio
async def test_tool_manager_and_wordlist_detection():
    tm = ToolManager()
    summary = await tm.check_all()
    assert len(summary["tools"]) >= 7
    wl = detect_common_wordlist()
    assert wl["exists"] == "true"
    assert wl["path"] is not None
