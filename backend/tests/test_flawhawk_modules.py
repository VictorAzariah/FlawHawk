"""
Comprehensive tests for FlawHawk v1.0 enhancements:
- Deterministic rule-based severity & OWASP mapping without AI
- Network service misconfiguration checks on non-standard ports via local 127.0.0.1 mock protocol sockets
- Explicit SNMP guard (no community guessing)
- Bundled PathPlunderer v4.3 execution & fallback to builtin_safe_dir
- Bundled EndpointGalaxy v4.2.0 passive adapter & command builder
- Nmap Profile A / Profile B & reviewed NSE script allowlist
- Pre-Scan Checklist, Scan Profiles, Validated Custom Command Preview
- BruteForce approval gates & policy enforcement
- RedTeam passive-first review queue
- AI 3-provider config, master AI disable, qwen3.5:2b config
- Docker health API & CLI --doctor / updater check
"""

from __future__ import annotations

import socket
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Tuple

import pytest
from fastapi.testclient import TestClient

from app.adapters.endpoint_galaxy import EndpointGalaxyAdapter
from app.adapters.nmap_adapter import build_tcp_profile_command
from app.adapters.path_discovery import DirectoryDiscoveryService
from app.cli import main as cli_main
from app.core.severity_engine import evaluate_deterministic_severity, map_owasp_category
from app.main import create_app
from app.models.schemas import ScopePolicy
from app.services.network_assessor import NetworkAssessor, probe_snmp_explicit


def _start_tcp_mock(handler_fn) -> Tuple[int, threading.Event, threading.Thread]:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    srv.settimeout(0.25)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def _loop() -> None:
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                with conn:
                    handler_fn(conn)
            except Exception:
                pass
        srv.close()

    t = threading.Thread(target=_loop, daemon=True)
    t.start()
    return port, stop, t


def test_deterministic_severity_and_owasp_mapping_no_ai():
    # Zero evidence cannot stay high/critical
    sev, reason = evaluate_deterministic_severity("critical", evidence="", confidence="high")
    assert sev == "informational"
    assert "zero" in reason.lower()

    # Low confidence cannot stay critical
    sev2, _ = evaluate_deterministic_severity("critical", evidence="X" * 40, confidence="low")
    assert sev2 == "high"

    # High confidence + CVSS >= 9.0 + solid evidence => critical
    sev3, _ = evaluate_deterministic_severity(
        "medium",
        evidence="Verified vulnerable OpenSSL heartbeat response length mismatch observed.",
        confidence="high",
        cvss=9.8,
        cve="CVE-2014-0160",
    )
    assert sev3 == "critical"

    assert map_owasp_category("CWE-327", "SSH Weak Ciphers") == "A02:2021-Cryptographic Failures"
    assert map_owasp_category("CWE-287", "LDAP Anonymous Bind") == "A07:2021-Identification and Authentication Failures"
    assert map_owasp_category("CWE-693", "Missing HSTS Header") == "A05:2021-Security Misconfiguration"


@pytest.mark.asyncio
async def test_network_assessor_protocol_posture_on_non_standard_ports(isolated_container):
    # 1. Mock SSH offering weak KEX + CBC cipher + hmac-sha1
    def _ssh_mock(conn: socket.socket) -> None:
        conn.sendall(b"SSH-2.0-MockSSHD_1.0\r\n")
        conn.recv(256)
        def _nl(items: list[str]) -> bytes:
            raw = ",".join(items).encode("ascii")
            return struct.pack(">I", len(raw)) + raw
        payload = (
            b"\x14"
            + b"\x00" * 16
            + _nl(["diffie-hellman-group1-sha1"])
            + _nl(["ssh-rsa"])
            + _nl(["aes128-cbc"])
            + _nl(["aes128-cbc"])
            + _nl(["hmac-sha1"])
            + _nl(["hmac-sha1"])
        )
        pkt = struct.pack(">I", len(payload) + 1) + b"\x00" + payload
        conn.sendall(pkt)

    # 2. Mock FTP without AUTH TLS and accepting anonymous
    def _ftp_mock(conn: socket.socket) -> None:
        conn.sendall(b"220 MockFTPd ready\r\n")
        while True:
            cmd = conn.recv(256).decode("ascii", errors="ignore").upper()
            if not cmd:
                break
            if "FEAT" in cmd:
                conn.sendall(b"211-Features:\r\n UTF8\r\n211 End\r\n")
            elif "USER" in cmd:
                conn.sendall(b"331 Anonymous login ok, send email as password.\r\n")
            elif "PASS" in cmd:
                conn.sendall(b"230 Login successful.\r\n")
            elif "QUIT" in cmd:
                conn.sendall(b"221 Goodbye.\r\n")
                break

    # 3. Mock LDAP accepting anonymous BindResponse resultCode=0
    def _ldap_mock(conn: socket.socket) -> None:
        conn.recv(512)
        conn.sendall(bytes.fromhex("300c02010161070a010004000400"))

    # 4. Mock SMB2 Negotiate Response with SecurityMode=0x01 (signing enabled, NOT required)
    def _smb_mock(conn: socket.socket) -> None:
        conn.recv(1024)
        hdr = b"\xfeSMB\x40\x00" + (b"\x00" * 58)
        body = b"\x41\x00" + b"\x01\x00" + b"\x02\x02" + (b"\x00" * 30)
        msg = hdr + body
        conn.sendall(struct.pack(">I", len(msg)) + msg)

    ssh_port, ssh_stop, _ = _start_tcp_mock(_ssh_mock)
    ftp_port, ftp_stop, _ = _start_tcp_mock(_ftp_mock)
    ldap_port, ldap_stop, _ = _start_tcp_mock(_ldap_mock)
    smb_port, smb_stop, _ = _start_tcp_mock(_smb_mock)

    try:
        app = create_app(container=isolated_container)
        with TestClient(app) as client:
            pid = client.post(
                "/api/projects",
                json={"name": "NetAuditTest", "description": "", "notes": "", "scope": ScopePolicy(authorized_ips=["127.0.0.1"]).model_dump()},
            ).json()["id"]

        assessor = NetworkAssessor(isolated_container.scope_engine, isolated_container.rate_governor)
        # Deliberately pass non-standard ephemeral ports with service hints!
        res = await assessor.audit_targets(
            None,
            pid,
            ["127.0.0.1"],
            ports=[ssh_port, ftp_port, ldap_port, smb_port],
            service_map={ssh_port: "ssh", ftp_port: "ftp", ldap_port: "ldap", smb_port: "microsoft-ds"},
            checks=["ssh", "ftp", "ldap", "smb", "snmp"],
        )
        assert len(res) == 1
        titles = {f["title"] for f in res[0]["findings"]}
        assert any("SSH Weak Cryptographic Algorithms" in t and str(ssh_port) in t for t in titles)
        assert any("Anonymous FTP Login" in t and str(ftp_port) in t for t in titles)
        assert any("FTP Service Without AUTH TLS" in t and str(ftp_port) in t for t in titles)
        assert any("LDAP Anonymous Bind Permitted" in t and str(ldap_port) in t for t in titles)
        assert any("SMB Message Signing Not Required" in t and str(smb_port) in t for t in titles)

        # Ensure empty SNMP community string is refused (no guessing)
        snmp_guard = probe_snmp_explicit("127.0.0.1", community="")
        assert snmp_guard["checked"] is False
        assert "guessing disabled" in snmp_guard["reason"].lower()
    finally:
        ssh_stop.set()
        ftp_stop.set()
        ldap_stop.set()
        smb_stop.set()


@pytest.mark.asyncio
async def test_directory_discovery_pathplunderer_and_fallback(isolated_container, tmp_path):
    class _DirHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return
        def do_GET(self):
            if self.path in ("/", "/robots.txt", "/admin"):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"OK_ENDPOINT_CONTENT")
                return
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"NOT_FOUND")

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _DirHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    wl = tmp_path / "mini_words.txt"
    wl.write_text("robots.txt\nadmin\nmissing123\n", encoding="utf-8")

    try:
        svc = DirectoryDiscoveryService(isolated_container.rate_governor)
        # 1. Real bundled PathPlunderer v4.3 execution against 127.0.0.1 HTTP server
        res_pp = await svc.discover(
            None,
            f"http://127.0.0.1:{port}",
            preference="pathplunderer",
            custom_wordlist=str(wl),
            rate_limit_rps=20.0,
            threads=1,
        )
        assert res_pp["tool_used"] == "pathplunderer"
        found_paths = {e.path for e in res_pp["endpoints"]}
        assert "/robots.txt" in found_paths or "/admin" in found_paths

        # 2. Verify automatic fallback when PathPlunderer raises an error
        async def _boom(*args, **kwargs):
            raise RuntimeError("Simulated PathPlunderer failure")

        svc._run_internal_pathplunderer = _boom  # type: ignore[method-assign]
        res_fb = await svc.discover(
            None,
            f"http://127.0.0.1:{port}",
            preference="auto",
            custom_wordlist=str(wl),
            rate_limit_rps=20.0,
            threads=1,
        )
        assert res_fb["attempts"][0]["tool"] == "pathplunderer"
        assert res_fb["attempts"][0]["status"] == "failed"
        assert res_fb["tool_used"] in ("gobuster", "feroxbuster", "builtin_safe_dir")
        assert any(e.path == "/robots.txt" for e in res_fb["endpoints"])
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.asyncio
async def test_endpoint_galaxy_and_nmap_profiles():
    eg = EndpointGalaxyAdapter()
    assert eg.is_available() is True
    ver = await eg.get_version()
    assert ver == "4.12.0"

    prof_a = build_tcp_profile_command("nmap", ["127.0.0.1"], profile="default_ports", use_syn=False)
    prof_b = build_tcp_profile_command("nmap", ["127.0.0.1"], profile="all_ports", use_syn=False)
    assert "-p-" not in prof_a and "--top-ports" in prof_a
    assert "-p-" in prof_b


def test_checklist_profiles_bruteforce_gates_redteam_ai_docker_and_cli(isolated_container):
    app = create_app(container=isolated_container)
    with TestClient(app) as client:
        pid = client.post(
            "/api/projects",
            json={
                "name": "FlawHawkFullAPI",
                "description": "",
                "notes": "",
                "scope": ScopePolicy(authorized_ips=["127.0.0.1"], authorized_domains=["lab.local"]).model_dump(),
            },
        ).json()["id"]

        # Checklist + default seeded Scan Profiles
        chk = client.get("/api/checklist").json()
        assert len(chk["checklist"]) >= 8
        profs = client.get("/api/profiles").json()
        assert any(p["id"] == "prof-redteam" for p in profs)

        # Create + delete custom profile
        created_prof = client.post(
            "/api/profiles",
            json={"name": "Custom Fast Lab", "description": "Lab profile", "profile_type": "custom", "config": {"rate": 5}},
        )
        assert created_prof.status_code == 200
        assert client.delete(f"/api/profiles/{created_prof.json()['id']}").status_code == 200

        # Validated Custom Command Preview + shell injection rejection
        prev = client.post(
            "/api/tools/preview-command",
            json={"tool": "nmap", "project_id": pid, "target": "127.0.0.1", "options": {"profile": "all_ports", "rate_limit_rps": 5}},
        )
        assert prev.status_code == 200
        assert "-p-" in prev.json()["argv"]
        bad_prev = client.post(
            "/api/tools/preview-command",
            json={"tool": "nmap", "target": "127.0.0.1; whoami", "options": {}},
        )
        assert bad_prev.status_code == 400

        # Brute Force module approval gates & policy
        bf_pol = client.get("/api/scans/bruteforce/policy").json()
        assert bf_pol["automated_credential_guessing_enabled"] is False
        assert bf_pol["hydra_medusa_execution_supported"] is False
        bf_unapproved = client.post(
            "/api/scans/bruteforce",
            json={"project_id": pid, "target_url": "http://127.0.0.1:8080", "operation": "auth_posture", "explicit_approval": False},
        )
        assert bf_unapproved.status_code == 400

        # AI 3 providers + qwen3.5:2b + master disable toggle
        ai_cfg = client.put(
            "/api/ai/config",
            json={
                "master_ai_disabled": True,
                "provider": "builtin_qwen",
                "builtin_qwen_model": "qwen3.5:2b",
            },
        ).json()
        assert ai_cfg["master_ai_disabled"] is True
        assert ai_cfg["builtin_qwen_model"] == "qwen3.5:2b"
        blocked_chat = client.post("/api/ai/chat", json={"task_type": "chat", "question": "Explain HSTS"})
        assert blocked_chat.status_code == 400

        # Docker health status endpoint works gracefully whether daemon is up or stopped
        dk = client.get("/api/docker/status")
        assert dk.status_code == 200
        assert "docker_available" in dk.json()
        assert "resources" in dk.json()

        # RedTeam workflow respects passive scope first & puts discovered asset in unverified queue
        # Avoid invoking multi-minute external internet recon binaries against fake `lab.local` in unit tests
        from unittest.mock import patch
        from app.adapters import additional_tools as _add_tools

        real_find = _add_tools._find

        def _skip_external_domain_recon(names, custom_path=None):
            if any(n in ("subfinder", "amass", "dnsx") for n in names):
                return None
            return real_find(names, custom_path)

        with patch("app.services.scan_orchestrator._find", side_effect=_skip_external_domain_recon):
            rt = client.post(
                "/api/scans/redteam",
                json={"project_id": pid, "primary_domain": "lab.local", "company_name": "Lab Corp", "use_endpoint_galaxy": False},
            )
            assert rt.status_code == 200
            rt_tid = rt.json()["task_ids"][0]
            for _ in range(280):
                st = client.get(f"/api/tasks/{rt_tid}").json()["status"]
                if st in ("completed", "failed", "cancelled"):
                    break
                time.sleep(0.15)
            assert client.get(f"/api/tasks/{rt_tid}").json()["status"] == "completed"

    # Verify CLI --version and --doctor flags execute cleanly
    assert cli_main(["--version"]) == 0
    assert cli_main(["--doctor"]) == 0
