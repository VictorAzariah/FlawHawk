"""
Comprehensive Test Matrix for FlawHawk Advanced Tool Integration:
- Tool Help & Documentation (`GET /api/tools/help`, `/api/tools/{tool}/help`, subcommands, cache, refresh, missing-tool docs)
- Tool Registry, Clean Version Extraction & Tool Manager Toggles
- Burp Suite Enable/Disable, Connection Test, Dedicated Proxy Routing (HTTP forwarding), REST Issue Correlation & Deduplication
- OWASP OFFAT Static OpenAPI + Source Route Extraction + Approval Gate + Live Lab Run
- Wapiti Safety Module Matrix + JSON Report Parsing + Live Lab Run
- Katana Scope-Locked `-fs fqdn` + JSONL Parsing + Built-in Crawler External-Link Rejection
- Additional Adapters (`httpx`, `whatweb`, `nikto`, `sslscan`, `testssl.sh`, `ssh-audit`, `dnsx`, `subfinder`)
- 20 Non-Destructive Network Protocol Probes on Non-Standard High Loopback Ports (SSH, FTP, LDAP, SMB2, SNMP, RDP, Telnet, VNC, MySQL, PostgreSQL, MSSQL, Redis, Memcached, MongoDB, SMTP, IMAP, POP3, MQTT, AMQP, SIP, Docker HTTP)
- All-Port Web Detection Table (`/api/projects/{id}/ports` filters + manual `/verify-web`) + Mode 2 Auto Pipeline (Nuclei, PathPlunderer common.txt, Gobuster/Feroxbuster fallback) + Evidence & Report Generation
"""

from __future__ import annotations

import asyncio
import json
import socket
import struct
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List

import pytest
from fastapi.testclient import TestClient

from app.adapters.additional_tools import (
    parse_dnsx_jsonl,
    parse_httpx_jsonl,
    parse_nikto_json,
    parse_ssh_audit_json,
    parse_sslscan_xml,
    parse_subfinder_jsonl,
    parse_testssl_json,
    parse_whatweb_json,
)
from app.adapters.base import UnsafeArgumentError, extract_clean_version
from app.adapters.katana_adapter import (
    build_safe_katana_command,
    parse_katana_jsonl,
    run_builtin_scope_crawler,
)
from app.adapters.offat_adapter import (
    OffatAdapter,
    parse_offat_json_output,
    scan_source_routes_static,
)
from app.adapters.path_discovery import (
    DirectoryDiscoveryService,
    build_safe_feroxbuster_command,
    build_safe_gobuster_command,
)
from app.adapters.tool_registry import TOOL_REGISTRY
from app.adapters.wapiti_adapter import (
    WapitiAdapter,
    build_safe_wapiti_command,
    parse_wapiti_json,
    select_wapiti_modules,
)
from app.core.rate_limiter import HostRateGovernor
from app.models.schemas import ScopePolicy
from app.services.network_probes import (
    probe_amqp_banner,
    probe_ftp_posture,
    probe_http_infra_api,
    probe_ldap_anonymous_bind,
    probe_memcached_posture,
    probe_mongodb_posture,
    probe_mqtt_anonymous,
    probe_mssql_prelogin,
    probe_mysql_greeting,
    probe_pop3_imap_posture,
    probe_postgresql_posture,
    probe_rdp_posture,
    probe_redis_posture,
    probe_sip_options,
    probe_smb_posture,
    probe_smtp_posture,
    probe_snmp_explicit,
    probe_ssh_algorithms,
    probe_telnet_banner,
    probe_vnc_rfb,
)


# ---------------------------------------------------------------------------
# Helper Loopback Context Managers (strictly 127.0.0.1 ephemeral ports)
# ---------------------------------------------------------------------------

@contextmanager
def tcp_mock_server(handler_fn: Callable[[socket.socket], None]):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    port = srv.getsockname()[1]
    stop_flag = threading.Event()

    def _serve() -> None:
        srv.settimeout(0.2)
        while not stop_flag.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=_wrap_client, args=(conn,), daemon=True)
            t.start()

    def _wrap_client(conn: socket.socket) -> None:
        try:
            conn.settimeout(3.0)
            handler_fn(conn)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        stop_flag.set()
        try:
            srv.close()
        except OSError:
            pass


def _create_loopback_project(client: TestClient, ports: List[int]) -> str:
    policy = ScopePolicy(
        authorized_ips=["127.0.0.1"],
        authorized_domains=["localhost", "127.0.0.1", "lab.local"],
        permitted_categories=[
            "port_scan",
            "service_enum",
            "web_assessment",
            "directory_discovery",
            "network_audit",
        ],
        max_concurrent_targets=2,
        rate_limit_rps=5.0,
        authorization_notes="Isolated 127.0.0.1 unit/integration lab",
    ).model_dump()
    resp = client.post(
        "/api/projects",
        json={"name": "Advanced Lab Project", "description": "Loopback lab", "scope": policy},
    )
    assert resp.status_code in (200, 201)
    return resp.json()["id"]


# ---------------------------------------------------------------------------
# 1. TOOL HELP MENU, CLEAN VERSION PARSING, TOGGLE & MISSING-TOOL DOCS
# ---------------------------------------------------------------------------

def test_clean_version_extraction_skips_ascii_art_banners():
    banner_katana = """
       __        __
      / /_____ _/ /_____ _____  ____ _
     [INF] Current version: v1.8.0
    """
    assert extract_clean_version(banner_katana) == "[INF] Current version: v1.8.0"

    banner_testssl = """
    #####################################################################
      testssl version 3.2.4 from https://testssl.sh/
    """
    assert "3.2.4" in extract_clean_version(banner_testssl)

    banner_wapiti = "██╗    ██╗\n3.3.6\n"
    assert extract_clean_version(banner_wapiti) == "3.3.6"

    assert extract_clean_version("usage: ssh-audit [-h]\n") == "usage: ssh-audit [-h]"


def test_tool_help_catalog_cache_refresh_subcommands_and_toggle(test_app):
    client = TestClient(test_app)

    cat = client.get("/api/tools/help")
    assert cat.status_code == 200
    items = cat.json()["tools"]
    assert len(items) == len(TOOL_REGISTRY) == 45
    names = {i["name"] for i in items}
    assert {"nmap", "nuclei", "katana", "wapiti", "offat", "httpx", "whatweb", "nikto", "testssl", "sslscan", "ssh_audit", "burpsuite", "schemathesis", "pynt", "gcloud"} <= names

    # Local bundled modules must retrieve genuine Python CLI help without executing scans
    h_pp = client.get("/api/tools/pathplunderer/help?refresh=true")
    assert h_pp.status_code == 200
    d_pp = h_pp.json()
    assert d_pp["cached"] is False
    assert d_pp["help_source"] in ("local", "local_metadata")
    assert len(d_pp["raw_output"]) > 100

    # Subsequent read uses SQLite cache
    h_pp_cached = client.get("/api/tools/pathplunderer/help")
    assert h_pp_cached.status_code == 200
    assert h_pp_cached.json()["cached"] is True

    # Unknown subcommand returns clear 400 error
    bad_sub = client.get("/api/tools/nuclei/help?subcommand=nonexistent")
    assert bad_sub.status_code == 400

    # Valid subcommand works gracefully (returns live help or fallback docs if binary absent)
    good_sub = client.get("/api/tools/netexec/help?subcommand=smb&refresh=true")
    assert good_sub.status_code == 200
    assert "smb" in good_sub.json()["active_subcommand"]
    assert len(good_sub.json()["raw_output"]) > 50

    # Toggle tool enabled/disabled in DB
    t_off = client.post("/api/tools/wapiti/toggle", json={"enabled": False})
    assert t_off.status_code == 200 and t_off.json()["enabled"] is False
    t_on = client.post("/api/tools/wapiti/toggle", json={"enabled": True})
    assert t_on.status_code == 200 and t_on.json()["enabled"] is True


# ---------------------------------------------------------------------------
# 2. BURP SUITE ENABLE/DISABLE, CONNECTION TEST, PROXY ROUTING & REST SYNC
# ---------------------------------------------------------------------------

def test_burp_enable_disable_proxy_forwarding_and_rest_correlation(test_app, tmp_path):
    forwarded_requests: List[Dict[str, Any]] = []
    fake_api_key = "SECRET_BURP_KEY_9988"

    class _MockTargetApp(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_GET(self):
            self.send_response(200)
            self.send_header("Server", "TargetLabApp/2.0")
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"app":"loopback-target","ok":true}')

    class _MockBurpProxyAndRest(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_GET(self):
            # Proxy forwarding case (`GET http://127.0.0.1:<app_port>/api/ping HTTP/1.1`)
            if self.path.startswith("http://127.0.0.1:"):
                forwarded_requests.append({"method": "GET", "path": self.path, "hdrs": dict(self.headers)})
                import httpx as _hx
                r = _hx.get(self.path, timeout=5.0)
                self.send_response(r.status_code)
                self.send_header("X-Burp-Proxied", "true")
                self.send_header("Content-Type", r.headers.get("content-type", "text/plain"))
                self.end_headers()
                self.wfile.write(r.content)
                return
            # REST API root probe (`/<key>/v0.1/`)
            if self.path == f"/{fake_api_key}/v0.1/":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"scan_configurations": ["Audit checks - light"]}).encode())
                return
            # REST API scan task issues (`/<key>/v0.1/scan/7`)
            if self.path == f"/{fake_api_key}/v0.1/scan/7":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                payload = {
                    "issue_events": [
                        {
                            "issue": {
                                "name": "Cleartext submission of session identifier",
                                "origin": f"http://127.0.0.1:{app_port}",
                                "path": "/api/ping",
                                "severity": "medium",
                                "confidence": "certain",
                                "description": "Burp observed cookie sent over plaintext HTTP.",
                                "evidence": "Set-Cookie without Secure",
                                "remediation": "Serve strictly over HTTPS with Secure flag.",
                            }
                        },
                        {
                            "issue": {
                                "name": "Out-of-scope host ignored",
                                "origin": "https://thirdparty.example.com",
                                "path": "/",
                                "severity": "high",
                            }
                        },
                    ]
                }
                self.wfile.write(json.dumps(payload).encode())
                return
            self.send_response(200)
            self.end_headers()

    app_srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockTargetApp)
    app_port = app_srv.server_address[1]
    burp_srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockBurpProxyAndRest)
    burp_port = burp_srv.server_address[1]

    t1 = threading.Thread(target=app_srv.serve_forever, daemon=True)
    t2 = threading.Thread(target=burp_srv.serve_forever, daemon=True)
    t1.start()
    t2.start()

    try:
        client = TestClient(test_app)
        pid = _create_loopback_project(client, [app_port])

        # Disabled by default -> forwarding must fail cleanly
        r_disabled = client.post("/api/burp/forward", json={"project_id": pid, "url": f"http://127.0.0.1:{app_port}/api/ping"})
        assert r_disabled.status_code == 400
        assert "disabled" in r_disabled.json()["detail"].lower()

        # Enable with dedicated proxy + loopback REST API + encrypted secret key
        r_upd = client.put(
            "/api/burp/config",
            json={
                "enabled": True,
                "proxy_host": "127.0.0.1",
                "proxy_port": burp_port,
                "rest_api_url": f"http://127.0.0.1:{burp_port}",
                "api_key": fake_api_key,
            },
        )
        assert r_upd.status_code == 200
        assert r_upd.json()["enabled"] is True
        assert r_upd.json()["has_api_key"] is True
        assert fake_api_key not in json.dumps(r_upd.json())

        # Connection test hits live proxy + REST daemon
        r_test = client.post("/api/burp/test")
        assert r_test.status_code == 200
        dt = r_test.json()
        assert dt["status"] == "connected"
        assert dt["proxy_reachable"] is True
        assert dt["rest_reachable"] is True
        assert dt["rest_mode"] == "rest_api_v0.1_ready"

        # Route authorized HTTP request through dedicated proxy to mock target app
        r_fwd = client.post(
            "/api/burp/forward",
            json={"project_id": pid, "url": f"http://127.0.0.1:{app_port}/api/ping", "method": "GET"},
        )
        assert r_fwd.status_code == 200
        assert r_fwd.json()["forwarded"] is True
        assert r_fwd.json()["status_code"] == 200
        assert len(forwarded_requests) == 1
        assert forwarded_requests[0]["path"] == f"http://127.0.0.1:{app_port}/api/ping"

        # Sync issues from REST API (imports in-scope finding, filters out thirdparty.example.com, deduplicates repeats)
        r_sync1 = client.post("/api/burp/sync-issues", json={"project_id": pid, "scan_task_id": "7"})
        assert r_sync1.status_code == 200
        assert r_sync1.json()["synced"] == 1
        client.post("/api/burp/sync-issues", json={"project_id": pid, "scan_task_id": "7"})
        findings = client.get(f"/api/findings?project_id={pid}").json()
        assert len([f for f in findings if f["detection_tool"] == "burpsuite_rest"]) == 1

        # Logs exist and never expose raw API key
        logs = client.get("/api/burp/logs").json()
        assert len(logs) >= 2
        assert all(fake_api_key not in json.dumps(l) for l in logs)

        # Toggle disabled cleanly
        r_off = client.put("/api/burp/config", json={"enabled": False, "proxy_host": "127.0.0.1", "proxy_port": burp_port})
        assert r_off.status_code == 200 and r_off.json()["enabled"] is False
    finally:
        app_srv.shutdown()
        burp_srv.shutdown()
        app_srv.server_close()
        burp_srv.server_close()


# ---------------------------------------------------------------------------
# 3. OFFAT, WAPITI, KATANA & ADDITIONAL TOOL ADAPTERS (UNIT + LIVE EXECUTION)
# ---------------------------------------------------------------------------

def test_offat_static_analysis_source_routes_and_approval_gate(tmp_path):
    spec = {
        "openapi": "3.0.1",
        "info": {"title": "Lab Orders API", "version": "1.0.0"},
        "paths": {
            "/api/orders": {"post": {"summary": "Create order"}},
            "/api/admin/export": {"get": {"summary": "Export records"}},
        },
    }
    adapter = OffatAdapter()
    # Approval False -> MUST NOT execute live requests, returns static findings cleanly
    res_static = asyncio.run(
        adapter.run_live_assessment(None, spec, "http://127.0.0.1:9999", explicit_approval=False)
    )
    assert res_static["executed_live"] is False
    assert "explicit authorization" in res_static["reason"].lower()
    assert res_static["spec_analysis"]["endpoints_count"] == 2
    assert len(res_static["findings"]) >= 2

    # Source-code API route extractor
    sample_py = tmp_path / "routes.py"
    sample_py.write_text('@router.get("/api/users/{id}")\ndef get_u(): pass\n@app.post("/api/orders")\ndef mk(): pass\n')
    src_res = scan_source_routes_static(str(tmp_path))
    assert len(src_res["routes"]) == 2

    # OFFAT JSON output parser
    offat_json = json.dumps([
        {"test_name": "BOLA Test", "endpoint": "/api/users/2", "method": "GET", "result": False, "status_code": 200}
    ])
    parsed = parse_offat_json_output(offat_json, "http://127.0.0.1:8000")
    assert len(parsed) == 1 and parsed[0]["cwe"] == "CWE-284"


def test_offat_real_cli_execution_against_loopback_api(tmp_path):
    adapter = OffatAdapter()
    if not adapter.is_available():
        pytest.skip("OFFAT CLI binary not installed in current Python env")

    class _MockSwaggerApi(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"items":[{"id":1,"name":"demo"}]}')

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockSwaggerApi)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        spec = {
            "openapi": "3.0.0",
            "info": {"title": "Loopback Fast Test", "version": "1.0"},
            "paths": {"/items": {"get": {"responses": {"200": {"description": "OK"}}}}},
        }
        res = asyncio.run(
            adapter.run_live_assessment(
                None,
                spec,
                f"http://127.0.0.1:{port}",
                explicit_approval=True,
                rate_limit_rps=5.0,
                timeout_sec=45.0,
            )
        )
        assert res["executed_live"] is True
        assert res["execution"] is not None
        assert res["execution"].command and "offat" in res["execution"].command[0].lower()
    finally:
        srv.shutdown()
        srv.server_close()


def test_wapiti_module_safety_and_live_json_execution():
    # Forbidden modules always blocked
    with pytest.raises(UnsafeArgumentError):
        select_wapiti_modules(["http_headers", "exec"])
    with pytest.raises(UnsafeArgumentError):
        select_wapiti_modules(["shellshock"])
    # Injection modules blocked unless approve_intrusive=True
    with pytest.raises(UnsafeArgumentError):
        select_wapiti_modules(["sql"], approve_intrusive=False)
    assert "sql" in select_wapiti_modules(["sql"], approve_intrusive=True)

    # JSON parser verification
    sample_report = json.dumps({
        "vulnerabilities": {
            "Cross Site Scripting": [{"method": "GET", "path": "/search?q=1", "level": 3, "info": "Reflected script"}],
        },
        "anomalies": {
            "HTTP Secure Headers": [{"method": "GET", "path": "/", "level": 1, "info": "CSP header not set"}],
        },
        "classifications": {
            "Cross Site Scripting": {"desc": "Reflected XSS", "sol": "Encode output", "ref": {"OWASP": "https://owasp.org"}},
        },
    })
    parsed = parse_wapiti_json(sample_report, "http://127.0.0.1:8080")
    assert len(parsed) == 2 and parsed[0]["severity"] == "high"

    # Real local Wapiti execution against 127.0.0.1 server if installed
    adapter = WapitiAdapter()
    if not adapter.is_available():
        pytest.skip("Wapiti binary not installed natively in this Python env")

    class _WapitiLab(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_GET(self):
            self.send_response(200)
            self.send_header("Set-Cookie", "sid=test123; Path=/")
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body><h1>Wapiti Lab</h1><a href='/about'>About</a></body></html>")

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _WapitiLab)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        exec_res, wapiti_findings = asyncio.run(
            adapter.scan_target(None, f"http://127.0.0.1:{port}", modules=["http_headers", "cookieflags"], timeout_sec=60.0)
        )
        assert exec_res.exit_code == 0
        assert len(wapiti_findings) >= 1
    finally:
        srv.shutdown()
        srv.server_close()


def test_katana_scope_lock_and_builtin_crawler_boundaries():
    cmd = build_safe_katana_command("katana", "http://127.0.0.1:8080", depth=3, rate_limit_rps=4, concurrency=2)
    assert "-fs" in cmd and "fqdn" in cmd

    # JSONL parser must discard off-scope hosts
    jsonl = "\n".join([
        json.dumps({"request": {"endpoint": "http://127.0.0.1:8080/api/v1/users?role=admin", "method": "GET"}, "response": {"status_code": 200}}),
        json.dumps({"request": {"endpoint": "http://127.0.0.1:8080/swagger.json", "method": "GET"}, "response": {"status_code": 200}}),
        json.dumps({"request": {"endpoint": "https://evil-thirdparty.example.org/steal", "method": "GET"}, "response": {"status_code": 200}}),
    ])
    parsed = parse_katana_jsonl(jsonl, "127.0.0.1")
    assert len(parsed["endpoints"]) == 2
    assert "role" in parsed["parameters"]
    assert "http://127.0.0.1:8080/swagger.json" in parsed["api_specs"]
    assert not any("evil-thirdparty" in e["url"] for e in parsed["endpoints"])

    # Live built-in crawler against 127.0.0.1 verifies scope isolation
    external_hits: List[str] = []

    class _SiteA(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_GET(self):
            if self.path == "/":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(
                    f"<html><body><a href='/docs?v=1'>Docs</a>"
                    f"<a href='http://127.0.0.1:{ext_port}/external'>OffScope</a>"
                    f"<script src='/app.js'></script></body></html>".encode()
                )
            elif self.path == "/app.js":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"fetch('/api/v1/secret');")
            else:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"{}")

    class _ExternalSite(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_GET(self):
            external_hits.append(self.path)
            self.send_response(200)
            self.end_headers()

    ext_srv = ThreadingHTTPServer(("127.0.0.1", 0), _ExternalSite)
    ext_port = ext_srv.server_address[1]
    site_srv = ThreadingHTTPServer(("127.0.0.1", 0), _SiteA)
    site_port = site_srv.server_address[1]
    threading.Thread(target=ext_srv.serve_forever, daemon=True).start()
    threading.Thread(target=site_srv.serve_forever, daemon=True).start()
    try:
        crawl_res = asyncio.run(
            run_builtin_scope_crawler(None, HostRateGovernor(), f"http://127.0.0.1:{site_port}", depth=2)
        )
        assert external_hits == []  # External target strictly never touched!
        assert any("/api/v1/secret" in e["url"] for e in crawl_res["endpoints"])
        assert "v" in crawl_res["parameters"]
    finally:
        site_srv.shutdown()
        ext_srv.shutdown()
        site_srv.server_close()
        ext_srv.server_close()


def test_additional_tool_parsers_httpx_tls_ssh_dns_web():
    hx = parse_httpx_jsonl(json.dumps({"url": "https://127.0.0.1:8443", "status-code": 200, "title": "Portal", "tech": ["Nginx"]}))
    assert hx[0]["title"] == "Portal" and hx[0]["status_code"] == 200

    assert "Express 4.18" in parse_whatweb_json(json.dumps([{"plugins": {"Express": {"version": ["4.18"]}}}]))

    nik = parse_nikto_json(json.dumps({"vulnerabilities": [{"id": "001", "method": "GET", "url": "/info.php", "msg": "phpinfo() exposed"}]}), "http://127.0.0.1")
    assert len(nik) == 1 and "phpinfo" in nik[0]["description"]

    ssl_xml = '<document><ssltest><protocol type="tls" version="1.0" enabled="1"/><cipher sslversion="TLSv1.0" cipher="RC4-SHA" strength="weak"/></ssltest></document>'
    assert len(parse_sslscan_xml(ssl_xml, "127.0.0.1", 443)) == 2

    testssl_out = json.dumps([{"id": "TLS1", "severity": "HIGH", "finding": "TLS 1.0 offered", "cwe": "CWE-326"}])
    assert parse_testssl_json(testssl_out, 8443)[0]["severity"] == "high"

    ssh_out = json.dumps({"kex": [{"algorithm": "diffie-hellman-group1-sha1", "notes": {"fail": ["weak"]}}], "cves": []})
    assert "diffie-hellman-group1-sha1" in parse_ssh_audit_json(ssh_out, 2222)[0]["evidence"]

    dnsx_res = parse_dnsx_jsonl(json.dumps({"host": "api.lab.local", "cname": ["target.s3.amazonaws.com"], "status_code": "NOERROR"}))
    assert dnsx_res[0]["cname"] == ["target.s3.amazonaws.com"]
    assert parse_subfinder_jsonl('{"host":"Api.Lab.Local"}\nwww.lab.local') == ["api.lab.local", "www.lab.local"]


# ---------------------------------------------------------------------------
# 4. DEEP NETWORK SERVICE PROBES ON NON-STANDARD PORTS (20 PROTOCOLS)
# ---------------------------------------------------------------------------

def test_deep_network_probes_non_standard_loopback_ports():
    # 1. SSH weak KEX/cipher/MAC on non-standard port
    def _ssh(c: socket.socket):
        c.sendall(b"SSH-2.0-OpenSSH_7.2p2 Lab\r\n")
        c.recv(256)
        def nl(s: str) -> bytes:
            b = s.encode()
            return struct.pack(">I", len(b)) + b
        payload = b"\x14" + (b"\x00" * 16) + nl("diffie-hellman-group1-sha1") + nl("ssh-rsa") + nl("3des-cbc") + nl("3des-cbc") + nl("hmac-md5") + nl("hmac-md5") + nl("none") + nl("none")
        pkt = struct.pack(">IB", len(payload) + 1, 0) + payload
        c.sendall(pkt)

    with tcp_mock_server(_ssh) as p_ssh:
        r = probe_ssh_algorithms("127.0.0.1", p_ssh)
        assert r["is_ssh"] and "diffie-hellman-group1-sha1" in r["weak_kex"] and "3des-cbc" in r["weak_ciphers"]

    # 2. FTP anonymous on non-standard port
    def _ftp(c: socket.socket):
        c.sendall(b"220 LabFTPd Ready\r\n")
        c.recv(128)
        c.sendall(b"211-Features\r\n211 End\r\n")
        c.recv(128)
        c.sendall(b"331 Please specify password.\r\n")
        c.recv(128)
        c.sendall(b"230 Login successful.\r\n")

    with tcp_mock_server(_ftp) as p_ftp:
        r = probe_ftp_posture("127.0.0.1", p_ftp)
        assert r["is_ftp"] and r["anonymous_allowed"] and not r["has_tls"]

    # 3. LDAP anonymous bind accepted
    def _ldap(c: socket.socket):
        c.recv(128)
        c.sendall(bytes.fromhex("300c02010161070a010004000400"))

    with tcp_mock_server(_ldap) as p_ldap:
        r = probe_ldap_anonymous_bind("127.0.0.1", p_ldap)
        assert r["is_ldap"] and r["anonymous_bind_accepted"]

    # 4. SMB2 Negotiate without signing_required
    def _smb(c: socket.socket):
        c.recv(256)
        resp = b"\x00\x00\x00\x4c" + b"\xfeSMB" + (b"\x00" * 62) + b"\x01\x00\x11\x03"
        c.sendall(resp)

    with tcp_mock_server(_smb) as p_smb:
        r = probe_smb_posture("127.0.0.1", p_smb)
        assert r["is_smb"] and r["signing_enabled"] and not r["signing_required"]

    # 5. SNMP explicit-only enforcement + UDP mock check
    no_guess = probe_snmp_explicit("127.0.0.1", 161, community="")
    assert no_guess["checked"] is False
    udp_srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_srv.bind(("127.0.0.1", 0))
    u_port = udp_srv.getsockname()[1]

    def _udp_echo():
        udp_srv.settimeout(2.0)
        try:
            data, addr = udp_srv.recvfrom(1024)
            udp_srv.sendto(data, addr)
        except OSError:
            pass

    threading.Thread(target=_udp_echo, daemon=True).start()
    try:
        r_snmp = probe_snmp_explicit("127.0.0.1", u_port, community="lab_ro_test")
        assert r_snmp["checked"] and r_snmp["responded"]
    finally:
        udp_srv.close()

    # 6. RDP legacy non-NLA
    def _rdp(c: socket.socket):
        c.recv(64)
        c.sendall(bytes.fromhex("030000130ed000001234000200080000000000"))

    with tcp_mock_server(_rdp) as p_rdp:
        r = probe_rdp_posture("127.0.0.1", p_rdp)
        assert r["is_rdp"] and not r["nla_enforced"]

    # 7. Telnet + VNC None-Auth
    with tcp_mock_server(lambda c: c.sendall(b"\xff\xfd\x18login: ")) as p_tel:
        assert probe_telnet_banner("127.0.0.1", p_tel)["is_telnet"]

    def _vnc(c: socket.socket):
        c.sendall(b"RFB 003.008\n")
        c.recv(32)
        c.sendall(b"\x01\x01")

    with tcp_mock_server(_vnc) as p_vnc:
        rv = probe_vnc_rfb("127.0.0.1", p_vnc)
        assert rv["is_vnc"] and rv["none_auth_allowed"]

    # 8. Databases: MySQL, PostgreSQL, MSSQL, Redis, Memcached, MongoDB
    def _mysql(c: socket.socket):
        ver = b"8.0.35-lab\x00"
        # HandshakeV10: proto(0x0a) + version + conn_id(4) + scramble1(8) + filler(1) + cap_low(2) + rest(16)
        body = b"\x0a" + ver + b"\x01\x00\x00\x00" + (b"A" * 8) + b"\x00" + struct.pack("<H", 0x0800) + (b"\x00" * 16)
        c.sendall(struct.pack("<I", len(body))[:3] + b"\x00" + body)

    with tcp_mock_server(_mysql) as p_my:
        rm = probe_mysql_greeting("127.0.0.1", p_my)
        assert rm["is_mysql"] and "8.0.35" in rm["version"] and rm["ssl_supported"]

    with tcp_mock_server(lambda c: (c.recv(16), c.sendall(b"N"))) as p_pg:
        rpg = probe_postgresql_posture("127.0.0.1", p_pg)
        assert rpg["is_postgres"] and not rpg["ssl_accepted"]

    with tcp_mock_server(lambda c: (c.recv(128), c.sendall(bytes.fromhex("04010010000001000000000000000000")))) as p_ms:
        assert probe_mssql_prelogin("127.0.0.1", p_ms)["is_mssql"]

    def _redis(c: socket.socket):
        c.recv(64)
        c.sendall(b"+PONG\r\n")
        c.recv(64)
        c.sendall(b"$12\r\nredis_version:7\r\n")

    with tcp_mock_server(_redis) as p_red:
        rr = probe_redis_posture("127.0.0.1", p_red)
        assert rr["is_redis"] and rr["unauthenticated"]

    with tcp_mock_server(lambda c: (c.recv(64), c.sendall(b"VERSION 1.6.22\r\n"))) as p_mem:
        assert probe_memcached_posture("127.0.0.1", p_mem)["unauthenticated"]

    with tcp_mock_server(lambda c: (c.recv(256), c.sendall(bytes.fromhex("30000000000000000000000001000000") + b"databases_list"))) as p_mon:
        assert probe_mongodb_posture("127.0.0.1", p_mon)["unauthenticated"]

    # 9. Messaging & Infra APIs: SMTP, IMAP, POP3, MQTT, AMQP, SIP, Docker HTTP API
    def _smtp(c: socket.socket):
        c.sendall(b"220 mail.lab.local ESMTP\r\n")
        c.recv(64)
        c.sendall(b"250-mail.lab.local\r\n250 SIZE 1024\r\n")
        c.recv(64)
        c.sendall(b"250 root@lab.local\r\n")

    with tcp_mock_server(_smtp) as p_sm:
        rs = probe_smtp_posture("127.0.0.1", p_sm)
        assert rs["is_smtp"] and not rs["has_starttls"] and rs["vrfy_enabled"]

    def _imap(c: socket.socket):
        c.sendall(b"* OK IMAP4rev1 ready\r\n")
        c.recv(64)
        c.sendall(b"* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\na1 OK\r\n")

    with tcp_mock_server(_imap) as p_im:
        assert probe_pop3_imap_posture("127.0.0.1", p_im, "imap")["cleartext_login"]

    with tcp_mock_server(lambda c: (c.recv(64), c.sendall(b"\x20\x02\x00\x00"))) as p_mq:
        assert probe_mqtt_anonymous("127.0.0.1", p_mq)["anonymous_allowed"]

    with tcp_mock_server(lambda c: (c.recv(64), c.sendall(b"AMQP\x00\x00\x09\x01"))) as p_am:
        assert probe_amqp_banner("127.0.0.1", p_am)["is_amqp"]

    with tcp_mock_server(lambda c: (c.recv(512), c.sendall(b"SIP/2.0 200 OK\r\n"))) as p_sip:
        assert probe_sip_options("127.0.0.1", p_sip)["is_sip"]

    class _DockerApi(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"ApiVersion":"1.45"}')

    d_srv = ThreadingHTTPServer(("127.0.0.1", 0), _DockerApi)
    d_port = d_srv.server_address[1]
    threading.Thread(target=d_srv.serve_forever, daemon=True).start()
    try:
        assert probe_http_infra_api("127.0.0.1", d_port, "docker")["status_code"] == 200
    finally:
        d_srv.shutdown()
        d_srv.server_close()


# ---------------------------------------------------------------------------
# 5. ALL-PORT WEB DETECTION TABLE, VERIFY-WEB, FALLBACK CHAIN & REPORTS
# ---------------------------------------------------------------------------

def test_all_port_web_detection_table_verify_web_and_report_export(isolated_container, test_app, tmp_path):
    # Non-standard ephemeral HTTP port + unrelated binary TCP port
    class _NonStdWeb(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_GET(self):
            if self.path in ("/", "/admin"):
                self.send_response(200)
                self.send_header("Server", "CustomNonStdWeb/9.1")
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html><title>Hidden Console</title><body><a href='/admin'>Admin</a></body></html>")
            else:
                self.send_response(404)
                self.end_headers()

    tiny_wl = tmp_path / "mini_common.txt"
    tiny_wl.write_text("robots.txt\nadmin\n", encoding="utf-8")
    web_srv = ThreadingHTTPServer(("127.0.0.1", 0), _NonStdWeb)
    non_std_web_port = web_srv.server_address[1]
    threading.Thread(target=web_srv.serve_forever, daemon=True).start()

    try:
        with TestClient(test_app) as client:
            client.put(
                "/api/settings",
                json={
                    "global_rate_limit_rps": 25.0,
                    "max_concurrent_tasks": 3,
                    "max_ram_percent_threshold": 98.0,
                    "request_timeout_sec": 10.0,
                    "max_retries": 2,
                    "default_scan_profile": "conservative",
                    "custom_wordlist_path": "",
                    "tool_paths": {},
                    "report_organization": "FlawHawk Lab QA",
                    "github_repo": "",
                },
            )
            pid = _create_loopback_project(client, [non_std_web_port])

            with tcp_mock_server(lambda c: c.sendall(b"BINARY-PROTO-ONLY\x00\xff")) as non_web_port:
                # Launch Mode 2 across both the non-standard web port and non-web port
                launch = client.post(
                    "/api/scans/mode2",
                    json={
                        "project_id": pid,
                        "raw_records": f"127.0.0.1|{non_std_web_port},{non_web_port}",
                        "run_service_enum": False,
                        "run_network_audit": False,
                        "run_web_discovery": True,
                        "run_dir_discovery": True,
                        "run_nuclei": False,
                        "run_katana": True,
                        "risk_level": "low",
                        "custom_wordlist": str(tiny_wl),
                    },
                )
                assert launch.status_code == 200
                task_id = launch.json()["task_ids"][0]

                # Wait briefly for background Mode 2 task completion
                t = {}
                for _ in range(250):
                    t = client.get(f"/api/tasks/{task_id}").json()
                    if t["status"] in ("completed", "failed", "cancelled"):
                        break
                    time.sleep(0.2)

                assert t["status"] == "completed", f"Mode 2 task ended {t}"

                # Verify Discovered Ports table filters
                all_ports = client.get(f"/api/projects/{pid}/ports?filter=all").json()
                web_ports = client.get(f"/api/projects/{pid}/ports?filter=web").json()
                assert len(all_ports) >= 2
                assert any(p["port"] == non_std_web_port and p["web_status"] == "yes" for p in web_ports)
                non_web_row = next(p for p in all_ports if p["port"] == non_web_port)
                assert non_web_row["web_status"] != "yes"

                # Manual Verify as Web triggers pipeline cleanly and sets manual_verified flag
                ver = client.post(
                    f"/api/projects/{pid}/ports/{non_web_row['id']}/verify-web",
                    json={"is_web": True, "scheme": "http", "run_web_pipeline": False},
                )
                assert ver.status_code == 200
                manual_rows = client.get(f"/api/projects/{pid}/ports?filter=manual_web").json()
                assert any(p["id"] == non_web_row["id"] for p in manual_rows)

                # Findings generated (e.g. missing security headers on non-standard web port)
                findings = client.get(f"/api/findings?project_id={pid}").json()
                assert len(findings) >= 1

                # HTML, DOCX, PDF Report downloads include the findings
                for fmt in ("html", "docx", "pdf"):
                    dl = client.get(f"/api/projects/{pid}/reports/{fmt}")
                    assert dl.status_code == 200 and len(dl.content) > 500

                # Also verify standalone API endpoints for OFFAT (static spec) & Katana
                off_res = client.post(
                    "/api/scans/offat",
                    json={
                        "project_id": pid,
                        "target_url": f"http://127.0.0.1:{non_std_web_port}",
                        "openapi_spec_json": json.dumps({
                            "openapi": "3.0.0",
                            "info": {"title": "E2E API", "version": "1.0"},
                            "paths": {"/api/orders": {"post": {"summary": "Order"}}},
                        }),
                        "explicit_live_approval": False,
                    },
                )
                assert off_res.status_code == 200 and "task_ids" in off_res.json()
                kat_res = client.post(
                    "/api/scans/katana",
                    json={"project_id": pid, "target_url": f"http://127.0.0.1:{non_std_web_port}", "depth": 1, "rate_limit_rps": 5.0},
                )
                assert kat_res.status_code == 200 and "task_ids" in kat_res.json()
                # Verify Wapiti safety gate on API endpoint + approval enforcement
                wap_blocked = client.post(
                    "/api/scans/wapiti",
                    json={"project_id": pid, "target_url": f"http://127.0.0.1:{non_std_web_port}", "modules": ["sql"], "approve_intrusive_modules": False},
                )
                assert wap_blocked.status_code == 400

                # Wait up to ~50s so real Kali katana -jc / offline fallback wraps cleanly before server shutdown
                for tid_extra in (off_res.json()["task_ids"][0], kat_res.json()["task_ids"][0]):
                    st = {}
                    for _ in range(150):
                        st = client.get(f"/api/tasks/{tid_extra}").json()
                        if st["status"] in ("completed", "failed", "cancelled"):
                            break
                        time.sleep(0.35)
                    assert st["status"] == "completed", f"Extra task ended {st}"
    finally:
        web_srv.shutdown()
        web_srv.server_close()


def test_directory_discovery_common_txt_and_gobuster_ferox_fallback(monkeypatch, tmp_path):
    # Verify default common.txt detection plus safe Gobuster and Feroxbuster command construction
    from app.config import detect_common_wordlist
    assert Path(detect_common_wordlist()["path"]).is_file()
    wl = tmp_path / "common.txt"
    wl.write_text("robots.txt\nadmin\n")
    gb_cmd = build_safe_gobuster_command("gobuster", "http://127.0.0.1:8080", str(wl), rate_limit_rps=2.0, threads=2)
    assert gb_cmd[:3] == ["gobuster", "dir", "-u"] and "--delay" in gb_cmd
    fb_cmd = build_safe_feroxbuster_command("feroxbuster", "http://127.0.0.1:8080", str(wl), rate_limit_rps=2.0, threads=2)
    assert "--rate-limit" in fb_cmd and "-n" in fb_cmd

    # Simulate PathPlunderer failure -> Gobuster runs -> if Gobuster also fails, Feroxbuster runs -> built-in fallback never crashes
    svc = DirectoryDiscoveryService(HostRateGovernor())
    calls: List[str] = []

    async def _fail_pp(*a, **kw):
        calls.append("pathplunderer_failed")
        raise RuntimeError("Simulated PathPlunderer failure")

    async def _fail_subproc(*a, **kw):
        tool = str(a[1][0]).lower()
        calls.append(tool)
        from app.adapters.base import ExecutionResult
        return ExecutionResult(
            command=a[1],
            cwd=".",
            tool_version="0",
            exit_code=1,
            stdout="",
            stderr="simulated error",
            started_at="2026-01-01T00:00:00Z",
            finished_at="2026-01-01T00:00:01Z",
            duration_sec=0.1,
        )

    monkeypatch.setattr(svc, "_run_internal_pathplunderer", _fail_pp)
    monkeypatch.setattr("app.adapters.path_discovery.find_gobuster", lambda *_args: "gobuster")
    monkeypatch.setattr("app.adapters.path_discovery.find_feroxbuster", lambda *_args: "feroxbuster")
    monkeypatch.setattr("app.adapters.path_discovery.run_managed_subprocess", _fail_subproc)

    class _LabWeb(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_GET(self):
            self.send_response(200 if self.path == "/robots.txt" else 404)
            self.end_headers()
            if self.path == "/robots.txt":
                self.wfile.write(b"User-agent: *\n")

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _LabWeb)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        res = asyncio.run(svc.discover(None, f"http://127.0.0.1:{port}", custom_wordlist=str(wl), preference="pathplunderer"))
        assert calls == ["pathplunderer_failed", "gobuster", "feroxbuster"]
        assert "builtin" in res["tool_used"]
        assert len(res["attempts"]) >= 3
        assert any(ep.path == "/robots.txt" for ep in res["endpoints"])
    finally:
        srv.shutdown()
        srv.server_close()
