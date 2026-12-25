"""
FlawHawk 2.0 Comprehensive Feature Test Matrix:
- Risk-Based Scanning (`LOW` / `MEDIUM` / `HIGH` real commands & approval guards)
- JS & TS Deep Analyzer + Entropy Secret Validation & SourceMaps
- Dedicated API Security Assessment Module (OpenAPI / Postman / WSDL + BOLA + Kiterunner)
- SQLMap + Ghauri Non-Destructive Integration & Fallback Logging
- Optional BloodHound / bloodhound-python AD Collector & JSON/ZIP Import
- WPScan API Key Vault Masking & Report Redaction
- Nmap / Nuclei Version Intelligence (Backport Awareness & Offline Cache)
- Burp Suite Capabilities & Persisted HTTP History
- Local AI Only Privacy Mode & Redaction (+ live Ollama test if daemon running)
- 20-Field Module-Scoped Reports (HTML/DOCX/PDF), Historical Scan Diff & Scheduled Scans
- PathPlunderer v4.3 & EndpointGalaxy v4.12.0 Integration
"""

from __future__ import annotations

import json
import os
import socket
import threading
import urllib.request
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app.adapters.base import ExecutionResult, UnsafeArgumentError
from app.adapters.bloodhound_adapter import parse_bloodhound_directory_or_zip
from app.adapters.endpoint_galaxy import EndpointGalaxyAdapter
from app.adapters.kiterunner_adapter import KiterunnerAdapter, build_safe_kiterunner_command
from app.adapters.nmap_adapter import build_service_enum_command
from app.adapters.nuclei_adapter import build_safe_nuclei_command
from app.adapters.sqli_adapter import SQLiAssessmentAdapter, build_safe_ghauri_command, build_safe_sqlmap_command
from app.container import AppContainer
from app.core.database import Database
from app.core.rate_limiter import HostRateGovernor
from app.core.risk_profiles import validate_risk_request
from app.main import create_app
from app.services.api_assessor import parse_openapi_spec, parse_postman_collection, parse_wsdl_spec
from app.services.js_analyzer import analyze_js_ts_source, analyze_target_js_assets
from app.services.version_intel import VersionIntelService


class _LabApiJsHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            body = (
                b"<html><head><title>API Lab</title>"
                b"<script src='/static/app.js'></script></head><body>OK</body></html>"
            )
            ctype = "text/html"
        elif self.path == "/static/app.js":
            body = (
                b"// TODO debug secret review\n"
                b"//# sourceMappingURL=/static/app.js.map\n"
                b"const API_URL = 'http://10.0.0.5:9000/internal';\n"
                b"const FAKE = { api_key: 'your_placeholder_key_here' };\n"
                b"fetch('/api/v1/users');\n"
            )
            ctype = "application/javascript"
        elif self.path == "/static/app.js.map":
            body = json.dumps({"version": 3, "sources": ["src/auth.ts"], "names": []}).encode("utf-8")
            ctype = "application/json"
        elif self.path == "/openapi.json":
            body = json.dumps({
                "openapi": "3.0.1",
                "info": {"title": "TestLab API", "version": "2.0"},
                "paths": {
                    "/api/v1/users": {
                        "get": {
                            "security": [{"bearerAuth": []}],
                            "parameters": [{"name": "user", "in": "query"}],
                        }
                    },
                    "/api/v1/orders": {
                        "get": {
                            "security": [{"bearerAuth": []}],
                            "parameters": [{"name": "id", "in": "query"}],
                        }
                    },
                },
            }).encode("utf-8")
            ctype = "application/json"
        elif self.path.startswith("/api/v1/users"):
            # Unauthenticated 200 on security-declared endpoint -> CWE-306 finding
            body = json.dumps({"users": [{"id": 1, "name": "alice"}]}).encode("utf-8")
            ctype = "application/json"
        elif self.path.startswith("/api/v1/orders"):
            auth = self.headers.get("Authorization", "")
            if auth in ("Bearer userA", "Bearer userB"):
                body = json.dumps({"order_id": 42, "owner": "alice", "items": ["laptop"]}).encode("utf-8")
                code = 200
            else:
                body = json.dumps({"detail": "Unauthorized"}).encode("utf-8")
                code = 401
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        else:
            body = b"Not Found"
            self.send_response(404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return


def _make_client(tmp_path: Path):
    container = AppContainer(
        db_path=tmp_path / "test_v2.db",
        vault_path=tmp_path / "test_v2_vault.json",
    )
    app = create_app(container=container)
    client = TestClient(app)
    client.__enter__()
    resp = client.post(
        "/api/projects",
        json={
            "name": "v2.0 Test Project",
            "description": "Authorized local verification",
            "notes": "",
            "scope": {
                "authorized_ips": ["127.0.0.1"],
                "authorized_cidrs": [],
                "authorized_domains": ["127.0.0.1", "localhost", "corp.local"],
                "excluded_ips": [],
                "excluded_domains": [],
                "rate_limit_rps": 10.0,
                "max_concurrent_targets": 2,
            },
        },
    )
    assert resp.status_code == 200
    proj_id = resp.json()["id"]
    return client, proj_id


def test_risk_profiles_produce_distinct_commands_and_guard_high():
    cmd_low = build_safe_nuclei_command("nuclei", "http://127.0.0.1", risk_level="low")
    cmd_med = build_safe_nuclei_command("nuclei", "http://127.0.0.1", risk_level="medium")
    cmd_high = build_safe_nuclei_command("nuclei", "http://127.0.0.1", risk_level="high")

    assert "-tags" in cmd_low  # Only LOW uses safe tags & strict rate limit
    assert "-tags" not in cmd_med  # MEDIUM & HIGH run default `nuclei -u` non-DoS templates
    assert "-rl" not in cmd_med  # MEDIUM omits -rl cap
    assert "-etags" in cmd_med and "dos" in cmd_med[cmd_med.index("-etags") + 1]
    assert int(cmd_high[cmd_high.index("-rl") + 1]) > int(cmd_low[cmd_low.index("-rl") + 1])

    nmap_low = build_service_enum_command("nmap", "127.0.0.1", [80, 443], risk_level="low")
    nmap_high = build_service_enum_command("nmap", "127.0.0.1", [80, 443], risk_level="high")
    low_expr = nmap_low[nmap_low.index("--script") + 1]
    high_expr = nmap_high[nmap_high.index("--script") + 1]
    assert "vuln" in low_expr and "not (dos or exploit or brute)" in low_expr
    assert "vuln" in high_expr and "not (dos or exploit or brute)" in high_expr

    with pytest.raises(ValueError):
        validate_risk_request("high", False)
    assert validate_risk_request("high", True).level == "high"


def test_js_analyzer_entropy_secrets_and_sourcemap_loopback():
    sample = """
    // TODO remove debug password note
    const stripeLive = "sk_live_51N9x8Y7Z6W5V4U3T2S1R0Q";
    const api_key = "your_placeholder_key_here";
    axios.post("/api/v2/admin/export");
    const h = CryptoJS.MD5(token);
    const localRef = "http://192.168.10.20:8080/internal";
    """
    parsed = analyze_js_ts_source(sample, source_url="http://127.0.0.1/app.js")
    assert any(ep["path"] == "/api/v2/admin/export" for ep in parsed["endpoints"])
    cats = {s["classification"] for s in parsed["secrets_classified"]}
    assert "confirmed_secret" in cats
    assert len(parsed["false_positives_suppressed"]) >= 1
    assert not any("your_placeholder_key_here" in s.get("masked_value", "") for s in parsed["secrets_classified"])
    assert any("MD5" in c["snippet"] for c in parsed["weak_crypto"])
    assert "http://192.168.10.20:8080/internal" in parsed["internal_urls"]

    srv = HTTPServer(("127.0.0.1", 0), _LabApiJsHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        import asyncio

        res = asyncio.run(
            analyze_target_js_assets(
                None,
                HostRateGovernor(20.0),
                f"http://127.0.0.1:{port}/",
                html_body='<script src="/static/app.js"></script>',
            )
        )
        assert res["sourcemaps_exposed"]
        assert any(ep["path"] == "/api/v1/users" for ep in res["endpoints"])
    finally:
        srv.shutdown()
        srv.server_close()


def test_api_parsers_kiterunner_and_full_api_assessment(tmp_path):
    openapi_doc = json.dumps({
        "openapi": "3.0.0",
        "info": {"title": "Svc", "version": "1.0"},
        "paths": {"/items": {"get": {"parameters": [{"name": "id", "in": "query"}]}}},
    })
    postman_doc = json.dumps({
        "info": {"name": "Postman Sample"},
        "item": [{"name": "Users", "request": {"method": "POST", "url": {"raw": "https://api.example/v1/users?role=admin"}}}],
    })
    wsdl_doc = """<definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/"><service name="AuthSvc"/><operation name="GetAccount"/></definitions>"""

    assert parse_openapi_spec(openapi_doc, "http://127.0.0.1")["endpoints"][0]["path"] == "/items"
    assert parse_postman_collection(postman_doc)["endpoints"][0]["method"] == "POST"
    assert any(e["path"] == "/GetAccount" for e in parse_wsdl_spec(wsdl_doc, "http://127.0.0.1/soap")["endpoints"])

    with pytest.raises(UnsafeArgumentError):
        build_safe_kiterunner_command("kr", "http://127.0.0.1", "routes.txt", extra_args=["--brute"])

    srv = HTTPServer(("127.0.0.1", 0), _LabApiJsHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    client, proj_id = _make_client(tmp_path)
    try:
        r = client.post(
            "/api/scans/api-assessment",
            json={
                "project_id": proj_id,
                "target_url": f"http://127.0.0.1:{port}",
                "auth_header": "Bearer userA",
                "secondary_auth_header": "Bearer userB",
                "run_kiterunner": True,
                "run_js_discovery": True,
                "run_nuclei": False,
                "risk_level": "medium",
            },
        )
        assert r.status_code == 200
        run_id = r.json()["run_id"]
        import time

        ts = []
        for _ in range(160):
            ts = client.get(f"/api/tasks?project_id={proj_id}").json()
            if ts and all(t["status"] in ("completed", "failed", "cancelled") for t in ts):
                break
            time.sleep(0.25)

        assert ts and ts[0]["status"] == "completed", f"API assessment task failed: {ts}"
        apis = client.get(f"/api/projects/{proj_id}/api-assessments").json()
        assert len(apis) == 1 and apis[0]["endpoints_count"] >= 2

        fnds = client.get(f"/api/findings?project_id={proj_id}").json()
        titles = " ".join(f["title"] for f in fnds)
        assert "Without Authentication" in titles or "BOLA" in titles
    finally:
        client.__exit__(None, None, None)
        srv.shutdown()
        srv.server_close()


def test_sqli_non_destructive_flags_and_ghauri_fallback(monkeypatch):
    with pytest.raises(UnsafeArgumentError):
        build_safe_sqlmap_command("sqlmap", "http://127.0.0.1/?id=1", extra_args=["--dump"])
    with pytest.raises(UnsafeArgumentError):
        build_safe_ghauri_command("ghauri", "http://127.0.0.1/?id=1", extra_args=["--os-shell"])

    adapter = SQLiAssessmentAdapter.__new__(SQLiAssessmentAdapter)
    adapter.sqlmap_bin = "/usr/bin/sqlmap"
    adapter.ghauri_bin = "/usr/bin/ghauri"

    async def fake_probe(bin_path, _args):
        return "1.9" if "sqlmap" in bin_path else "1.3.0"

    async def fake_exec(_ctx, args, **_kw):
        if "sqlmap" in args[0]:
            return ExecutionResult(
                command=args,
                command_str=" ".join(args),
                working_directory=".",
                tool_version="1.9",
                exit_code=1,
                stdout="",
                stderr="[CRITICAL] all tested parameters do not appear to be injectable / 403 WAF",
            )
        return ExecutionResult(
            command=args,
            command_str=" ".join(args),
            working_directory=".",
            tool_version="1.3.0",
            exit_code=0,
            stdout="Parameter: id (GET)\nType: boolean-based blind\nPayload: id=1 AND 1=1",
            stderr="",
        )

    monkeypatch.setattr("app.adapters.sqli_adapter.probe_version", fake_probe)
    monkeypatch.setattr("app.adapters.sqli_adapter.run_managed_subprocess", fake_exec)

    import asyncio

    res = asyncio.run(adapter.assess_target(None, "http://127.0.0.1/?id=1", preferred_engine="sqlmap", parameter="id"))
    assert res["fallback_triggered"] is True
    assert "waf" in res["fallback_reason"].lower()
    assert len(res["findings"]) == 1 and res["findings"][0].tool == "ghauri"


def test_bloodhound_zip_import_and_wpscan_redaction(tmp_path):
    bh_zip = tmp_path / "sample_bh.zip"
    with zipfile.ZipFile(bh_zip, "w") as zf:
        zf.writestr("2026_users.json", json.dumps({
            "data": [
                {"Properties": {"name": "svc_sql@CORP.LOCAL", "enabled": True, "hasspn": True}},
                {"Properties": {"name": "asrep_user@CORP.LOCAL", "enabled": True, "dontreqpreauth": True}},
            ]
        }))
        zf.writestr("2026_computers.json", json.dumps({
            "data": [{"Properties": {"name": "APP01.CORP.LOCAL", "unconstraineddelegation": True}}]
        }))

    parsed = parse_bloodhound_directory_or_zip(str(bh_zip))
    assert parsed["files_parsed"] == 2
    assert len(parsed["findings"]) == 3

    client, proj_id = _make_client(tmp_path)
    try:
        with open(bh_zip, "rb") as fh:
            imp = client.post(f"/api/projects/{proj_id}/bloodhound/import", files={"file": ("sample_bh.zip", fh, "application/zip")})
        assert imp.status_code == 200 and imp.json()["findings_created"] == 3

        # WPScan key must NEVER appear unmasked in status, logs, or exported reports
        secret_tok = "wpscan_live_secret_token_998877"
        client.put("/api/tools/wpscan/key", json={"api_key": secret_tok})
        st = client.get("/api/tools/wpscan/key").json()
        assert st["configured"] is True
        assert secret_tok not in json.dumps(st)

        # Ensure redaction in report even if a raw field contained the key
        rep = client.get(f"/api/projects/{proj_id}/reports/html?module=redteam")
        assert rep.status_code == 200
        assert secret_tok not in rep.text
        assert "Kerberoastable" in rep.text
        # Check 20-field completeness labels in HTML
        for hdr in ("Likelihood:", "Source Class:", "CVSS:", "Recommended Remediation:"):
            assert hdr in rep.text
    finally:
        client.__exit__(None, None, None)


def test_version_intel_backport_and_cache(tmp_path):
    db = Database(db_path=tmp_path / "intel.db")
    intel = VersionIntelService(db)
    import asyncio

    ubuntu_ssh = asyncio.run(intel.lookup_software(product="OpenSSH", version="8.9p1", extrainfo="Ubuntu-3ubuntu0.6", allow_network=False))
    assert ubuntu_ssh["has_backport_indicator"] is True
    assert ubuntu_ssh["confidence"] == "potentially_affected"
    assert any(c["cve"] == "CVE-2024-6387" for c in ubuntu_ssh["cves"])

    apache = asyncio.run(
        intel.lookup_software(
            product="Apache httpd",
            version="2.4.49",
            cpe="cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
            allow_network=False,
        )
    )
    assert apache["confidence"] == "confirmed"
    assert apache["from_cache"] is False

    apache_cached = asyncio.run(
        intel.lookup_software(
            product="Apache httpd",
            version="2.4.49",
            cpe="cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
            allow_network=False,
        )
    )
    assert apache_cached["from_cache"] is True
    assert any(r.get("id") == "50383" for r in apache["exploit_refs"])
    assert any("exploit-db.com/exploits/50383" in s for s in apache["sources"])

    # Banner extraction & Exploit-DB CSV metadata parser
    from app.services.version_intel import _parse_exploitdb_csv_matches, extract_product_version_candidates

    assert ("Apache", "2.4.49", "Apache/2.4.49 (Unix)") in extract_product_version_candidates("Apache/2.4.49 (Unix)")
    assert any(p.lower() == "apache" and v == "2.4.49" for p, v, _ in extract_product_version_candidates("Apache[2.4.49] PHP[8.1.2]"))
    assert any(p.lower() == "nginx" and v == "1.20.0" for p, v, _ in extract_product_version_candidates("nginx:1.20.0"))
    assert any(p.lower() == "openssh" and "8.9" in v for p, v, _ in extract_product_version_candidates("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"))
    assert any(p.lower() == "vsftpd" and v == "2.3.4" for p, v, _ in extract_product_version_candidates("220 (vsFTPd 2.3.4)"))

    sample_csv = (
        "id,file,description,date_published,author,type,platform,port,codes\n"
        "50383,exploits/linux/webapps/50383.py,Apache HTTP Server 2.4.49 - Path Traversal,2021-10-08,anon,webapps,linux,80,CVE-2021-41773\n"
        "99999,exploits/unix/remote/99999.py,ExampleApp 1.2.3 - Auth Bypass,2024-01-01,anon,remote,unix,8080,CVE-2024-0001\n"
    )
    edb_hits = _parse_exploitdb_csv_matches(sample_csv, product="ExampleApp", version="1.2.3")
    assert len(edb_hits) == 1
    assert edb_hits[0]["url"] == "https://www.exploit-db.com/exploits/99999"
    assert "file" not in edb_hits[0]  # metadata/URL only, never exploit file path/content

    # lookup_cve offline returns stub + NVD reference without crashing
    c_enr = asyncio.run(intel.lookup_cve("CVE-2021-41773", allow_network=False))
    assert c_enr["cve"] == "CVE-2021-41773"
    assert any("nvd.nist.gov/vuln/detail/CVE-2021-41773" in s for s in c_enr["sources"])


def test_burp_history_and_local_ai_only_privacy_mode(tmp_path):
    client, proj_id = _make_client(tmp_path)
    try:
        # Local AI Only blocks OpenRouter
        client.put("/api/ai/config", json={
            "master_ai_disabled": False,
            "local_ai_only": True,
            "provider": "openrouter",
            "openrouter_api_key": "sk-or-v1-test999888777",
            "openrouter_disclosure_accepted": True,
        })
        blocked = client.post("/api/ai/analyze", json={
            "task_type": "analyze_http",
            "raw_text": "GET / HTTP/1.1",
            "confirm_external_transmission": True,
        })
        assert blocked.status_code == 400
        assert "Local AI Only" in blocked.json()["detail"]

        # Burp capability matrix & HTTP history persistence
        bcfg = client.get("/api/burp/config").json()
        assert "capabilities" in bcfg
        client.app.state.container.db  # ensure container valid
        with client.app.state.container.db.connection() as conn:
            conn.execute(
                "INSERT INTO burp_http_history (id, project_id, method, url, status_code, request_raw, response_raw, created_at) VALUES (?, ?, 'GET', 'http://127.0.0.1/test', 200, 'GET /test', 'HTTP 200', '2026-12-14T00:00:00Z')",
                ("bh-1", proj_id),
            )
        hist = client.get(f"/api/burp/history?project_id={proj_id}").json()
        assert len(hist) == 1 and hist[0]["url"] == "http://127.0.0.1/test"

        # If local Ollama daemon is actually reachable on 127.0.0.1:11435 / 11434, verify live local inference cleanly
        priv = client.get("/api/ai/status").json()
        assert priv["local_ai_only"] is True and priv["cloud_ai_blocked"] is True
        if priv.get("ollama_running") and priv.get("ollama_models"):
            models = priv["ollama_models"]
            chosen_model = next((m for m in models if "2b" in m.lower()), models[0])
            client.put("/api/ai/config", json={
                "master_ai_disabled": False,
                "local_ai_only": True,
                "provider": "ollama",
                "ollama_url": priv.get("ollama_url") or "http://127.0.0.1:11434",
                "ollama_model": chosen_model,
            })
            live_ai = client.post("/api/ai/analyze", json={
                "task_type": "analyze_http",
                "raw_text": "HTTP/1.1 200 OK\nServer: Apache/2.4.49\nSet-Cookie: sid=abc; Path=/\n",
                "question": "Briefly summarize the top header hygiene issue in one sentence.",
            })
            assert live_ai.status_code == 200, f"Ollama inference error: {live_ai.text}"
            ai_json = live_ai.json()
            assert ai_json["privacy_mode"] == "local_only"
            assert len(ai_json["response"].strip()) > 10
    finally:
        client.__exit__(None, None, None)


def test_scan_diff_schedules_pathplunderer_and_endpointgalaxy(tmp_path):
    client, proj_id = _make_client(tmp_path)
    try:
        db = client.app.state.container.db
        fsvc = client.app.state.container.findings_service
        with db.connection() as conn:
            conn.execute(
                "INSERT INTO assessment_runs (id, project_id, mode, summary, status, targets_count, findings_count, started_at) VALUES ('run-a', ?, 'mode3', 'Run A', 'completed', 1, 1, '2026-12-14T01:00:00Z')",
                (proj_id,),
            )
            conn.execute(
                "INSERT INTO assessment_runs (id, project_id, mode, summary, status, targets_count, findings_count, started_at) VALUES ('run-b', ?, 'mode3', 'Run B', 'completed', 1, 1, '2026-12-14T02:00:00Z')",
                (proj_id,),
            )
        fsvc.upsert_finding(
            project_id=proj_id, asset="127.0.0.1", title="Old Finding Resolved", description="d",
            severity="low", detection_tool="t", assessment_run_id="run-a", finding_category="web",
        )
        fsvc.upsert_finding(
            project_id=proj_id, asset="127.0.0.1", title="New Finding Appeared", description="d",
            severity="medium", detection_tool="t", assessment_run_id="run-b", finding_category="web",
        )
        diff = client.get(f"/api/projects/{proj_id}/diff?run_a=run-a&run_b=run-b").json()
        assert diff["new_findings_count"] == 1
        assert diff["resolved_findings_count"] == 1

        # Schedules lifecycle
        sch = client.post("/api/schedules", json={
            "project_id": proj_id,
            "name": "Loopback Weekly API Check",
            "module": "network_audit",
            "interval_minutes": 60,
            "risk_level": "low",
            "config": {"targets": ["127.0.0.1"], "ports": [80]},
        }).json()
        assert sch["enabled"] is True
        toggled = client.post(f"/api/schedules/{sch['id']}/toggle", json={"enabled": False}).json()
        assert toggled["enabled"] is False
        assert client.delete(f"/api/schedules/{sch['id']}").status_code == 200

        # PathPlunderer v4.3 modules & EndpointGalaxy v4.12.0
        import pathplunderer.modes.fuzz as _pp_fuzz
        import pathplunderer.modes.xmlrpc as _pp_xmlrpc

        assert hasattr(_pp_fuzz, "__file__") and hasattr(_pp_xmlrpc, "__file__")
        eg = EndpointGalaxyAdapter()
        assert eg.is_available()
    finally:
        client.__exit__(None, None, None)
