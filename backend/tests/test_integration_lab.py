"""
Integration tests against a real local lab HTTP server bound strictly to 127.0.0.1.
Never tests against public/external IP addresses.
"""

from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from app.models.schemas import ScopePolicy


class _LabHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return  # Keep test output clean

    def do_GET(self):
        if self.path == "/robots.txt":
            body = b"User-agent: *\nDisallow: /admin\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/.well-known/security.txt":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"Contact: security@lab.local\n")
            return
        if self.path == "/swagger.json":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"openapi": "3.0.0", "info": {"title": "Lab API"}}')
            return
        if self.path == "/xmlrpc.php":
            self.send_response(405)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"XML-RPC server accepts POST requests only.")
            return
        if self.path == "/health":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status":"healthy"}')
            return
        if self.path == "/":
            self.send_response(200)
            self.send_header("Server", "LabServer/1.2.3")
            self.send_header("X-Powered-By", "Express")
            self.send_header("Set-Cookie", "lab_session=abc123; Path=/")
            origin = self.headers.get("Origin")
            if origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body><h1>FlawHawk Local Lab</h1></body></html>")
            return
        self.send_response(404)
        self.end_headers()
        self.wfile.write(b"Not found")


@pytest.fixture()
def local_lab_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _LabHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        server.shutdown()
        server.server_close()


def test_end_to_end_local_lab_mode3_mode2_reports_and_failures(isolated_container, local_lab_server, tmp_path):
    app = create_app(container=isolated_container)
    lab_port = local_lab_server
    lab_url = f"http://127.0.0.1:{lab_port}"
    lab_wordlist = tmp_path / "lab_common.txt"
    lab_wordlist.write_text(
        "health\nrobots.txt\n.well-known/security.txt\nswagger.json\nxmlrpc.php\nadmin\nlogin\nstatus\n",
        encoding="utf-8",
    )

    with TestClient(app) as client:
        # Configure higher local-lab rate limit for controlled 127.0.0.1 fixture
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
        # 1. Create scoped project authorizing only 127.0.0.1
        proj = client.post(
            "/api/projects",
            json={
                "name": "LocalLabIntegration",
                "description": "Integration test on 127.0.0.1",
                "notes": "Controlled local fixture",
                "scope": ScopePolicy(
                    authorized_ips=["127.0.0.1"],
                    rate_limit_rps=25.0,
                ).model_dump(),
            },
        ).json()
        pid = proj["id"]

        # 2. Launch Mode 3 Web Assessment against local lab URL using bundled PathPlunderer v4.3
        m3 = client.post(
            "/api/scans/mode3",
            json={
                "project_id": pid,
                "raw_urls": lab_url,
                "run_dir_discovery": True,
                "run_nuclei": False,
                "run_auth_posture": True,
                "dir_tool_preference": "auto",
                "custom_wordlist": str(lab_wordlist),
            },
        )
        assert m3.status_code == 200
        tid = m3.json()["task_ids"][0]

        # Wait for full real Mode 3 pipeline (httpx + PathPlunderer + Katana) completion
        deadline = time.time() + 60.0
        task_state = None
        while time.time() < deadline:
            task_state = client.get(f"/api/tasks/{tid}").json()
            if task_state["status"] in ("completed", "failed", "cancelled"):
                break
            time.sleep(0.2)

        assert task_state is not None
        assert task_state["status"] == "completed", f"Task failed: {task_state}"
        assert task_state["urls_discovered"] >= 3  # robots.txt, security.txt, swagger.json, health, xmlrpc.php

        # Verify findings discovered from real local lab server
        findings = client.get(f"/api/findings?project_id={pid}").json()
        titles = {f["title"] for f in findings}
        assert any("Content-Security-Policy" in t for t in titles)
        assert any("XML-RPC" in t for t in titles)
        assert any("CORS" in t for t in titles)
        assert any("Cookie" in t for t in titles)

        # 3. Launch Mode 2 Existing Port Follow-up on non-standard port (127.0.0.1|lab_port)
        m2 = client.post(
            "/api/scans/mode2",
            json={
                "project_id": pid,
                "raw_records": f"127.0.0.1|{lab_port}",
                "run_service_enum": True,
                "run_network_audit": False,
                "run_web_discovery": True,
                "run_dir_discovery": False,
                "run_nuclei": False,
                "risk_level": "low",
            },
        )
        assert m2.status_code == 200
        tid2 = m2.json()["task_ids"][0]
        deadline2 = time.time() + 60.0
        while time.time() < deadline2:
            ts2 = client.get(f"/api/tasks/{tid2}").json()
            if ts2["status"] in ("completed", "failed", "cancelled"):
                break
            time.sleep(0.25)
        assert ts2["status"] == "completed", f"Mode 2 task failed/timed out: {ts2}"

        # 4. Verify findings triage & status updates
        first_id = findings[0]["id"]
        upd_f = client.patch(f"/api/findings/{first_id}", json={"verification_status": "confirmed", "assigned_to": "qa-analyst", "notes": "Verified in lab"})
        assert upd_f.status_code == 200
        assert upd_f.json()["verification_status"] == "confirmed"

        # 5. Verify scoped cloud metadata check against local lab URL & asset graph
        cloud_res = client.post(
            "/api/scans/cloud",
            json={"project_id": pid, "domains": [], "scoped_storage_urls": [lab_url], "local_trivy_targets": []},
        )
        assert cloud_res.status_code == 200
        cloud_tid = cloud_res.json()["task_ids"][0]
        deadline3 = time.time() + 10.0
        while time.time() < deadline3:
            cts = client.get(f"/api/tasks/{cloud_tid}").json()
            if cts["status"] in ("completed", "failed", "cancelled"):
                break
            time.sleep(0.15)
        assert cts["status"] == "completed"

        graph = client.get(f"/api/projects/{pid}/graph").json()
        assert len(graph["nodes"]) >= 3

        # 6. Verify downloadable project-level & scan-level reports in all three formats (HTML, DOCX, PDF)
        runs = client.get(f"/api/projects/{pid}").json()["runs"]
        assert len(runs) >= 1
        scan_run_id = runs[0]["id"]
        for fmt in ("html", "docx", "pdf"):
            rep = client.get(f"/api/projects/{pid}/reports/{fmt}")
            assert rep.status_code == 200
            assert len(rep.content) > 500
            rep_scan = client.get(f"/api/projects/{pid}/reports/{fmt}?run_id={scan_run_id}")
            assert rep_scan.status_code == 200
            assert len(rep_scan.content) > 500

        # 7. Verify overview KPIs & Tool Manager endpoint
        ov = client.get("/api/overview").json()
        assert ov["kpis"]["total_projects"] >= 1
        assert ov["kpis"]["total_findings"] >= 3
        tm = client.get("/api/tools").json()
        assert len(tm["tools"]) >= 7

        # 8. Verify AI failure handling on unreachable Ollama port
        ollama_test = client.post("/api/ai/test/ollama?url=http://127.0.0.1:19999").json()
        assert ollama_test["connected"] is False
        assert ollama_test["error"] is not None

        # 9. Verify OpenRouter disclosure guard blocks sending context unconfirmed
        client.put(
            "/api/ai/config",
            json={
                "provider": "openrouter",
                "openrouter_api_key": "sk-or-v1-dummytestkey123456",
                "openrouter_disclosure_accepted": False,
            },
        )
        bad_ai = client.post("/api/ai/analyze", json={"task_type": "explain_finding", "raw_text": "test"})
        assert bad_ai.status_code == 400

        # 10. Verify GitHub update check failure handling when unconfigured / unreachable
        upd_unconf = client.get("/api/updater/check").json()
        assert upd_unconf["configured"] is False
        assert upd_unconf["error"] is not None

        # 11. Verify backup creation & restore rollback
        bkp = client.post("/api/updater/backup")
        assert bkp.status_code == 200
        bkp_name = bkp.json()["filename"]
        bkps = client.get("/api/updater/backups").json()
        assert any(x["filename"] == bkp_name for x in bkps)
        rest = client.post(f"/api/updater/restore?filename={bkp_name}")
        assert rest.status_code == 200

        # 12. Verify unverified asset review queue & SSE live stream snapshot
        uv_id = isolated_container.asset_repo.upsert_asset(
            project_id=pid,
            asset_type="subdomain",
            value="staging.lab.local",
            domain="staging.lab.local",
            verification_status="unverified",
            discovery_source="passive_test",
        )
        uv_list = client.get(f"/api/assets?project_id={pid}&verification_status=unverified").json()
        assert any(a["id"] == uv_id for a in uv_list)
        rev = client.post(
            f"/api/projects/{pid}/assets/review",
            json={"asset_ids": [uv_id], "action": "approve", "add_to_scope": True},
        )
        assert rev.status_code == 200 and rev.json()["updated"] == 1
        assert isolated_container.scope_engine.check_target(pid, "staging.lab.local", "web_assessment").allowed is True

        # 13. Verify SSE live stream emits initial snapshot event
        with client.stream("GET", "/api/tasks/stream") as stream_resp:
            assert stream_resp.status_code == 200
            first_chunk = next(stream_resp.iter_lines())
            assert "snapshot" in first_chunk

        # 14. Verify auth posture policy endpoint explicitly confirms brute-force tools disabled
        pol = client.get("/api/scans/auth-posture/policy").json()
        assert pol["automated_credential_guessing_enabled"] is False
        assert pol["hydra_medusa_execution_supported"] is False


def test_real_nmap_loopback_integration(local_lab_server):
    """Run real Nmap TCP + service identification against localhost lab fixture when nmap is installed."""
    import subprocess
    from app.adapters.nmap_adapter import (
        build_service_enum_command,
        build_tcp_full_command,
        find_nmap,
        parse_nmap_xml,
    )

    nmap_bin = find_nmap()
    if not nmap_bin:
        pytest.skip("nmap binary is not installed natively on this host")

    tcp_cmd = build_tcp_full_command(nmap_bin, ["127.0.0.1"], ports_spec=str(local_lab_server), use_syn=False)
    tcp_proc = subprocess.run(tcp_cmd, capture_output=True, text=True, timeout=30)
    assert tcp_proc.returncode == 0, tcp_proc.stderr
    tcp_hosts = parse_nmap_xml(tcp_proc.stdout)
    assert any(p.port == local_lab_server and p.state == "open" for h in tcp_hosts for p in h.ports)

    svc_cmd = build_service_enum_command(
        nmap_bin, "127.0.0.1", [local_lab_server], scripts=["http-title", "http-headers"]
    )
    svc_proc = subprocess.run(svc_cmd, capture_output=True, text=True, timeout=30)
    assert svc_proc.returncode == 0, svc_proc.stderr
    svc_hosts = parse_nmap_xml(svc_proc.stdout)
    matched = [p for h in svc_hosts for p in h.ports if p.port == local_lab_server]
    assert matched and matched[0].state == "open" and "http" in (matched[0].service_name or "")
