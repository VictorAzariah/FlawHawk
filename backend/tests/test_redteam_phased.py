"""Tests for the organized 8-phase non-destructive Red Team assessment pipeline."""

from __future__ import annotations

import time
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from app.adapters.base import ExecutionResult
from app.adapters.nmap_adapter import NmapHostResult, NmapPortRecord


@pytest.fixture()
def api_client(test_app):
    with TestClient(test_app) as client:
        yield client, test_app


def _create_project(client, name: str = "RedTeamPhased") -> str:
    resp = client.post(
        "/api/projects",
        json={
            "name": name,
            "description": "Phased Red Team test",
            "notes": "",
            "scope": {
                "authorized_ips": ["127.0.0.1"],
                "authorized_cidrs": [],
                "authorized_domains": ["lab.local"],
                "excluded_ips": [],
                "excluded_domains": [],
                "permitted_categories": ["port_scan", "service_enum", "network_audit", "web_assessment", "subdomain_passive"],
                "testing_window_enabled": False,
                "testing_window_start": "00:00",
                "testing_window_end": "23:59",
                "rate_limit_rps": 10.0,
                "max_concurrent_targets": 2,
                "authorization_notes": "Authorized unit test",
                "contact_info": "qa@local",
            },
        },
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["id"]


def _wait_task(client, task_id: str, timeout: float = 20.0) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        tasks = client.get("/api/tasks").json()
        t = next((x for x in tasks if x["id"] == task_id), None)
        if t and t["status"] in ("completed", "failed", "cancelled"):
            return t
        time.sleep(0.1)
    raise AssertionError(f"Task {task_id} timed out")


def test_redteam_passive_gates_active_phases(api_client):
    client, app = api_client
    pid = _create_project(client, "RedTeamPassiveGate")
    orch = app.state.container.orchestrator

    mock_disc = AsyncMock(return_value={"discovered_subdomains": [], "resolved_subdomains": []})
    mock_nmap = AsyncMock()
    mock_web = AsyncMock()

    with (
        patch("app.services.scan_orchestrator.run_passive_subdomain_discovery", mock_disc),
        patch("app.services.scan_orchestrator.check_dns_zone_transfer", return_value={"axfr_allowed": False, "findings": []}),
        patch.object(orch.cloud_assessor, "inspect_domain_cloud_dns", AsyncMock(return_value={"cloud_indicators": []})),
        patch("app.services.scan_orchestrator._find", return_value=None),
        patch("app.services.scan_orchestrator.REDIS_URL", ""),
        patch.object(orch, "_run_nmap_phase", mock_nmap),
        patch.object(orch, "_run_web_sequence", mock_web),
    ):
        resp = client.post(
            "/api/scans/redteam",
            json={
                "project_id": pid,
                "primary_domain": "lab.local",
                "company_ip_ranges": ["127.0.0.1"],
                "use_endpoint_galaxy": False,
                "approve_active_recon": False,
                "run_network_audit": True,
                "run_web_assessment": True,
            },
        )
        assert resp.status_code == 200, resp.text
        t = _wait_task(client, resp.json()["task_ids"][0])
        assert t["status"] == "completed", t

    assert mock_nmap.await_count == 0
    assert mock_web.await_count == 0


def test_redteam_chains_recon_ports_per_port_audit_web_discovery_and_safe_checks(api_client):
    client, app = api_client
    pid = _create_project(client, "RedTeamFullChain")
    orch = app.state.container.orchestrator
    order: list[str] = []

    async def fake_nmap(_ctx, _nmap, scan_kind, target_ip, **kwargs):
        order.append(f"nmap_{scan_kind}:{target_ip}")
        exec_res = ExecutionResult(
            command=["nmap"],
            command_str=f"nmap {scan_kind} {target_ip}",
            working_directory=".",
            tool_version="7.95",
            exit_code=0,
            stdout="",
            stderr="",
        )
        if scan_kind == "tcp":
            ports = [
                NmapPortRecord(port=22, protocol="tcp", state="open", service_name="ssh"),
                NmapPortRecord(port=8080, protocol="tcp", state="open", service_name="http"),
            ]
        else:
            assert kwargs.get("ports") == [22, 8080]
            ports = [
                NmapPortRecord(port=22, protocol="tcp", state="open", service_name="ssh", product="OpenSSH", version="9.6"),
                NmapPortRecord(port=8080, protocol="tcp", state="open", service_name="http", product="nginx", version="1.24"),
            ]
        return exec_res, [NmapHostResult(ip=target_ip, status="up", ports=ports)]

    async def fake_net_audit(_ctx, _pid, targets, **kwargs):
        assert targets == ["127.0.0.1"]
        assert kwargs.get("ports") == [22, 8080]
        order.append("network_audit:22,8080")
        return [{"target": "127.0.0.1", "checks_run": ["ssh:22"], "findings": []}]

    async def fake_probe(host, port, **_kwargs):
        if host == "127.0.0.1" and port == 8080:
            order.append("web_probe:8080:web")
            return {"is_web": True, "web_status": "yes", "scheme": "http", "url": "http://127.0.0.1:8080", "server": "nginx", "title": "Lab", "confidence": "high"}
        return {"is_web": False, "web_status": "no", "scheme": "", "url": "", "server": "", "title": "", "confidence": "high"}

    async def fake_web_seq(_ctx, _pid, _run_id, url, **kwargs):
        order.append(f"web_assess:{url}")
        return {"url": url}

    class FakeNmap:
        def __init__(self, *_a, **_kw):
            self.binary = "/usr/bin/nmap"

        def is_available(self):
            return True

    with (
        patch("app.services.scan_orchestrator.run_passive_subdomain_discovery", AsyncMock(return_value={"discovered_subdomains": [], "resolved_subdomains": []})),
        patch("app.services.scan_orchestrator.check_dns_zone_transfer", return_value={"axfr_allowed": False, "findings": []}),
        patch.object(orch.cloud_assessor, "inspect_domain_cloud_dns", AsyncMock(return_value={"cloud_indicators": []})),
        patch("app.services.scan_orchestrator._find", return_value=None),
        patch("app.services.scan_orchestrator.REDIS_URL", ""),
        patch("app.services.scan_orchestrator.NmapAdapter", FakeNmap),
        patch.object(orch, "_run_nmap_phase", side_effect=fake_nmap),
        patch.object(orch, "_evaluate_nmap_ports_cve_intel", AsyncMock()),
        patch.object(orch.network_assessor, "audit_targets", side_effect=fake_net_audit),
        patch.object(orch.web_assessor, "probe_port_for_web", side_effect=fake_probe),
        patch.object(orch, "_run_web_sequence", side_effect=fake_web_seq),
    ):
        resp = client.post(
            "/api/scans/redteam",
            json={
                "project_id": pid,
                "primary_domain": "lab.local",
                "company_ip_ranges": ["127.0.0.1"],
                "use_endpoint_galaxy": False,
                "approve_active_recon": True,
                "run_network_audit": True,
                "run_web_discovery": True,
                "run_web_assessment": True,
                "run_nuclei": True,
            },
        )
        assert resp.status_code == 200, resp.text
        t = _wait_task(client, resp.json()["task_ids"][0])
        assert t["status"] == "completed", t

    assert order == [
        "nmap_tcp:127.0.0.1",
        "nmap_service:127.0.0.1",
        "network_audit:22,8080",
        "web_probe:8080:web",
        "web_assess:http://127.0.0.1:8080",
    ]
