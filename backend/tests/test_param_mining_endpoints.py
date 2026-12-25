"""Tests for discovered endpoints, suspected parameter classification, and standalone param mining API."""

from __future__ import annotations

import time
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from app.adapters.base import ExecutionResult
from app.services.param_classifier import classify_parameters, extract_url_params


@pytest.fixture()
def api_client(test_app):
    with TestClient(test_app) as client:
        yield client, test_app


def _create_project(client, name: str = "ParamMineProj") -> str:
    resp = client.post(
        "/api/projects",
        json={
            "name": name,
            "description": "Endpoints & parameter mining test",
            "notes": "",
            "scope": {
                "authorized_ips": ["127.0.0.1"],
                "authorized_cidrs": [],
                "authorized_domains": ["localhost"],
                "excluded_ips": [],
                "excluded_domains": [],
                "permitted_categories": ["web_assessment"],
                "testing_window_enabled": False,
                "testing_window_start": "00:00",
                "testing_window_end": "23:59",
                "rate_limit_rps": 5.0,
                "max_concurrent_targets": 2,
                "authorization_notes": "Unit test",
                "contact_info": "qa@local",
            },
        },
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["id"]


def test_param_classifier_tags_review_categories():
    params = extract_url_params("http://127.0.0.1:8080/search?q=hello&user_id=42&next=https://example.com&file=report.pdf")
    assert params == ["file", "next", "q", "user_id"]

    res = classify_parameters(params)
    assert {"sqli", "xss", "ssrf_redirect", "path_lfi", "idor_authz"} <= set(res["suspected_categories"])
    assert "sqli" in res["param_hints"]["user_id"]
    assert "xss" in res["param_hints"]["q"]
    assert "ssrf_redirect" in res["param_hints"]["next"]
    assert "path_lfi" in res["param_hints"]["file"]


def test_param_mining_endpoint_and_inventory_crud(api_client):
    client, app = api_client
    pid = _create_project(client)

    fake_arjun = AsyncMock(
        return_value={
            "execution": ExecutionResult(
                command=["arjun"], command_str="arjun -u http://127.0.0.1:8080/items",
                working_directory=".", tool_version="2.2.7", exit_code=0, stdout="", stderr="",
            ),
            "parameters": ["item_id", "redirect_url", "comment"],
        }
    )

    with (
        patch("app.services.scan_orchestrator._find", return_value="/usr/local/bin/arjun"),
        patch("app.services.scan_orchestrator.run_arjun_discovery", fake_arjun),
    ):
        resp = client.post(
            "/api/scans/param-mine",
            json={"project_id": pid, "raw_urls": "http://127.0.0.1:8080/items", "use_arjun": True, "rate_limit_rps": 3.0},
        )
        assert resp.status_code == 200, resp.text
        tid = resp.json()["task_ids"][0]
        deadline = time.time() + 15.0
        while time.time() < deadline:
            t = next(x for x in client.get("/api/tasks").json() if x["id"] == tid)
            if t["status"] in ("completed", "failed"):
                break
            time.sleep(0.1)
        assert t["status"] == "completed", t

    all_eps = client.get(f"/api/projects/{pid}/endpoints").json()
    assert len(all_eps) == 1
    assert all_eps[0]["source"] == "arjun"
    assert {"sqli", "ssrf_redirect", "xss"} <= set(all_eps[0]["suspected_categories"])

    assert len(client.get(f"/api/projects/{pid}/endpoints?category=sqli").json()) == 1
    assert client.get(f"/api/projects/{pid}/endpoints?category=cmd_review").json() == []
    assert client.delete(f"/api/projects/{pid}/endpoints").json()["deleted_count"] == 1
    assert client.get(f"/api/projects/{pid}/endpoints").json() == []
