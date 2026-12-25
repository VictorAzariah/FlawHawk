"""Tests for per-tool Install and Update API endpoints and Docker/local recipes."""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def api_client(test_app):
    with TestClient(test_app) as client:
        yield client, test_app


def test_single_tool_install_and_update_validation_and_bundled_protection(api_client):
    client, _app = api_client

    assert client.post("/api/tools/nonexistent_tool/install").status_code == 404
    assert client.post("/api/tools/nonexistent_tool/update").status_code == 404

    for bundled in ("pathplunderer", "endpoint_galaxy"):
        r_inst = client.post(f"/api/tools/{bundled}/install")
        assert r_inst.status_code == 200
        assert r_inst.json()["status"] == "preserved_local"

        r_upd = client.post(f"/api/tools/{bundled}/update")
        assert r_upd.status_code == 200
        assert r_upd.json()["status"] == "preserved_local"


def test_single_tool_docker_recipes_and_manual_guidance(api_client, monkeypatch):
    client, app = api_client
    tm = app.state.container.tool_manager
    monkeypatch.setenv("FLAWHAWK_DOCKER", "1")

    # External / desktop tools return manual_required rather than running unsafe shell commands
    for ext in ("burpsuite", "bloodhound", "lazys3"):
        resp = client.post(f"/api/tools/{ext}/install")
        assert resp.status_code == 200
        assert resp.json()["status"] == "manual_required"

    # Verified recipes resolve to proper worker services
    from app.adapters.tool_registry import TOOL_BY_NAME

    svc_c, argv_c, note_c = tm._docker_install_command_for_tool("cloud_enum", TOOL_BY_NAME["cloud_enum"], "install")
    assert svc_c == "worker-cloud" and note_c is None and argv_c

    svc_f, argv_f, note_f = tm._docker_install_command_for_tool("feroxbuster", TOOL_BY_NAME["feroxbuster"], "install")
    assert svc_f == "worker-web" and note_f is None and argv_f

    svc_nk, argv_nk, note_nk = tm._docker_install_command_for_tool("nikto", TOOL_BY_NAME["nikto"], "update")
    assert svc_nk == "worker-web" and note_nk is None and argv_nk

    svc_nxc, argv_nxc, note_nxc = tm._docker_install_command_for_tool("netexec", TOOL_BY_NAME["netexec"], "update")
    assert svc_nxc == "worker-network" and note_nxc is None and argv_nxc

    svc_n, argv_n, note_n = tm._docker_install_command_for_tool("nuclei", TOOL_BY_NAME["nuclei"], "update")
    assert svc_n == "worker-web" and note_n is None and "sha256sum" in " ".join(argv_n)

    # sqlmap warning line must never shadow the actual version string
    from app.adapters.base import extract_clean_version
    assert extract_clean_version("1.9.6#stable\n[13:18:33] [WARNING] your sqlmap version is outdated") == "1.9.6#stable"
    assert extract_clean_version("1.10.12#pip\n") == "1.10.12#pip"


def test_single_tool_update_endpoint_delegates_cleanly(api_client):
    client, app = api_client
    fake_res = {
        "tool": "whatweb",
        "action": "update",
        "mode": "docker",
        "container": "flawhawk-worker-web",
        "status": "up_to_date",
        "version": "WhatWeb version 0.5.5",
        "detail": "Already at latest version.",
    }
    mock = AsyncMock(return_value=fake_res)
    with patch.object(app.state.container.tool_manager, "manage_single_tool", mock):
        r = client.post("/api/tools/whatweb/update")
        assert r.status_code == 200
        assert r.json() == fake_res
    assert mock.await_args.kwargs["action"] == "update"
