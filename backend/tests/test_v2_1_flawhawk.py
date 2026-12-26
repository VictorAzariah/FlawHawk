"""
FlawHawk v2.1.1 Comprehensive Regression & Feature Matrix Tests:
- FlawHawk rebrand & v2.1.1 metadata across config & web UI root (`/`)
- HTTP 400 (never HTTP 500) on empty or missing `project_id` across scan endpoints
- Silent open Telnet listener always reported (CWE-319) even with zero banner bytes
- Specific CVE validation (`CVE-YYYY-NNNN`) & Nuclei `-id` integration
- Nmap `-oN`/`-oX`/`-oG` and Nessus `.csv`/`.nessus` import parsers & follow-up launch API
- Ready-made tool command presets (`Light`, `Normal`, `Aggressive`, `--wayback`, `cve_lookup`) + safety filter
- Bundled `routes.kite` Kiterunner wordlist + Schemathesis / Pynt / Arjun registration
- Google Cloud (`gcloud`) opt-in export/fetch URI validation & disabled safeguard
"""

from __future__ import annotations

import asyncio
import json
import os
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.adapters.api_tools import PyntAdapter, SchemathesisAdapter, find_pynt, find_schemathesis
from app.adapters.kiterunner_adapter import KiterunnerAdapter, default_api_wordlist
from app.adapters.nuclei_adapter import build_specific_cve_command
from app.adapters.web_tools import TOOL_COMMAND_PRESETS, build_validated_custom_command, get_tool_presets_catalog
from app.config import (
    APP_NAME,
    APP_TAGLINE,
    APP_VERSION,
    DEFAULT_KITERUNNER_ROUTES,
    KITERUNNER_WORDLISTS_DIR,
    list_available_wordlists,
)
from app.container import AppContainer
from app.core.database import Database
from app.core.rate_limiter import HostRateGovernor
from app.core.risk_profiles import validate_cve_ids
from app.core.scope_engine import ScopeEngine
from app.main import create_app
from app.models.schemas import ScopePolicy
from app.services.gcloud_service import validate_gs_uri
from app.services.import_parsers import detect_import_format, parse_imported_scan
from app.services.network_assessor import NetworkAssessor
from app.services.network_probes import probe_telnet_banner


@pytest.fixture()
def api_client(tmp_path):
    os.environ["FLAWHAWK_DATA_DIR"] = str(tmp_path / "fh_data")
    app = create_app()
    with TestClient(app) as client:
        yield client, app


def _create_loopback_project(client: TestClient, name: str = "FlawHawkTestProject") -> str:
    resp = client.post(
        "/api/projects",
        json={
            "name": name,
            "description": "Isolated loopback QA project",
            "notes": "",
            "scope": {
                "authorized_ips": ["127.0.0.1"],
                "authorized_domains": ["127.0.0.1", "localhost"],
            },
        },
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["id"]


def test_rebrand_version_tagline_and_root_ui(api_client):
    client, _app = api_client
    assert APP_NAME == "FlawHawk"
    assert APP_VERSION == "2.3.0"
    assert APP_TAGLINE == "Find the Flaw. Prove the Risk."

    h = client.get("/api/health")
    assert h.status_code == 200
    assert h.json()["app"] == "FlawHawk"
    assert h.json()["version"] == "2.3.0"

    root = client.get("/")
    assert root.status_code == 200
    assert "FlawHawk" in root.text


def test_empty_or_invalid_project_id_returns_400_never_500(api_client):
    client, _app = api_client
    payloads = [
        ("/api/scans/network-audit", {"project_id": "", "targets": ["127.0.0.1"], "ports": [80]}),
        ("/api/scans/network-audit", {"project_id": "missing-id-xyz", "targets": ["127.0.0.1"], "ports": [80]}),
        ("/api/scans/mode1", {"project_id": "", "raw_ips": "127.0.0.1"}),
        ("/api/scans/mode2", {"project_id": "", "raw_records": "127.0.0.1|80"}),
        ("/api/scans/mode3", {"project_id": "", "raw_urls": "http://127.0.0.1:8080"}),
        ("/api/scans/api-assessment", {"project_id": "", "target_url": "http://127.0.0.1:8080"}),
        ("/api/scans/import/preview", {"project_id": "", "raw_content": "Nmap scan report for 127.0.0.1\n80/tcp open http"}),
        ("/api/scans/import/launch", {"project_id": "", "raw_content": "Nmap scan report for 127.0.0.1\n80/tcp open http"}),
    ]
    for path, body in payloads:
        r = client.post(path, json=body)
        assert r.status_code == 400, f"Expected 400 on {path}, got {r.status_code}: {r.text}"


def test_silent_open_telnet_port_always_detected_and_reported(api_client):
    client, app = api_client
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def _accept_loop():
        srv.settimeout(0.25)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
                # Hold open silently with zero banner bytes
                time.sleep(0.15)
                conn.close()
            except socket.timeout:
                continue
            except OSError:
                break

    t = threading.Thread(target=_accept_loop, daemon=True)
    t.start()
    try:
        res = probe_telnet_banner("127.0.0.1", port, timeout_sec=1.5)
        assert res["tcp_open"] is True
        assert res["banner_confirmed"] is False

        pid = _create_loopback_project(client, "TelnetProj")
        assessor = NetworkAssessor(app.state.container.scope_engine, HostRateGovernor())

        audited = asyncio.run(
            assessor.audit_targets(
                None,
                pid,
                ["127.0.0.1"],
                ports=[port],
                service_map={port: "telnet"},
                checks=["telnet"],
            )
        )
        assert len(audited) == 1
        findings = audited[0]["findings"]
        assert any(f.get("cwe") == "CWE-319" and "Telnet" in f.get("title", "") for f in findings)
    finally:
        stop.set()
        srv.close()


def test_specific_cve_validation_and_nuclei_command():
    cves = validate_cve_ids("cve-2024-6387, CVE-2021-44228")
    assert cves == ["CVE-2024-6387", "CVE-2021-44228"]

    with pytest.raises(ValueError):
        validate_cve_ids("not-a-cve;rm -rf")

    cmd = build_specific_cve_command("nuclei", "http://127.0.0.1:8080", cves, rate_limit_rps=2.0)
    assert "-id" in cmd
    assert "CVE-2024-6387,CVE-2021-44228" in cmd
    assert "-etags" in cmd


def test_tool_command_presets_and_custom_guardrails(api_client):
    client, _app = api_client
    pid = _create_loopback_project(client, "PresetProj")

    res = client.get("/api/tools/presets")
    assert res.status_code == 200
    presets = res.json()["presets"]
    assert "nmap" in presets and "nuclei" in presets and "pathplunderer" in presets
    pp_ids = [p["id"] for p in presets["pathplunderer"]]
    assert {"light", "normal", "aggressive", "wayback"} <= set(pp_ids)

    prev = client.post(
        "/api/tools/preview-command",
        json={
            "tool": "pathplunderer",
            "project_id": pid,
            "target": "http://127.0.0.1:8080",
            "preset": "wayback",
            "options": {},
        },
    )
    assert prev.status_code == 200
    assert "--wayback" in prev.json()["command_preview"]

    bad = client.post(
        "/api/tools/preview-command",
        json={
            "tool": "nuclei",
            "project_id": pid,
            "target": "http://127.0.0.1:8080",
            "preset": "custom",
            "custom_args": "--dos",
            "options": {},
        },
    )
    assert bad.status_code == 400


def test_import_nmap_and_nessus_parsing_and_launch_api(api_client):
    client, app = api_client
    pid = _create_loopback_project(client, "ImportProj")

    nmap_on = """
# Nmap 7.95 scan initiated
Nmap scan report for localhost (127.0.0.1)
Host is up (0.0002s latency).
PORT     STATE SERVICE VERSION
22/tcp   open  ssh     OpenSSH 9.6p1
80/tcp   open  http    nginx 1.24.0
Nmap scan report for 198.51.100.77
22/tcp   open  ssh     OpenSSH 8.2p1
"""
    assert detect_import_format(nmap_on) == "nmap_on"
    prev_res = client.post(
        "/api/scans/import/preview",
        json={"project_id": pid, "raw_content": nmap_on, "format": "auto"},
    )
    assert prev_res.status_code == 200
    pdata = prev_res.json()
    assert pdata["detected_format"] == "nmap_on"
    assert len(pdata["in_scope_hosts"]) == 1
    assert len(pdata["out_of_scope_hosts"]) == 1
    assert pdata["requires_confirmation"] is True
    assert pdata["total_open_ports"] == 2

    nessus_csv = """Host,Protocol,Port,Name,Risk,CVE,Synopsis,Solution,Plugin Output
127.0.0.1,tcp,443,TLS Version 1.0 Protocol Detection,Medium,CVE-2011-3389,Deprecated TLS 1.0 active,Disable TLS 1.0/1.1,Server accepted TLSv1.0 handshake
"""
    ness_prev = client.post(
        "/api/scans/import/preview",
        json={"project_id": pid, "raw_content": nessus_csv, "format": "nessus_csv"},
    )
    assert ness_prev.status_code == 200
    assert ness_prev.json()["total_imported_findings"] == 1

    launch = client.post(
        "/api/scans/import/launch",
        json={
            "project_id": pid,
            "raw_content": nessus_csv,
            "format": "nessus_csv",
            "run_service_enum": False,
            "run_network_audit": False,
            "run_web_discovery": False,
            "run_dir_discovery": False,
            "run_nuclei": False,
            "run_katana": False,
        },
    )
    assert launch.status_code == 200
    body = launch.json()
    assert body["run_id"] and len(body["task_ids"]) == 1

    # Poll until background import task completes cleanly
    for _ in range(30):
        t = client.get(f"/api/tasks/{body['task_ids'][0]}").json()
        if t["status"] in ("completed", "failed"):
            break
        time.sleep(0.15)
    assert t["status"] == "completed"
    f_list = client.get(f"/api/findings?project_id={pid}").json()
    assert any("TLS Version 1.0" in f["title"] for f in f_list)


def test_kiterunner_routes_kite_and_api_tools_and_gcloud(api_client):
    client, _app = api_client
    assert DEFAULT_KITERUNNER_ROUTES.is_file()
    assert DEFAULT_KITERUNNER_ROUTES.stat().st_size > 1_000_000
    assert (KITERUNNER_WORDLISTS_DIR / "routes-small.kite").is_file()
    assert (KITERUNNER_WORDLISTS_DIR / "routes-large.kite").is_file()
    assert not (KITERUNNER_WORDLISTS_DIR / "routes.kite").exists()
    assert not (KITERUNNER_WORDLISTS_DIR / "routes-small.kite.tar.gz").exists()
    assert not (KITERUNNER_WORDLISTS_DIR / "routes-large.kite.tar.gz").exists()

    listed = [w["name"] for w in list_available_wordlists()]
    assert "routes-small.kite" in listed
    assert "routes-large.kite" in listed
    assert default_api_wordlist(prefer_kite=True).endswith("routes-small.kite")

    tools_resp = client.get("/api/tools").json()
    names = {t["name"] for t in tools_resp["tools"]}
    assert {"schemathesis", "pynt", "gcloud", "kiterunner", "arjun"} <= names

    # Check gcloud strict URI & disabled upload guard
    assert validate_gs_uri("gs://flawhawk-qa-bucket/reports") == "gs://flawhawk-qa-bucket/reports"
    with pytest.raises(ValueError):
        validate_gs_uri("gs://bad;whoami")

    g_st = client.get("/api/integrations/gcloud/status")
    assert g_st.status_code == 200
    pid = _create_loopback_project(client, "GCloudProj")
    exp = client.post("/api/integrations/gcloud/export", json={"project_id": pid, "format": "html", "bucket_uri": "gs://flawhawk-qa-bucket"})
    assert exp.status_code == 400  # disabled by default

    # Safety boundary verification: zero multi-wordlist POST Intruder or loxs brute endpoints exist
    paths = set(client.get("/openapi.json").json()["paths"].keys())
    assert not any("loxs" in p.lower() or "intruder" in p.lower() for p in paths)


def test_brand_assets_static_files_and_report_crest(api_client):
    client, _app = api_client
    repo_root = Path(__file__).resolve().parents[2]
    for rel in (
        "docs/branding/flawhawk-logo.svg",
        "docs/branding/flawhawk-logo.png",
        "docs/branding/flawhawk-banner.png",
        "docs/branding/flawhawk-social-preview.png",
    ):
        assert (repo_root / rel).is_file(), f"Missing brand asset: {rel}"

    dist_dir = repo_root / "frontend" / "dist"
    if (dist_dir / "index.html").is_file():
        svg_r = client.get("/flawhawk-logo.svg")
        assert svg_r.status_code == 200
        assert "<svg" in svg_r.text and "FlawHawk Logo" in svg_r.text

        fav_r = client.get("/favicon.svg")
        assert fav_r.status_code == 200
        assert "<svg" in fav_r.text

        png_r = client.get("/flawhawk-logo.png")
        assert png_r.status_code == 200
        assert png_r.content.startswith(b"\x89PNG\r\n\x1a\n")

    pid = _create_loopback_project(client, "BrandReportProj")
    rep = client.get(f"/api/projects/{pid}/reports/html")
    assert rep.status_code == 200
    assert 'aria-label="FlawHawk"' in rep.text
    assert "data:image/png;base64," in rep.text

