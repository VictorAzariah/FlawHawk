"""
FlawHawk v2.2.0 Regression & Feature Tests:
- Prowler v5 CSPM / IaC adapter (`find_prowler`, command sanitization, OCSF & legacy JSON parsers)
- Cloud live-provider explicit authorization gate + `/api/tools/preview-command` preset for `prowler`
- Extended tool adapters (`arjun`, `zap`, `netexec`, `enum4linux-ng`, `rpcclient`, `cloud_enum`, `lazys3` policy)
- Registry & Docker wiring completeness (`45` tools including `prowler`, `whatweb`, `testssl`, `sqlmap`)
- Optional SMTP Email Report Delivery (`SecretVault` masking, CRLF/header-injection rejection, end-to-end local loopback SMTP sink delivery with attachment!)
"""

from __future__ import annotations

import asyncio
import email
import json
import os
import socketserver
import threading
from pathlib import Path
from typing import List

import pytest
from fastapi.testclient import TestClient

from app.adapters.additional_tools import (
    describe_lazys3_policy,
    parse_arjun_json,
    parse_zap_json,
    run_cloud_enum_scoped,
)
from app.adapters.base import UnsafeArgumentError
from app.adapters.prowler_adapter import (
    build_prowler_command,
    parse_prowler_json,
)
from app.adapters.tool_registry import TOOL_BY_NAME, TOOL_REGISTRY
from app.adapters.web_tools import build_validated_custom_command, get_tool_presets_catalog
from app.config import APP_VERSION
from app.container import AppContainer
from app.core.celery_app import celery_app
from app.main import create_app
from app.services.email_service import (
    parse_recipient_list,
    validate_email_address,
)


@pytest.fixture()
def api_client(tmp_path):
    container = AppContainer(db_path=tmp_path / "fh_v22.sqlite", vault_path=tmp_path / "fh_vault.json")
    app = create_app(container=container)
    with TestClient(app) as client:
        yield client, app


def _create_project(client: TestClient, name: str = "V22Proj") -> str:
    r = client.post(
        "/api/projects",
        json={
            "name": name,
            "description": "Isolated v2.2 test project",
            "notes": "",
            "scope": {
                "authorized_ips": ["127.0.0.1"],
                "authorized_domains": ["127.0.0.1", "localhost"],
            },
        },
    )
    assert r.status_code == 200, r.text
    return r.json()["id"]


class _MiniSMTPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True

    def __init__(self, server_address, handler_cls):
        self.messages: List[bytes] = []
        super().__init__(server_address, handler_cls)


class _MiniSMTPHandler(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b"220 flawhawk-test.local ESMTP ready\r\n")
        in_data = False
        buf = bytearray()
        while True:
            raw = self.rfile.readline()
            if not raw:
                break
            if in_data:
                if raw in (b".\r\n", b".\n"):
                    in_data = False
                    self.server.messages.append(bytes(buf))
                    buf.clear()
                    self.wfile.write(b"250 OK queued\r\n")
                else:
                    buf.extend(raw[1:] if raw.startswith(b"..") else raw)
                continue
            line = raw.decode("utf-8", errors="replace").strip()
            up = line.upper()
            if up.startswith(("EHLO", "HELO")):
                self.wfile.write(b"250-flawhawk-test.local\r\n250-AUTH PLAIN LOGIN\r\n250 OK\r\n")
            elif up.startswith("AUTH"):
                self.wfile.write(b"235 2.7.0 Authentication successful\r\n")
            elif up.startswith("NOOP"):
                self.wfile.write(b"250 OK\r\n")
            elif up.startswith("MAIL FROM"):
                self.wfile.write(b"250 OK\r\n")
            elif up.startswith("RCPT TO"):
                self.wfile.write(b"250 OK\r\n")
            elif up == "DATA":
                in_data = True
                self.wfile.write(b"354 End data with <CR><LF>.<CR><LF>\r\n")
            elif up.startswith("QUIT"):
                self.wfile.write(b"221 Bye\r\n")
                break
            else:
                self.wfile.write(b"250 OK\r\n")


def test_prowler_registry_presets_command_builder_and_parsers(api_client):
    client, _app = api_client
    assert APP_VERSION == "2.3.0"
    assert len(TOOL_REGISTRY) == 46
    assert "prowler" in TOOL_BY_NAME
    assert "surface_ip_inventory" in TOOL_BY_NAME
    assert TOOL_BY_NAME["surface_ip_inventory"]["docker_service"] == "backend"
    assert TOOL_BY_NAME["prowler"]["docker_service"] == "worker-cloud"
    for tn in ("whatweb", "testssl", "sqlmap"):
        assert TOOL_BY_NAME[tn]["docker_service"] == "worker-web"

    # Celery distributed tasks registered cleanly
    assert "flawhawk.cloud.run_prowler_scan" in celery_app.tasks
    assert "flawhawk.web.exec_tool" in celery_app.tasks
    assert "flawhawk.network.exec_probe" in celery_app.tasks

    # Command builder & injection guardrails
    cmd_iac = build_prowler_command("/usr/local/bin/prowler", "iac", target_path="/app/docker", output_dir="/tmp/out")
    assert cmd_iac[:4] == ["/usr/local/bin/prowler", "iac", "--scan-path", "/app/docker"]
    assert "json-ocsf" in cmd_iac and "--ignore-exit-code-3" in cmd_iac

    cmd_aws = build_prowler_command("prowler", "aws", services=["s3", "iam"], compliance="cis_3.0_aws", severity=["high", "critical"])
    assert "--service" in cmd_aws and "s3" in cmd_aws and "--compliance" in cmd_aws

    with pytest.raises(UnsafeArgumentError):
        build_prowler_command("prowler", "iac", target_path="/app;whoami")
    with pytest.raises(UnsafeArgumentError):
        build_prowler_command("prowler", "aws", services=["--evil"])

    # OCSF JSON parser skips PASS and emits FAIL
    ocsf_payload = json.dumps([
        {
            "status_code": "PASS",
            "severity": "low",
            "finding_info": {"uid": "chk-pass", "title": "Should be skipped"},
        },
        {
            "status_code": "FAIL",
            "severity": "high",
            "metadata": {"event_code": "AVD-DS-0002"},
            "finding_info": {"title": "Container running as root", "desc": "Dockerfile lacks USER directive"},
            "cloud": {"provider": "iac", "region": "local"},
            "resources": [{"uid": "/app/docker/Dockerfile.backend", "type": "dockerfile"}],
            "remediation": {"desc": "Add a non-root USER instruction."},
            "unmapped": {"service_name": "dockerfile", "compliance": {"CIS": ["4.1"]}},
        },
    ])
    recs = parse_prowler_json(ocsf_payload, default_provider="iac")
    assert len(recs) == 1
    assert recs[0].finding_id == "AVD-DS-0002"
    assert recs[0].severity == "high"
    assert recs[0].compliance == ["CIS: 4.1"]

    # Preset & preview endpoint
    presets = get_tool_presets_catalog()
    assert "prowler" in presets
    prev = build_validated_custom_command("prowler", "/app/docker", {"preset": "iac"})
    assert "prowler" in prev["command_preview"] and "--scan-path" in prev["command_preview"]

    # Live cloud provider gated cleanly without explicit approval
    pid = _create_project(client, "ProwlerGateProj")
    res = client.post(
        "/api/scans/cloud",
        json={
            "project_id": pid,
            "run_prowler": True,
            "prowler_provider": "aws",
            "approve_live_cloud_prowler": False,
        },
    )
    assert res.status_code == 200
    tid = res.json()["task_ids"][0]
    import time
    for _ in range(25):
        t = client.get(f"/api/tasks/{tid}").json()
        if t["status"] in ("completed", "failed"):
            break
        time.sleep(0.15)
    assert t["status"] == "completed"
    # Verify blocked result persisted cleanly inside task results JSON
    res_raw = t.get("results_json") or t.get("result_json") or "{}"
    res_obj = json.loads(res_raw) if isinstance(res_raw, str) else res_raw
    assert res_obj["prowler"]["blocked"] is True


def test_extended_parsers_and_safety_boundaries():
    assert parse_arjun_json(json.dumps({"https://127.0.0.1/api": ["debug", "user_id"]})) == ["debug", "user_id"]
    zap_f = parse_zap_json(
        json.dumps({"site": [{"alerts": [{"name": "Missing CSP", "riskcode": "2", "cweid": "693", "desc": "No CSP"}]}]}),
        "http://127.0.0.1:8080",
    )
    assert len(zap_f) == 1 and zap_f[0]["severity"] == "medium" and zap_f[0]["cwe"] == "CWE-693"

    ce = asyncio.run(run_cloud_enum_scoped(None, "cloud_enum", "acme", authorized=False))
    assert ce["executed"] is False
    ls_pol = describe_lazys3_policy()
    assert ls_pol["blind_bucket_bruteforce_enabled"] is False


def test_optional_email_validation_vault_and_loopback_smtp_delivery(api_client):
    client, _app = api_client

    # Validation & CRLF / header-injection guards
    assert validate_email_address("sec-ops@example.com") == "sec-ops@example.com"
    assert parse_recipient_list("a@example.com, b@example.com; a@example.com") == ["a@example.com", "b@example.com"]
    for bad in ("bad\r\nBcc: evil@attacker.tld", "not-an-email", "a@b", ""):
        with pytest.raises(ValueError):
            validate_email_address(bad)

    # Disabled by default
    st = client.get("/api/integrations/email/status")
    assert st.status_code == 200
    assert st.json()["enabled"] is False
    pid = _create_project(client, "EmailProj")
    blocked = client.post("/api/integrations/email/send", json={"project_id": pid, "recipients": "ops@example.com", "format": "html"})
    assert blocked.status_code == 400

    # Spin up isolated local loopback SMTP sink
    srv = _MiniSMTPServer(("127.0.0.1", 0), _MiniSMTPHandler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        upd = client.put(
            "/api/integrations/email/config",
            json={
                "enabled": True,
                "smtp_host": "127.0.0.1",
                "smtp_port": port,
                "security_mode": "none",
                "smtp_username": "flawhawk@test.local",
                "smtp_password": "SuperSecretSmtpPassword123!",
                "from_address": "flawhawk@test.local",
                "default_recipient": "analyst@test.local",
                "auto_send_on_scan_complete": False,
                "default_format": "html",
            },
        )
        assert upd.status_code == 200, upd.text
        cfg = upd.json()
        assert cfg["password_configured"] is True
        assert "SuperSecretSmtpPassword123!" not in json.dumps(cfg)

        test_r = client.post("/api/integrations/email/test")
        assert test_r.status_code == 200 and test_r.json()["ok"] is True

        sent_r = client.post(
            "/api/integrations/email/send",
            json={
                "project_id": pid,
                "recipients": "analyst@test.local",
                "format": "html",
                "subject": "FlawHawk QA Verification",
                "note": "Attached redacted report.",
            },
        )
        assert sent_r.status_code == 200, sent_r.text
        assert sent_r.json()["sent"] is True
        assert len(srv.messages) == 1

        parsed_msg = email.message_from_bytes(srv.messages[0])
        assert parsed_msg["To"] == "analyst@test.local"
        assert "FlawHawk QA Verification" in parsed_msg["Subject"]
        attachments = [p.get_filename() for p in parsed_msg.walk() if p.get_filename()]
        assert any(fn.endswith(".html") for fn in attachments)
        raw_mail = srv.messages[0].decode("utf-8", errors="replace")
        assert "SuperSecretSmtpPassword123!" not in raw_mail

        cleared = client.delete("/api/integrations/email/password")
        assert cleared.status_code == 200 and cleared.json()["password_configured"] is False
    finally:
        srv.shutdown()
        srv.server_close()
