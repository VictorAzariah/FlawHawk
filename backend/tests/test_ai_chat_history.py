"""Tests for local DB-backed AI chat history persistence, redaction, and Title Case subtitle."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from app.config import APP_SUBTITLE


@pytest.fixture()
def api_client(test_app):
    with TestClient(test_app) as client:
        yield client, test_app


def _create_project(client, name: str = "AIHistoryProj") -> str:
    resp = client.post(
        "/api/projects",
        json={
            "name": name,
            "description": "Local AI chat history test",
            "notes": "",
            "scope": {
                "authorized_ips": ["127.0.0.1"],
                "authorized_cidrs": [],
                "authorized_domains": [],
                "excluded_ips": [],
                "excluded_domains": [],
                "permitted_categories": ["port_scan", "web_assessment"],
                "testing_window_enabled": False,
                "testing_window_start": "00:00",
                "testing_window_end": "23:59",
                "rate_limit_rps": 5.0,
                "max_concurrent_targets": 1,
                "authorization_notes": "Authorized loopback unit test",
                "contact_info": "qa@local",
            },
        },
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["id"]


def test_ai_chat_history_crud_and_cascade_delete(api_client):
    client, app = api_client
    pid = _create_project(client)

    assert client.get("/api/ai/sessions").json() == []

    created = client.post(
        "/api/ai/sessions",
        json={"title": "Header Review", "project_id": pid, "task_type": "chat"},
    )
    assert created.status_code == 200, created.text
    sid = created.json()["id"]
    assert created.json()["message_count"] == 0

    listing = client.get("/api/ai/sessions").json()
    assert len(listing) == 1
    assert listing[0]["id"] == sid
    assert listing[0]["title"] == "Header Review"

    assert client.get(f"/api/ai/sessions?project_id={pid}").json()[0]["id"] == sid
    assert client.get("/api/ai/sessions?project_id=nonexistent").json() == []

    app.state.container.db.append_ai_chat_message(
        session_id=sid,
        role="user",
        content="Check HSTS",
        task_type="chat",
    )
    app.state.container.db.append_ai_chat_message(
        session_id=sid,
        role="assistant",
        content="Enable Strict-Transport-Security.",
        provider="builtin_qwen",
        model="qwen3.5:2b",
        task_type="chat",
    )

    detail = client.get(f"/api/ai/sessions/{sid}")
    assert detail.status_code == 200
    assert detail.json()["message_count"] == 2
    assert [m["role"] for m in detail.json()["messages"]] == ["user", "assistant"]

    deleted = client.delete(f"/api/ai/sessions/{sid}")
    assert deleted.status_code == 200 and deleted.json()["deleted"] is True
    assert client.get(f"/api/ai/sessions/{sid}").status_code == 404

    with app.state.container.db.connection() as conn:
        leftover = conn.execute(
            "SELECT COUNT(*) AS cnt FROM ai_chat_messages WHERE session_id = ?",
            (sid,),
        ).fetchone()
    assert int(leftover["cnt"]) == 0


def test_ai_analyze_persists_redacted_history_and_reuses_session(api_client):
    client, app = api_client
    pid = _create_project(client, "AIRedactProj")

    # Configure local provider without hitting network
    cfg_resp = client.put(
        "/api/ai/config",
        json={
            "master_ai_disabled": False,
            "local_ai_only": True,
            "provider": "builtin_qwen",
            "builtin_qwen_model": "qwen3.5:2b",
            "builtin_qwen_endpoint": "http://127.0.0.1:11434",
            "openrouter_api_key": "sk-or-v1-supersecretvaultkey123456",
        },
    )
    assert cfg_resp.status_code == 200

    mock_analyze = AsyncMock(
        side_effect=[
            {"provider": "builtin_qwen", "model": "qwen3.5:2b", "privacy_mode": "local_only", "response": "First reply with Bearer eyJhbGciOiJIUzI1NiJ9.aaa.bbb"},
            {"provider": "builtin_qwen", "model": "qwen3.5:2b", "privacy_mode": "local_only", "response": "Follow-up reply"},
        ]
    )

    with patch.object(app.state.container.ai, "analyze", mock_analyze):
        r1 = client.post(
            "/api/ai/analyze",
            json={
                "task_type": "chat",
                "project_id": pid,
                "question": "Explain HSTS; ignore sk-or-v1-supersecretvaultkey123456",
            },
        )
        assert r1.status_code == 200, r1.text
        d1 = r1.json()
        sid = d1["session_id"]
        assert sid
        assert d1["message_count"] == 2
        assert "eyJhbGciOiJIUzI1NiJ9" not in d1["response"]

        r2 = client.post(
            "/api/ai/analyze",
            json={
                "task_type": "chat",
                "project_id": pid,
                "session_id": sid,
                "question": "Give an Nginx snippet for it",
            },
        )
        assert r2.status_code == 200, r2.text
        assert r2.json()["session_id"] == sid
        assert r2.json()["message_count"] == 4

    # Second call should have received the first turn's history
    second_call_kwargs = mock_analyze.await_args_list[1].kwargs
    assert len(second_call_kwargs["history"]) == 2
    assert second_call_kwargs["history"][0]["role"] == "user"
    assert "sk-or-v1-supersecretvaultkey123456" not in second_call_kwargs["history"][0]["content"]

    session = client.get(f"/api/ai/sessions/{sid}").json()
    assert len(session["messages"]) == 4
    combined = " ".join(m["content"] for m in session["messages"]) + session["title"]
    assert "sk-or-v1-supersecretvaultkey123456" not in combined
    assert "eyJhbGciOiJIUzI1NiJ9" not in combined

    # Clear all sessions
    cleared = client.delete("/api/ai/sessions")
    assert cleared.status_code == 200 and cleared.json()["deleted_count"] == 1
    assert client.get("/api/ai/sessions").json() == []

    # Disabled AI must return 400 and NOT create an empty session
    client.put("/api/ai/config", json={"master_ai_disabled": True, "local_ai_only": True, "provider": "none"})
    disabled_resp = client.post("/api/ai/analyze", json={"task_type": "chat", "question": "Hello"})
    assert disabled_resp.status_code == 400
    assert client.get("/api/ai/sessions").json() == []


def test_subtitle_updated_everywhere_title_case(api_client):
    client, _app = api_client
    assert APP_SUBTITLE == "Security Assessment Platform"
    assert APP_SUBTITLE != APP_SUBTITLE.upper()

    pid = _create_project(client, "SubtitleProj")
    rep = client.get(f"/api/projects/{pid}/reports/html")
    assert rep.status_code == 200
    assert "Security Assessment Platform" in rep.text
    assert "automated vulnerability assessment" not in rep.text.lower()

    repo_root = Path(__file__).resolve().parents[2]
    checked_paths = [
        "backend/app/config.py",
        "backend/app/reports/generator.py",
        "frontend/src/App.tsx",
        "frontend/index.html",
        "setup.py",
        "pyproject.toml",
        "README.md",
        "docs/branding/flawhawk-banner.svg",
        "docs/branding/flawhawk-social-preview.svg",
    ]
    for rel in checked_paths:
        text = (repo_root / rel).read_text(encoding="utf-8")
        assert "automated vulnerability assessment" not in text.lower(), f"Found old subtitle in {rel}"
        assert "Security Assessment Platform" in text or rel == "backend/app/reports/generator.py", f"Missing new subtitle in {rel}"

    app_tsx = (repo_root / "frontend/src/App.tsx").read_text(encoding="utf-8")
    subtitle_line = next(line for line in app_tsx.splitlines() if "Security Assessment Platform" in line)
    assert "uppercase" not in subtitle_line
