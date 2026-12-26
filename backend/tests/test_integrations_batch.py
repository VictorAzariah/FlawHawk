"""Tests for Wapiti default-on-medium, metadata-only searchsploit, surface-ip-inventory, and passive archive intel."""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from app.adapters.base import ExecutionResult, UnsafeArgumentError
from app.adapters.surface_ip_adapter import SurfaceIpInventoryAdapter, parse_ips_file
from app.adapters.wapiti_adapter import (
    WAPITI_SAFE_MODULES,
    build_safe_wapiti_command,
    select_wapiti_modules,
)
from app.services.passive_url_intel import (
    check_urls_liveness,
    fetch_urlscan_endpoints,
    fetch_wayback_cdx_endpoints,
    is_public_domain,
)

SEARCHSPLOIT_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "searchsploit_meta.py"


@pytest.fixture()
def api_client(test_app):
    with TestClient(test_app) as client:
        yield client, test_app


def _create_project(client: TestClient, name: str = "IntegrationsBatchProj") -> str:
    resp = client.post(
        "/api/projects",
        json={
            "name": name,
            "description": "Integration batch tests",
            "notes": "",
            "scope": {
                "authorized_ips": ["127.0.0.1"],
                "authorized_cidrs": ["203.0.113.0/24"],
                "authorized_domains": ["example.com"],
                "excluded_ips": [],
                "excluded_domains": [],
                "permitted_categories": ["web_assessment", "reconnaissance", "port_scan"],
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


def test_wapiti_risk_tiers_and_forbidden_modules():
    assert select_wapiti_modules(None, risk_level="low") == WAPITI_SAFE_MODULES
    for lvl in ("medium", "high"):
        mods = select_wapiti_modules(None, risk_level=lvl)
        assert mods == ["common", "-exec", "-shellshock", "-buster", "-brute_login_form"]

    cmd_low = build_safe_wapiti_command("wapiti", "http://127.0.0.1:8080", "/tmp/out.json", risk_level="low")
    assert cmd_low[cmd_low.index("--max-scan-time") + 1] == "90"
    assert cmd_low[cmd_low.index("-m") + 1] == ",".join(WAPITI_SAFE_MODULES)

    cmd_med = build_safe_wapiti_command("wapiti", "http://127.0.0.1:8080", "/tmp/out.json", risk_level="medium")
    assert "--max-scan-time" not in cmd_med
    assert cmd_med[cmd_med.index("-m") + 1] == "common,-exec,-shellshock,-buster,-brute_login_form"

    # Explicit intrusive modules require approval across all risk levels
    with pytest.raises(UnsafeArgumentError):
        select_wapiti_modules(["sql"], approve_intrusive=False, risk_level="low")
    with pytest.raises(UnsafeArgumentError):
        select_wapiti_modules(["sql"], approve_intrusive=False, risk_level="medium")
    assert "sql" in select_wapiti_modules(["sql"], approve_intrusive=True, risk_level="medium")

    # Forbidden modules always blocked even with approval
    for forbidden in ("exec", "shellshock", "buster", "brute_login_form"):
        with pytest.raises(UnsafeArgumentError):
            select_wapiti_modules([forbidden], approve_intrusive=True, risk_level="high")


def test_searchsploit_meta_cli_lookup_and_blocks_mirror(tmp_path: Path):
    csv_file = tmp_path / "files_exploits.csv"
    csv_file.write_text(
        "id,file,description,date_published,author,type,platform,port,date_added,date_updated,verified,codes,tags,aliases,screenshot_url,application_url,source_url\n"
        '50383,exploits/multiple/webapps/50383.sh,"Apache HTTP Server 2.4.49 - Path Traversal",2021-10-05,Tester,webapps,multiple,,2021-10-05,2021-10-05,1,CVE-2021-41773,,,,,\n'
        '99999,exploits/linux/remote/99999.py,"OpenSSH 8.9 - Sample Advisory",2023-01-01,Tester,remote,linux,,2023-01-01,2023-01-01,1,CVE-2023-0001,,,,,\n',
        encoding="utf-8",
    )
    env = {"EXPLOITDB_CSV_PATH": str(csv_file)}

    p_json = subprocess.run(
        [sys.executable, str(SEARCHSPLOIT_SCRIPT), "-j", "Apache 2.4.49"],
        env=env, capture_output=True, text=True, check=False,
    )
    assert p_json.returncode == 0, p_json.stderr
    data = json.loads(p_json.stdout)
    assert data["DB_MODE"] == "metadata_only"
    assert len(data["RESULTS_EXPLOIT"]) == 1
    assert data["RESULTS_EXPLOIT"][0]["EDB-ID"] == "50383"
    assert data["RESULTS_EXPLOIT"][0]["URL"] == "https://www.exploit-db.com/exploits/50383"

    p_cve = subprocess.run(
        [sys.executable, str(SEARCHSPLOIT_SCRIPT), "--cve", "-j", "CVE-2021-41773"],
        env=env, capture_output=True, text=True, check=False,
    )
    assert p_cve.returncode == 0
    assert len(json.loads(p_cve.stdout)["RESULTS_EXPLOIT"]) == 1

    # Mirror (-m) and examine (-x) must be refused
    for flag in ("-m", "-x"):
        p_blk = subprocess.run(
            [sys.executable, str(SEARCHSPLOIT_SCRIPT), flag, "50383"],
            env=env, capture_output=True, text=True, check=False,
        )
        assert p_blk.returncode == 2
        assert "disabled" in p_blk.stderr.lower()


def test_surface_ip_adapter_parsing_scope_and_redaction(tmp_path: Path):
    ips_file = tmp_path / "ips.txt"
    ips_file.write_text("# comment\n203.0.113.10\n203.0.113.10\nnot-an-ip\n 198.51.100.5 \n", encoding="utf-8")
    assert parse_ips_file(ips_file) == ["203.0.113.10", "198.51.100.5"]

    captured: dict = {}

    async def _fake_exec(ctx, args, cwd=None, timeout_sec=None, tool_version="", env=None, redact_values=None):
        captured["args"] = list(args)
        captured["env"] = dict(env or {})
        captured["redact_values"] = list(redact_values or [])
        out_path = Path(args[args.index("--output") + 1])
        out_path.write_text("203.0.113.42\n", encoding="utf-8")
        if "--scope" in args:
            captured["scope_json"] = json.loads(Path(args[args.index("--scope") + 1]).read_text(encoding="utf-8"))
        return ExecutionResult(
            command=args, command_str="surface-ip-inventory ...", working_directory=cwd or "",
            tool_version="1.0.0", exit_code=0, stdout="", stderr="",
        )

    adapter = SurfaceIpInventoryAdapter(custom_path="/usr/bin/true")
    with (
        patch("app.adapters.surface_ip_adapter.probe_version", new=AsyncMock(return_value="1.0.0")),
        patch("app.adapters.surface_ip_adapter.run_managed_subprocess", side_effect=_fake_exec),
    ):
        res, ips = asyncio.run(
            adapter.collect(
                None,
                providers=["urlscan", "shodan"],
                query="example.com",
                scope_domains=["*.example.com"],
                scope_cidrs=["203.0.113.0/24"],
                api_keys={"shodan_api_key": "SUPER_SECRET_SHODAN_KEY"},
            )
        )
    assert res.exit_code == 0
    assert ips == ["203.0.113.42"]
    assert "--authorized" in captured["args"]
    assert "--no-banner" in captured["args"]
    assert captured["scope_json"] == {"cidrs": ["203.0.113.0/24"], "domains": ["example.com"]}
    assert captured["env"]["SHODAN_API_KEY"] == "SUPER_SECRET_SHODAN_KEY"
    assert "SUPER_SECRET_SHODAN_KEY" in captured["redact_values"]


def test_surface_ip_api_requires_explicit_authorization(api_client):
    client, _ = api_client
    pid = _create_project(client)
    resp = client.post(
        "/api/scans/surface-ip-inventory",
        json={
            "project_id": pid,
            "query": "example.com",
            "providers": ["urlscan"],
            "explicit_authorization": False,
        },
    )
    assert resp.status_code == 400
    assert "authorization" in resp.json()["detail"].lower()


def test_passive_url_intel_domain_guard_archive_filters_and_liveness():
    for non_public in ("127.0.0.1", "::1", "localhost", "192.168.1.10", "app.local", "api.internal", "intranet"):
        assert not is_public_domain(non_public), non_public
    assert is_public_domain("example.com")
    assert is_public_domain("sub.example.org")

    def _mock_client(get_payload, status_code=200):
        resp = MagicMock()
        resp.status_code = status_code
        resp.json.return_value = get_payload
        inst = AsyncMock()
        inst.get = AsyncMock(return_value=resp)
        inst.__aenter__ = AsyncMock(return_value=inst)
        inst.__aexit__ = AsyncMock(return_value=False)
        return inst

    urlscan_payload = {
        "results": [
            {"page": {"url": "https://app.example.com/login?next=/home"}, "task": {"url": "https://app.example.com/logo.png"}},
            {"page": {"url": "https://evil.org/phish"}, "task": {"url": ""}},
        ]
    }
    wayback_payload = [
        ["original"],
        ["https://example.com/api/v1/users?id=7"],
        ["https://example.com/static/site.css"],
        ["https://other-domain.net/secret"],
        ["https://sub.example.com/admin"],
    ]

    with patch("app.services.passive_url_intel.httpx.AsyncClient", return_value=_mock_client(urlscan_payload)):
        us = asyncio.run(fetch_urlscan_endpoints("example.com"))
    assert us == ["https://app.example.com/login?next=/home"]

    with patch("app.services.passive_url_intel.httpx.AsyncClient", return_value=_mock_client(wayback_payload)):
        wb = asyncio.run(fetch_wayback_cdx_endpoints("example.com"))
    assert wb == ["https://example.com/api/v1/users?id=7", "https://sub.example.com/admin"]

    # Non-public targets must never call external APIs
    with patch("app.services.passive_url_intel.httpx.AsyncClient") as cls_mock:
        assert asyncio.run(fetch_urlscan_endpoints("127.0.0.1")) == []
        assert asyncio.run(fetch_wayback_cdx_endpoints("lab.local")) == []
        cls_mock.assert_not_called()

    # Liveness checker: HEAD 405 -> GET fallback 200; out-of-scope returns None without HTTP request
    fake_scope = SimpleNamespace(
        check_target=lambda pid, url, cat: SimpleNamespace(allowed=("example.com" in url))
    )
    live_client = AsyncMock()
    live_client.head = AsyncMock(side_effect=lambda u: SimpleNamespace(status_code=405 if "/fallback" in u else 200))
    live_client.get = AsyncMock(return_value=SimpleNamespace(status_code=200))
    live_client.__aenter__ = AsyncMock(return_value=live_client)
    live_client.__aexit__ = AsyncMock(return_value=False)

    with patch("app.services.passive_url_intel.httpx.AsyncClient", return_value=live_client):
        res_map = asyncio.run(
            check_urls_liveness(
                [
                    "https://example.com/ok",
                    "https://example.com/fallback",
                    "https://blocked.test/skip",
                ],
                scope_engine=fake_scope,
                project_id="p1",
            )
        )
    assert res_map == {
        "https://example.com/ok": 200,
        "https://example.com/fallback": 200,
        "https://blocked.test/skip": None,
    }
    assert live_client.head.call_count == 2
    assert live_client.get.call_count == 1


def test_exploitdb_csv_startup_refresh_atomic_and_fallback(tmp_path: Path):
    from app.services.version_intel import VersionIntelService

    svc = VersionIntelService(db=MagicMock())
    svc._edb_csv_path = tmp_path / "intel_cache" / "files_exploits.csv"
    valid_csv = (
        "id,file,description,date_published,author,type,platform,port,date_added,date_updated,verified,codes,tags,aliases,screenshot_url,application_url,source_url\n"
        '55555,exploits/linux/remote/55555.py,"DemoApp 1.2 - Startup Fresh Row",2026-12-25,QA,remote,linux,,2026-12-25,2026-12-25,1,CVE-2026-9999,,,,,\n'
    )

    def _mock_http(status_code: int, text: str):
        resp = MagicMock()
        resp.status_code = status_code
        resp.text = text
        inst = AsyncMock()
        inst.get = AsyncMock(return_value=resp)
        inst.__aenter__ = AsyncMock(return_value=inst)
        inst.__aexit__ = AsyncMock(return_value=False)
        return inst

    with patch("app.services.version_intel.httpx.AsyncClient", return_value=_mock_http(200, valid_csv)):
        res = asyncio.run(svc.refresh_exploitdb_csv(force=True))
    assert res["status"] == "updated"
    assert res["rows"] == 1
    assert "Startup Fresh Row" in svc._edb_csv_path.read_text(encoding="utf-8")

    # Bad HTML response or HTTP 500 must NOT overwrite existing CSV
    with patch("app.services.version_intel.httpx.AsyncClient", return_value=_mock_http(200, "<html>error</html>\n")):
        res_html = asyncio.run(svc.refresh_exploitdb_csv(force=True))
    assert res_html["status"] == "failed_using_fallback"
    assert "Startup Fresh Row" in svc._edb_csv_path.read_text(encoding="utf-8")

    with patch("app.services.version_intel.httpx.AsyncClient", return_value=_mock_http(500, "server error")):
        res_500 = asyncio.run(svc.refresh_exploitdb_csv(force=True))
    assert res_500["status"] == "failed_using_fallback"
    assert "Startup Fresh Row" in svc._edb_csv_path.read_text(encoding="utf-8")

    # searchsploit_meta.py prefers FLAWHAWK_DATA_DIR/intel_cache/files_exploits.csv
    p_json = subprocess.run(
        [sys.executable, str(SEARCHSPLOIT_SCRIPT), "-j", "DemoApp 1.2"],
        env={"FLAWHAWK_DATA_DIR": str(tmp_path)},
        capture_output=True, text=True, check=False,
    )
    assert p_json.returncode == 0, p_json.stderr
    assert json.loads(p_json.stdout)["RESULTS_EXPLOIT"][0]["EDB-ID"] == "55555"


def test_surface_ip_inventory_registered_in_tools_manager(api_client):
    from app.adapters.tool_manager import ToolManager
    from app.adapters.tool_registry import TOOL_BY_NAME

    assert "surface_ip_inventory" in TOOL_BY_NAME
    meta = TOOL_BY_NAME["surface_ip_inventory"]
    assert meta["docker_service"] == "backend"

    tm = ToolManager()
    svc, argv, note = tm._docker_install_command_for_tool("surface_ip_inventory", meta, "update")
    assert svc == "backend"
    assert argv is not None and "surface-ip-inventory.git" in " ".join(argv)
    assert note is None

    # Startup lifespan triggers Exploit-DB CSV refresh
    client, test_app = api_client
    mock_refresh = AsyncMock(return_value={"status": "updated"})
    with (
        patch.dict("os.environ", {"FLAWHAWK_AUTO_UPDATE_EXPLOITDB": "1"}),
        patch.object(test_app.state.container.orchestrator.version_intel, "refresh_exploitdb_csv", mock_refresh),
    ):
        from app.main import create_app
        with TestClient(create_app(container=test_app.state.container)) as fresh_client:
            assert fresh_client.get("/api/health").status_code == 200
    mock_refresh.assert_awaited_once_with(force=True)


def test_cancel_current_process_skips_only_active_step_and_keeps_task_alive(api_client):
    from app.adapters.base import run_managed_subprocess

    client, test_app = api_client
    pid = _create_project(client, name="CancelProcessProj")
    te = test_app.state.container.task_engine
    stage_flags = {"stage2_ran": False}

    async def _runner(ctx):
        ctx.begin_step("slow_sleep_proc")
        try:
            r1 = await run_managed_subprocess(
                ctx,
                [sys.executable, "-c", "import time; time.sleep(60)"],
                cwd="/tmp",
                timeout_sec=None,
            )
        finally:
            ctx.end_step()
        assert r1.cancelled_by_user is True
        stage_flags["stage2_ran"] = True
        return {"stage1_cancelled": True, "stage2_ran": True}

    async def _submit():
        return te.submit_task(
            project_id=pid,
            mode="mode3_web",
            target="http://example.com",
            tool="test",
            operation="Cancel Process Test",
            runner=_runner,
        )

    tid = client.portal.call(_submit)

    import time
    for _ in range(50):
        t = client.get(f"/api/tasks/{tid}").json()
        if t.get("can_cancel_process") and t.get("pid"):
            break
        time.sleep(0.1)
    assert client.get(f"/api/tasks/{tid}").json().get("can_cancel_process") is True

    resp = client.post(f"/api/tasks/{tid}/cancel-process")
    assert resp.status_code == 200
    assert resp.json()["cancelled_process"] is True

    for _ in range(50):
        t = client.get(f"/api/tasks/{tid}").json()
        if t["status"] in ("completed", "failed", "cancelled"):
            break
        time.sleep(0.1)
    final_task = client.get(f"/api/tasks/{tid}").json()
    assert final_task["status"] == "completed", final_task
    assert stage_flags["stage2_ran"] is True


def test_live_stats_flags_and_no_premature_timeouts():
    from app.adapters.nmap_adapter import build_service_enum_command, build_tcp_profile_command
    from app.adapters.nuclei_adapter import build_safe_nuclei_command
    from app.adapters.base import run_managed_subprocess

    nmap_svc = build_service_enum_command("nmap", "example.com", [80], risk_level="medium")
    assert "--stats-every" in nmap_svc and "5s" in nmap_svc
    assert "--script-timeout" not in nmap_svc

    nmap_tcp = build_tcp_profile_command("nmap", ["example.com"], risk_level="medium")
    assert "--stats-every" in nmap_tcp

    nuc_cmd = build_safe_nuclei_command("nuclei", "https://example.com", risk_level="medium")
    assert "-stats" in nuc_cmd and "-sj" in nuc_cmd and "-si" in nuc_cmd

    # Simulated Nuclei stderr JSONL stats update real RPS, progress, and matched findings hint
    updates: list[dict] = []

    class _FakeCtx:
        def update(self, **kw):
            updates.append(kw)
        def log(self, msg, level="INFO"):
            pass
        def register_process(self, proc):
            pass
        def unregister_process(self, proc):
            pass
        def is_step_cancelled(self):
            return False

    import stat
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        fake_nuclei = Path(td) / "nuclei"
        fake_nuclei.write_text(
            f"#!{sys.executable}\n"
            "import sys\n"
            "sys.stderr.write('{\"duration\":\"0:00:03\",\"errors\":\"0\",\"hosts\":\"1\",\"matched\":\"2\",\"percent\":\"45\",\"requests\":\"50\",\"rps\":\"9\",\"templates\":\"100\",\"total\":\"110\"}\\n')\n"
            "sys.stderr.flush()\n",
            encoding="utf-8",
        )
        fake_nuclei.chmod(fake_nuclei.stat().st_mode | stat.S_IEXEC)
        res = asyncio.run(run_managed_subprocess(_FakeCtx(), [str(fake_nuclei)], cwd=td, timeout_sec=None))
    assert res.exit_code == 0
    assert res.cancelled_by_user is False
    assert any(u.get("current_rate") == 9.0 and u.get("progress") == 45.0 and u.get("live_findings_hint") == 2 for u in updates)


def test_iis_normalization_nikto_stdout_archive_noise_and_colorful_report(api_client, tmp_path: Path):
    from app.adapters.additional_tools import parse_nikto_stdout, parse_nikto_json
    from app.services.passive_url_intel import _is_noisy_archive_url
    from app.services.version_intel import normalize_product_version

    # Microsoft IIS httpd must NEVER be misclassified as Apache
    iis_norm = normalize_product_version("Microsoft IIS httpd", "8.5")
    assert iis_norm["product"] == "iis"
    assert iis_norm["vendor"] == "microsoft"
    ap_norm = normalize_product_version("Apache httpd", "2.4.49")
    assert ap_norm["product"] == "apache"

    # Nikto stdout fallback captures real findings & drops FAIL DNS errors
    raw_nikto = (
        "+ [FAIL] /: ERROR: Cannot resolve hostname 'x' because 'Temporary failure'.\n"
        "+ [999979] /aspnet_client: RFC-1918 IP address found in the 'location' header. The IP is \"10.0.0.14\".\n"
        "+ [013587] /: Suggested security header missing: content-security-policy.\n"
    )
    parsed_nk = parse_nikto_stdout(raw_nikto, "http://example.com")
    assert len(parsed_nk) == 2
    assert parsed_nk[0]["severity"] == "medium"
    assert "999979" in parsed_nk[0]["title"]
    assert parse_nikto_json('[{"vulnerabilities":[{"id":"FAIL","msg":"ERROR: Cannot resolve hostname"}]}]', "http://example.com") == []

    # Archive noise filter drops fuzzer spam while keeping real endpoints
    assert _is_noisy_archive_url("http://example.com/t/fit.txt?5-Excellent5-Excellent5-Excellent5-Excellent5-Excellent")
    assert not _is_noisy_archive_url("http://example.com/Login.asp?RetURL=/Default.asp")

    # Prefix source filter & colorful multi-format reports include PathPlunderer + all tools
    client, test_app = api_client
    pid = _create_project(client, name="ReportUpgradeProj")
    db = test_app.state.container.db
    db.upsert_discovered_endpoint(
        project_id=pid, url="http://example.com/_vti_cnf", method="GET",
        source="pathplunderer_v4.3", status_code=301, parameters=[], suspected_categories=[],
    )
    db.upsert_discovered_endpoint(
        project_id=pid, url="http://example.com/Login.asp?id=1", method="GET",
        source="wayback_cdx", status_code=200, parameters=["id"], suspected_categories=["sqli_candidate"],
    )
    filtered = db.list_discovered_endpoints(pid, source="pathplunderer")
    assert len(filtered) == 1 and filtered[0]["source"] == "pathplunderer_v4.3"

    rg = test_app.state.container.reports
    html_path = rg.generate_html(pid, output_path=tmp_path / "r.html")
    docx_path = rg.generate_docx(pid, output_path=tmp_path / "r.docx")
    pdf_path = rg.generate_pdf(pid, output_path=tmp_path / "r.pdf")
    html_txt = html_path.read_text(encoding="utf-8")
    assert "PathPlunderer &amp; Directory Discovery Results" in html_txt
    assert "http://example.com/_vti_cnf" in html_txt
    assert html_txt.find("All Tools Results") != -1
    assert "Severity Donut" in html_txt
    assert docx_path.is_file() and docx_path.stat().st_size > 1000
    assert pdf_path.is_file() and pdf_path.stat().st_size > 1000


def test_pathplunderer_medium_command_and_redirect_force():
    from app.adapters.path_discovery import build_safe_pathplunderer_command, _url_redirects

    cmd_med = build_safe_pathplunderer_command(
        "PathPlunderer.py", "https://target.com", "common.txt", "", risk_level="medium", force=False
    )
    assert cmd_med == [
        "PathPlunderer.py", "-m", "dir", "-u", "https://target.com", "-w", "common.txt",
        "--wayback", "--wayback-filter-status", "200,301,403",
        "--param-mine", "--secrets", "--probe", "-k", "--random-agent",
    ]
    cmd_med_force = build_safe_pathplunderer_command(
        "pathplunderer", "https://target.com", "common.txt", "", risk_level="medium", force=True
    )
    assert "--force" in cmd_med_force

    # Low stays strictly safe
    cmd_low = build_safe_pathplunderer_command(
        "pathplunderer", "https://target.com", "common.txt", "out.json", risk_level="low"
    )
    assert "--no-crawl" in cmd_low and "--secrets" not in cmd_low and "--param-mine" not in cmd_low

    # Redirect detection returns True on 301 + Location, False on 200
    resp_redir = MagicMock(status_code=301, headers={"location": "https://target.com/login"})
    resp_ok = MagicMock(status_code=200, headers={})
    inst = AsyncMock()
    inst.__aenter__ = AsyncMock(return_value=inst)
    inst.__aexit__ = AsyncMock(return_value=False)
    inst.get = AsyncMock(return_value=resp_redir)
    with patch("app.adapters.path_discovery.httpx.AsyncClient", return_value=inst):
        assert asyncio.run(_url_redirects("http://target.com")) is True
    inst.get = AsyncMock(return_value=resp_ok)
    with patch("app.adapters.path_discovery.httpx.AsyncClient", return_value=inst):
        assert asyncio.run(_url_redirects("https://target.com")) is False


def test_nmap_open_nikto_15m_findings_dedup_and_raw_report_outputs(api_client, tmp_path: Path):
    import inspect
    from app.adapters.additional_tools import run_nikto_safe
    from app.adapters.nmap_adapter import (
        build_service_enum_command,
        build_tcp_full_command,
        build_tcp_profile_command,
        build_udp_important_command,
    )
    from app.config import DATA_DIR

    # --open present on all Nmap builders
    for cmd in (
        build_tcp_profile_command("nmap", ["example.com"], profile="all_ports"),
        build_tcp_full_command("nmap", ["example.com"], ports_spec="80,443"),
        build_udp_important_command("nmap", ["example.com"]),
        build_service_enum_command("nmap", "example.com", [80, 443]),
    ):
        assert "--open" in cmd

    # Nikto alone defaults to 900s (15 min) timeout
    assert inspect.signature(run_nikto_safe).parameters["timeout_sec"].default == 900.0

    # Findings dedup across reruns (trailing slash, default :80, count suffix)
    client, test_app = api_client
    pid = _create_project(client, name="DedupRawProj")
    fs = test_app.state.container.findings_service
    fs.upsert_finding(
        project_id=pid, asset="http://example.com", title="X-Frame-Options header missing",
        description="d1", severity="low", detection_tool="web_assessor", affected_endpoint="http://example.com/",
    )
    fs.upsert_finding(
        project_id=pid, asset="http://example.com:80/", title="X-Frame-Options header missing",
        description="d2", severity="low", detection_tool="wapiti", affected_endpoint="http://example.com:80",
    )
    assert len(fs.list_findings(project_id=pid)) == 1

    # Dir discovery dedup + raw tool outputs rendered in Final Report
    db = test_app.state.container.db
    db.upsert_discovered_endpoint(
        project_id=pid, url="http://example.com/_vti_cnf/", method="GET",
        source="pathplunderer_v4.3", status_code=301, parameters=[], suspected_categories=[],
    )
    db.upsert_discovered_endpoint(
        project_id=pid, url="http://example.com:80/_vti_cnf", method="GET",
        source="pathplunderer_probe", status_code=200, parameters=[], suspected_categories=[],
    )
    ev_dir = DATA_DIR / "evidence"
    ev_dir.mkdir(parents=True, exist_ok=True)
    ev_file = ev_dir / "ev-test-raw_nikto.txt"
    ev_file.write_text("+ [999979] /aspnet_client: RFC-1918 IP 10.0.0.14\n", encoding="utf-8")
    try:
        with db.connection() as conn:
            conn.execute(
                "INSERT INTO evidence_artifacts (id, project_id, task_id, artifact_type, tool, tool_version, target, executed_command, file_path, summary, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                ("ev-test-raw", pid, "t1", "nikto_json", "nikto", "2.6.1", "http://example.com", "nikto -h http://example.com", str(ev_file), "raw test", "2026-12-26T00:00:00Z"),
            )
        bundle = test_app.state.container.reports.gather_project_bundle(pid)
        assert len(bundle["dir_discovery_results"]) == 1
        assert bundle["dir_discovery_results"][0]["status_code"] == 200
        html_txt = test_app.state.container.reports.generate_html(pid, output_path=tmp_path / "raw.html").read_text(encoding="utf-8")
        assert "Raw Tool Results (Full Manual Review)" in html_txt
        assert "RFC-1918 IP 10.0.0.14" in html_txt
    finally:
        ev_file.unlink(missing_ok=True)
