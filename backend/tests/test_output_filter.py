"""Tests for shared tool output noise filtering across CLI scanners and reports."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core.output_filter import clean_tool_output, is_noise_output_line, split_and_filter_cr_line


def test_arjun_processing_chunks_and_cr_redraws() -> None:
    raw = (
        "[06:09:31] [INFO] [*] Logicforcing the URL endpoint\n"
        "[06:17:39] [INFO] [!] Processing chunks: 1/103   \r"
        "[!] Processing chunks: 198/206   \r"
        "[!] Processing chunks: 199/206   \r"
        "[!] Processing chunks: 206/206   \r"
        "[!] No parameters were discovered.\n"
    )
    cleaned = clean_tool_output(raw)
    assert "Processing chunks" not in cleaned
    assert "Logicforcing the URL endpoint" in cleaned
    assert "[!] No parameters were discovered." in cleaned


def test_various_cli_progress_lines_removed() -> None:
    noisy = [
        "[!] Processing chunks: 200/206",
        "[06:17:39] [INFO] [!] Processing chunks: 204/206   ",
        "Progress: 120 / 4614 (2.60%)",
        ":: Progress: [12/100] :: Job [1/1] :: 45 req/sec ::",
        "45%|█████     | 45/100 [00:12<00:15, 3.5it/s]",
        "[=====>    ] 45%",
        "12/100 [====----] 12%",
        "SYN Stealth Scan Timing: About 23.45% done; ETC: 12:30 (0:01:02 remaining)",
        "Stats: 0:00:15 elapsed; 0 hosts completed (1 up), 1 undergoing Service Scan",
        "Checking plugins | Time: 00:00:05 <==> (123 / 456) 26.97% ETA: 00:00:13",
        "+ STATUS: 42% complete",
        "/",
        "⠋ Loading templates",
        '{"rps":34,"percent":42,"matched":1,"requests":9100,"total":21761}',
        "3s   -----   45/1200  15/s",
    ]
    for line in noisy:
        assert is_noise_output_line(line), f"Expected noise line to be filtered: {line!r}"


def test_useful_tool_outputs_preserved() -> None:
    keep = [
        "[*] Scanning 0/1: http://testasp.vulnweb.com",
        "[!] No parameters were discovered.",
        "+ [000287] /index.aspx: Retrieved x-aspnet-version header: 2.0.50727.",
        '{"template":"http/misconfiguration/cookies-without-httponly.yaml","template-id":"cookies-without-httponly","matched":"http://testasp.vulnweb.com"}',
        '{"timestamp":"2026-12-26T05:51:55Z","request":{"method":"GET","endpoint":"http://testasp.vulnweb.com","raw":"GET / HTTP/1.1\\r\\nHost: testasp.vulnweb.com"}}',
        "http://testasp.vulnweb.com/robots.txt     1l       2w        13c",
        "Total: 10 results  |  Time: 2235.98s",
    ]
    for line in keep:
        assert not is_noise_output_line(line), f"Expected real output line to be kept: {line!r}"


def test_telemetry_strip_flag() -> None:
    hb = "[05:22:43] [INFO] [HEARTBEAT] 'nuclei' still running (2m elapsed)."
    st = "[05:22:44] [INFO] [STATS] Nuclei: 18% | 4002/21761 reqs | 39 req/s | matched=0"
    assert not is_noise_output_line(hb, strip_flawhawk_telemetry=False)
    assert not is_noise_output_line(st, strip_flawhawk_telemetry=False)
    assert is_noise_output_line(hb, strip_flawhawk_telemetry=True)
    assert is_noise_output_line(st, strip_flawhawk_telemetry=True)


def test_split_and_filter_cr_line_keeps_trailing_message() -> None:
    out = split_and_filter_cr_line("198/206 chunks\r[!] Processing chunks: 206/206\r[+] Found param: id")
    assert out == ["[+] Found param: id"]


def test_classify_output_line_and_command_extraction() -> None:
    from app.core.output_filter import classify_output_line, count_output_highlights, extract_command_from_raw

    sample = "\n".join([
        "[05:52:33] [INFO] Executing: /usr/local/bin/nikto -h http://testasp.vulnweb.com",
        "+ [600376] Microsoft-IIS/8.5 may be outdated (current is at least 10.0).",
        "+ [999979] /aspnet_client: RFC-1918 IP address found in the 'location' header.",
        "+ [013587] /: Suggested security header missing: content-security-policy.",
        "80/tcp   open  http    Microsoft IIS httpd 8.5",
        "[SECRETS] No new secrets found.",
        '{"template-id":"cve-2021-44228","info":{"severity":"critical"}}',
        '{"template-id":"tech-detect","info":{"severity":"info"}}',
        "http://testasp.vulnweb.com/robots.txt     1l       2w        13c",
        "CSP is not set for URL: http://testasp.vulnweb.com/",
        "SMB signing:False on 10.0.0.5",
        "[!] No parameters were discovered.",
    ])
    assert extract_command_from_raw(sample) == "/usr/local/bin/nikto -h http://testasp.vulnweb.com"
    assert classify_output_line("[05:52:33] [INFO] Executing: /usr/bin/nmap -sV 10.0.0.1", "nmap") == "cmd"
    assert classify_output_line("+ [600376] Microsoft-IIS/8.5 may be outdated", "nikto") == "vuln"
    assert classify_output_line("+ [999979] /aspnet_client: RFC-1918 IP address found", "nikto") == "vuln"
    assert classify_output_line("+ [013587] /: Suggested security header missing: csp.", "nikto") == "warn"
    assert classify_output_line("80/tcp   open  http    Microsoft IIS httpd 8.5", "nmap") == "info"
    assert classify_output_line("[SECRETS] No new secrets found.", "pathplunderer") == ""
    assert classify_output_line('{"template-id":"cve-2021-44228","info":{"severity":"critical"}}', "nuclei") == "vuln"
    assert classify_output_line('{"template-id":"tech-detect","info":{"severity":"info"}}', "nuclei") == ""
    assert classify_output_line("http://testasp.vulnweb.com/robots.txt 200", "pathplunderer") == "warn"
    assert classify_output_line("CSP is not set for URL: http://target/", "wapiti") == "warn"
    assert classify_output_line("SMB signing:False on 10.0.0.5", "nxc") == "vuln"
    assert classify_output_line("[!] No parameters were discovered.", "arjun") == ""
    hl = count_output_highlights(sample, tool="nmap")
    assert hl["vuln"] >= 4
    assert hl["warn"] >= 3
    assert hl["info"] >= 1


def test_reports_all_modules_cmd_and_highlights(tmp_path: Path) -> None:
    from app.core.database import Database
    from app.core.scope_engine import ScopeEngine, ScopePolicy
    from app.core.security import SecretVault
    from app.reports.generator import ReportGenerator

    db = Database(tmp_path / "test.db")
    db.init_schema()
    vault = SecretVault(tmp_path / "vault")
    scope = ScopeEngine(db)
    pid = "prj-modtest"
    with db.connection() as conn:
        conn.execute(
            "INSERT INTO projects (id, name, description, notes, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
            (pid, "MultiMod", "Test all modules", "", "2026-12-26T00:00:00Z", "2026-12-26T00:00:00Z"),
        )
        conn.execute(
            "INSERT INTO scopes (project_id, authorized_ips, updated_at) VALUES (?, ?, ?)",
            (pid, '["10.0.0.5"]', "2026-12-26T00:00:00Z"),
        )
        conn.execute(
            "INSERT INTO evidence_artifacts (id, project_id, task_id, artifact_type, tool, tool_version, target, executed_command, file_path, summary, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("ev-1", pid, "t-1", "nmap_xml", "nmap", "7.95", "10.0.0.5", "nmap -sV --open 10.0.0.5", "", "Open port 445", "2026-12-26T00:00:00Z"),
        )
        conn.execute(
            "INSERT INTO tasks (id, project_id, mode, target, tool, operation, tool_version, status, executed_command, stdout_tail, started_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("t-1", pid, "network_audit", "10.0.0.5", "nmap", "port_scan", "7.95", "completed", "nmap -sV --open 10.0.0.5", "445/tcp open microsoft-ds\nCVE-2017-0144 VULNERABLE", "2026-12-26T00:00:00Z", "2026-12-26T00:00:00Z"),
        )
        conn.execute(
            "INSERT INTO task_logs (task_id, timestamp, level, message) VALUES (?, ?, ?, ?)",
            ("t-1", "2026-12-26T00:00:01Z", "INFO", "Executing: /usr/bin/nmap -sV --open 10.0.0.5"),
        )
        conn.execute(
            "INSERT INTO task_logs (task_id, timestamp, level, message) VALUES (?, ?, ?, ?)",
            ("t-1", "2026-12-26T00:00:02Z", "INFO", "445/tcp open microsoft-ds"),
        )
        conn.execute(
            "INSERT INTO task_logs (task_id, timestamp, level, message) VALUES (?, ?, ?, ?)",
            ("t-1", "2026-12-26T00:00:03Z", "INFO", "CVE-2017-0144 VULNERABLE"),
        )
    rg = ReportGenerator(db, scope, vault)
    for mod in ("combined", "web", "api", "network", "cloud", "redteam"):
        hp = rg.generate_html(pid, output_path=tmp_path / f"{mod}.html", module=mod)
        dp = rg.generate_docx(pid, output_path=tmp_path / f"{mod}.docx", module=mod)
        pp = rg.generate_pdf(pid, output_path=tmp_path / f"{mod}.pdf", module=mod)
        html_txt = hp.read_text(encoding="utf-8")
        assert hp.stat().st_size > 1000 and dp.stat().st_size > 5000 and pp.stat().st_size > 1000
        if mod in ("combined", "network", "redteam"):
            assert "CMD USED" in html_txt
            assert "nmap -sV --open 10.0.0.5" in html_txt
            assert "hl-vuln" in html_txt
            assert "hl-info" in html_txt
        if mod == "cloud":
            assert 'id="pathplunderer"' not in html_txt
