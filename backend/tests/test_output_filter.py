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
