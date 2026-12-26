"""Shared ANSI/control-char sanitizer and noisy progress-line filter for all scanner outputs."""
from __future__ import annotations

import re
from typing import List

# Strip ANSI CSI, OSC, and simple charset/cursor escape sequences, plus XML-illegal control chars (keep \t, \n, \r until handled)
_ANSI_RE = re.compile(
    r"\x1b\[[0-9;?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x1b[()#%][0-9A-Za-z]"
)
_XML_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

# Prefix added by FlawHawk task_logs (e.g. "[06:17:39] [INFO] " or "[2026-12-26T06:17:39Z] [INFO] ")
_LOG_PREFIX_RE = re.compile(
    r"^(?:\[(?:\d{4}-\d{2}-\d{2}[T ])?\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\]\s*\[[A-Z]+\]\s*)+"
)

# Progress/spinner/counter noise patterns across CLI tools (arjun, gobuster, ffuf, feroxbuster,
# wpscan, sqlmap, ghauri, nmap, nuclei, nikto, wapiti, trivy, prowler, curl, wget, tqdm, etc.)
_NOISE_PATTERNS = [
    # Arjun & generic batch/chunk counters: "[!] Processing chunks: 198/206"
    re.compile(r"^(?:\[[!*+\-i.]\]\s*)?processing(?:\s+\w+){0,2}:\s*\d+\s*/\s*\d+\b", re.IGNORECASE),
    # Gobuster / generic "Progress: 120 / 4614 (2.60%)" and ffuf ":: Progress: [12/100] :: ..."
    re.compile(r"^(?:::\s*)?progress:\s*\[?\d+\s*/\s*\d+\]?(?:\s*\([\d.]+%\)|\s*::|\s*$)", re.IGNORECASE),
    # Bar-style progress indicators (tqdm, trivy, prowler, pip, wget, pathplunderer)
    re.compile(r"^\d{1,3}(?:\.\d+)?%\s*\|.*\|"),
    re.compile(r"^\d+\s*/\s*\d+\s*\[[=#>\-\.\s\u2500-\u259f]+\]\s*\d{1,3}(?:\.\d+)?%"),
    re.compile(r"^\[[=#>\-\u2588\u2591\u2592\u2593]+\s*\]\s*\d{1,3}(?:\.\d+)?%"),
    re.compile(r"^\[\s*\d{1,3}(?:\.\d+)?%\s*\]\s*\[[=#>\-\.\u2500-\u259f]+\]"),
    # Spinner frames and spinner + counter
    re.compile(r"^[\|/\\\-]$"),
    re.compile(r"^[\u2800-\u28ff]\s"),
    re.compile(r"^[\|/\\\-]\s*\d+\s*/\s*\d+\s*(?:\(\s*\d+(?:\.\d+)?%\s*\))?\s*$"),
    # Bare fraction / counter ticks: "[12/100] 12%", "(12/100, 12%)", "198/206 chunks"
    re.compile(r"^\[\s*\d+\s*/\s*\d+\s*\](?:\s*\d+(?:\.\d+)?%)?\s*$"),
    re.compile(r"^\(\s*\d+\s*/\s*\d+\s*(?:,\s*\d+(?:\.\d+)?%\s*)?\)\s*$"),
    re.compile(r"^\d+\s*/\s*\d+\s*(?:reqs?|requests?|chunks?|items?|urls?|paths?|words?|lines?|pages?|hosts?|ports?|packets?|probes?|templates?)(?:\s*[\(|]|\s+\d+(?:\.\d+)?%|\s*$)", re.IGNORECASE),
    # WPScan / generic ETA progress bars
    re.compile(r"\(\s*\d+\s*/\s*\d+\s*\)\s*\d+(?:\.\d+)?%\s+ETA:", re.IGNORECASE),
    re.compile(r"^ETA:\s*\d+(?::\d+)*\s*$", re.IGNORECASE),
    # Feroxbuster live status bar
    re.compile(r"^\d+[msh]?\s+[-=]+\s+\d+/\d+\s+\d+/s\b"),
    re.compile(r"^INF\s+[\d.]+s\s+.*?\b\d+/s\b"),
    # Nmap verbose non-XML timing / status progress lines
    re.compile(r"^(?:about\s+\d+(?:\.\d+)?%\s+done;|(?:syn stealth|connect|service|nse|ping|udp)\s+scan\s+timing:|stats:\s+\d+:\d+:\d+\s+elapsed;)", re.IGNORECASE),
    # Nikto interactive status ticks
    re.compile(r"^\+\s*status:\s*.*%\s*complete", re.IGNORECASE),
    # Generic tool activity lines with explicit percentage + rate/ETA
    re.compile(r"^(?:\[[!*+\-i.]\]\s*)?(?:scanning|testing|checking|probing|enumerating|downloading|updating|fetching|loading|parsing|bruteforcing|fuzzing|crawling|sending|trying)\b.*?\b\d+\s*/\s*\d+\b.*?(?:\d+(?:\.\d+)?%|req/s|it/s|ETA:|remaining)", re.IGNORECASE),
    # Curl progress meter header
    re.compile(r"^%\s*Total\s+%\s*Received\s+%\s*Xferd\b", re.IGNORECASE),
    # PathPlunderer / tqdm-style "[DIR] 120/4614 (2.6%)"
    re.compile(r"^\[[A-Z_-]+\]\s*\d+\s*/\s*\d+\s*\(\s*\d+(?:\.\d+)?%\s*\)"),
]

# FlawHawk internal live-progress messages (kept in live UI stream, stripped from saved raw evidence & reports)
_TELEMETRY_PATTERNS = [
    re.compile(r"^\[HEARTBEAT\]\s+", re.IGNORECASE),
    re.compile(r"^\[STATS\]\s+", re.IGNORECASE),
]


def strip_ansi_and_ctrl(text: str, *, strip_cr: bool = False) -> str:
    cleaned = _XML_CTRL_RE.sub("", _ANSI_RE.sub("", text or ""))
    if strip_cr:
        cleaned = cleaned.replace("\r", "")
    return cleaned


def is_noise_output_line(line: str, *, strip_flawhawk_telemetry: bool = False) -> bool:
    """Return True if a single log/output line is transient progress/spinner/chunk noise."""
    s = strip_ansi_and_ctrl(line, strip_cr=True).strip()
    if not s:
        return False
    core = _LOG_PREFIX_RE.sub("", s).strip()
    if not core:
        return False

    # Drop Nuclei -sj stderr telemetry JSON objects (live stats only, not findings)
    if core.startswith("{") and core.endswith("}") and '"rps"' in core and '"percent"' in core and '"matched"' in core and '"template-id"' not in core:
        return True

    # Never drop structured JSON output lines (Nuclei/Katana/etc.)
    if (core.startswith("{") and core.endswith("}")) or core.startswith("[{"):
        return False

    if strip_flawhawk_telemetry:
        for pat in _TELEMETRY_PATTERNS:
            if pat.search(core):
                return True

    # Protect Nikto findings ("+ [000287] ...") and URL lines
    if core.startswith("+ [") or core.startswith("http://") or core.startswith("https://"):
        return False

    for pat in _NOISE_PATTERNS:
        if pat.search(core):
            return True
    return False


def split_and_filter_cr_line(raw_line: str, *, strip_flawhawk_telemetry: bool = False) -> List[str]:
    """
    Split a raw line containing carriage-return (\\r) terminal redraws into clean,
    non-noise segments so trailing meaningful output after a progress bar is preserved.
    """
    cleaned = strip_ansi_and_ctrl(raw_line, strip_cr=False).rstrip("\r\n")
    if "\r" not in cleaned:
        if is_noise_output_line(cleaned, strip_flawhawk_telemetry=strip_flawhawk_telemetry):
            return []
        return [cleaned]

    parts = [p.rstrip() for p in cleaned.split("\r")]
    kept: List[str] = []
    for p in parts:
        if not p.strip():
            continue
        if is_noise_output_line(p, strip_flawhawk_telemetry=strip_flawhawk_telemetry):
            continue
        kept.append(p)
    return kept


def clean_tool_output(text: str, *, strip_flawhawk_telemetry: bool = True) -> str:
    """Sanitize ANSI/control bytes, expand \\r progress redraws, drop noise lines, and collapse excess blanks."""
    if not text:
        return ""
    out_lines: List[str] = []
    blank_run = 0
    for raw_line in text.split("\n"):
        segs = split_and_filter_cr_line(raw_line, strip_flawhawk_telemetry=strip_flawhawk_telemetry)
        for seg in segs:
            if not seg.strip():
                blank_run += 1
                if blank_run <= 1 and out_lines:
                    out_lines.append("")
            else:
                blank_run = 0
                out_lines.append(seg)
    while out_lines and not out_lines[-1].strip():
        out_lines.pop()
    return "\n".join(out_lines)
