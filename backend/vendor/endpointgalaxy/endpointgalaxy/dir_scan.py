"""Optional PathPlunderer / Dirb directory scanner runner for alive endpoints."""

from __future__ import annotations

import json
import os
import posixpath
import re
import tempfile
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse

from .utils import (
    COLORS,
    DiagnosticLogger,
    SubprocessOutcome,
    find_executable,
    mask_secret,
    run_subprocess_detailed,
)
from .validation import is_in_scope, normalize_url

_DIRB_PLUS_RE = re.compile(r"^\+\s+(https?://\S+)\s+\(CODE:(\d+)\|SIZE:(\d+)\)", re.I)
_DIRB_DIR_RE = re.compile(r"^==>?\s*DIRECTORY:\s*(https?://\S+)", re.I)

_SKIP_TARGET_EXTS = {
    ".js", ".mjs", ".cjs", ".css", ".less", ".scss", ".map",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp", ".tiff", ".avif",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp4", ".mp3", ".avi", ".mov", ".mkv", ".webm", ".ogg", ".wav",
    ".zip", ".tar", ".gz", ".bz2", ".xz", ".rar", ".7z", ".pdf", ".json", ".xml", ".yaml", ".yml",
}


def select_alive_dir_targets(
    alive_urls: Iterable[Tuple[str, Optional[int]]],
    scope_root: str,
    *,
    max_targets: int = 10,
) -> List[str]:
    """
    Filter & deduplicate alive HTTP endpoints (`200 <= status < 400`) into clean
    in-scope directory-scan targets, skipping static/file extensions.
    """
    targets: List[str] = []
    seen: Set[str] = set()
    for raw_url, code in alive_urls:
        if code is None or not (200 <= int(code) < 400):
            continue
        norm = normalize_url(str(raw_url or ""))
        if not norm:
            continue
        parsed = urlparse(norm)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            continue
        if not is_in_scope(parsed.hostname, scope_root):
            continue
        path = parsed.path or "/"
        bname = posixpath.basename(path.rstrip("/")).lower()
        if "." in bname:
            ext = "." + bname.rsplit(".", 1)[-1]
            if ext in _SKIP_TARGET_EXTS:
                continue
        # Strip query string / fragment and ensure clean trailing slash for directory scan
        base_target = f"{parsed.scheme}://{parsed.netloc}{path}"
        if not base_target.endswith("/"):
            # Skip obvious single-file extensions like .html/.php -> scan their parent dir instead
            if "." in bname and len(bname.rsplit(".", 1)[-1]) <= 6:
                parent = posixpath.dirname(path) or "/"
                base_target = f"{parsed.scheme}://{parsed.netloc}{parent.rstrip('/')}/"
            else:
                base_target = base_target + "/"
        if base_target not in seen:
            seen.add(base_target)
            targets.append(base_target)
        if len(targets) >= max(1, max_targets):
            break
    return targets


def parse_pathplunderer_jsonl(raw_jsonl: str, scope_root: str) -> Tuple[List[Dict[str, Any]], List[Dict[str, str]]]:
    """Parse PathPlunderer JSONL output into (findings, strictly_masked_secrets)."""
    findings: List[Dict[str, Any]] = []
    masked_secrets: List[Dict[str, str]] = []
    for line in (raw_jsonl or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        raw_u = str(obj.get("url") or "").strip()
        norm_u = normalize_url(raw_u)
        if not norm_u:
            continue
        host = urlparse(norm_u).hostname or ""
        if not is_in_scope(host, scope_root):
            continue
        findings.append({
            "url": norm_u,
            "status": int(obj.get("status") or 0),
            "size": int(obj.get("size") or 0),
            "content_type": str(obj.get("content_type") or ""),
            "note": str(obj.get("note") or ""),
        })
        for sec in obj.get("secrets") or ():
            if isinstance(sec, dict):
                raw_val = str(sec.get("value") or sec.get("secret") or sec.get("match") or "")
                masked_secrets.append({
                    "type": str(sec.get("type") or "Secret"),
                    "masked_value": mask_secret(raw_val) if raw_val else "***",
                    "url": norm_u,
                })
            elif isinstance(sec, str) and sec.strip():
                masked_secrets.append({
                    "type": "Secret",
                    "masked_value": mask_secret(sec.strip()),
                    "url": norm_u,
                })
    return findings, masked_secrets


def parse_dirb_output(raw_text: str, scope_root: str) -> List[Dict[str, Any]]:
    """Parse Dirb standard output lines (`+ URL (CODE:...|SIZE:...)` and `==> DIRECTORY: URL`)."""
    findings: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    for line in (raw_text or "").splitlines():
        s = line.strip()
        m_plus = _DIRB_PLUS_RE.match(s)
        if m_plus:
            norm_u = normalize_url(m_plus.group(1))
            if norm_u and is_in_scope(urlparse(norm_u).hostname or "", scope_root) and norm_u not in seen:
                seen.add(norm_u)
                findings.append({
                    "url": norm_u,
                    "status": int(m_plus.group(2)),
                    "size": int(m_plus.group(3)),
                    "content_type": "",
                    "note": "",
                })
            continue
        m_dir = _DIRB_DIR_RE.match(s)
        if m_dir:
            norm_u = normalize_url(m_dir.group(1))
            if norm_u and is_in_scope(urlparse(norm_u).hostname or "", scope_root) and norm_u not in seen:
                seen.add(norm_u)
                findings.append({
                    "url": norm_u,
                    "status": 0,
                    "size": 0,
                    "content_type": "directory",
                    "note": "directory",
                })
    return findings


def _resolve_scanner(choice: str, find_exe_fn: Callable[[Sequence[str]], Optional[str]]) -> Tuple[str, Optional[str]]:
    c = (choice or "").strip().lower()
    if c == "pathplunderer":
        return "pathplunderer", find_exe_fn(["pathplunderer", "PathPlunderer"])
    if c == "dirb":
        return "dirb", find_exe_fn(["dirb"])
    # auto: prefer pathplunderer, fallback to dirb
    pp = find_exe_fn(["pathplunderer", "PathPlunderer"])
    if pp:
        return "pathplunderer", pp
    db = find_exe_fn(["dirb"])
    if db:
        return "dirb", db
    return "auto", None


def run_dir_scan(
    alive_urls: Iterable[Tuple[str, Optional[int]]],
    scope_root: str,
    *,
    tool_choice: str = "auto",
    wordlist: str = "",
    max_targets: int = 10,
    threads: int = 10,
    timeout_per_target: int = 180,
    allow_external_tools: bool = True,
    find_exe_fn: Optional[Callable[[Sequence[str]], Optional[str]]] = None,
    subproc_fn: Optional[Callable[..., SubprocessOutcome]] = None,
    logger: Optional[DiagnosticLogger] = None,
) -> Dict[str, Any]:
    """
    Optionally run `pathplunderer` (standard dir mode, no 403 bypass) or `dirb`
    against alive in-scope endpoints.
    """
    if not tool_choice:
        return {"enabled": False, "status": "disabled", "findings": [], "secrets_masked": [], "targets_scanned": []}

    if not allow_external_tools:
        return {
            "enabled": True,
            "tool_requested": tool_choice,
            "tool_used": "",
            "status": "skipped",
            "detail": "external tools disabled (--no-external-tools)",
            "targets_scanned": [],
            "findings": [],
            "secrets_masked": [],
            "errors": [],
        }

    finder = find_exe_fn or find_executable
    tool_used, exe = _resolve_scanner(tool_choice, finder)
    if not exe:
        return {
            "enabled": True,
            "tool_requested": tool_choice,
            "tool_used": "",
            "status": "missing",
            "detail": f"{tool_choice} executable not found in PATH or managed tools dir",
            "targets_scanned": [],
            "findings": [],
            "secrets_masked": [],
            "errors": [],
        }

    targets = select_alive_dir_targets(alive_urls, scope_root, max_targets=max_targets)
    if not targets:
        return {
            "enabled": True,
            "tool_requested": tool_choice,
            "tool_used": tool_used,
            "status": "skipped",
            "detail": "no alive in-scope HTTP (2xx/3xx) endpoints available for directory scanning",
            "targets_scanned": [],
            "findings": [],
            "secrets_masked": [],
            "errors": [],
        }

    eff_wl = wordlist.strip() if wordlist and os.path.isfile(wordlist.strip()) else ""
    if wordlist and not eff_wl and logger:
        logger.warn(f"    [dir-scan] wordlist not found ({wordlist}); using {tool_used} default wordlist")

    run_cmd = subproc_fn or run_subprocess_detailed
    all_findings: List[Dict[str, Any]] = []
    seen_finding_urls: Set[str] = set()
    all_secrets: List[Dict[str, str]] = []
    errors: List[str] = []

    for tgt in targets:
        if logger:
            logger.info(f"    [dir-scan/{tool_used}] scanning {tgt}...", COLORS.Fore.CYAN)
        with tempfile.TemporaryDirectory(prefix="eg_dirscan_") as tmpdir:
            if tool_used == "pathplunderer":
                out_file = os.path.join(tmpdir, "pp_out.jsonl")
                cmd = [
                    exe,
                    "-m", "dir",
                    "-u", tgt,
                    "-t", str(max(1, min(int(threads), 20))),
                    "-q", "--np", "--nc",
                    "--secrets",
                    "--jsonl", out_file,
                ]
                if eff_wl:
                    cmd.extend(["-w", eff_wl])
                res = run_cmd(cmd, timeout=timeout_per_target, logger=logger)
                raw_out = ""
                if os.path.isfile(out_file):
                    try:
                        with open(out_file, "r", encoding="utf-8", errors="ignore") as fh:
                            raw_out = fh.read()
                    except Exception:
                        raw_out = ""
                parsed_items, parsed_secs = parse_pathplunderer_jsonl(raw_out, scope_root)
                for item in parsed_items:
                    if item["url"] not in seen_finding_urls:
                        seen_finding_urls.add(item["url"])
                        all_findings.append({"target": tgt, "tool": "pathplunderer", **item})
                all_secrets.extend(parsed_secs)
                if res.timed_out:
                    errors.append(f"{tgt}: pathplunderer timed out after {timeout_per_target}s")
                elif res.returncode != 0 and not parsed_items:
                    errors.append(f"{tgt}: pathplunderer exit {res.returncode} ({(res.stderr or res.error).strip()[:120]})")
            else:
                out_file = os.path.join(tmpdir, "dirb_out.txt")
                cmd = [exe, tgt]
                if eff_wl:
                    cmd.append(eff_wl)
                cmd.extend(["-S", "-o", out_file])
                res = run_cmd(cmd, timeout=timeout_per_target, logger=logger)
                raw_out = res.stdout or ""
                if os.path.isfile(out_file):
                    try:
                        with open(out_file, "r", encoding="utf-8", errors="ignore") as fh:
                            raw_out = fh.read() + "\n" + raw_out
                    except Exception:
                        pass
                parsed_items = parse_dirb_output(raw_out, scope_root)
                for item in parsed_items:
                    if item["url"] not in seen_finding_urls:
                        seen_finding_urls.add(item["url"])
                        all_findings.append({"target": tgt, "tool": "dirb", **item})
                if res.timed_out:
                    errors.append(f"{tgt}: dirb timed out after {timeout_per_target}s")
                elif res.returncode != 0 and not parsed_items:
                    errors.append(f"{tgt}: dirb exit {res.returncode} ({(res.stderr or res.error).strip()[:120]})")

    return {
        "enabled": True,
        "tool_requested": tool_choice,
        "tool_used": tool_used,
        "status": "completed",
        "detail": f"scanned {len(targets)} alive target(s) via {tool_used} ({len(all_findings)} finding(s))",
        "targets_scanned": targets,
        "findings": all_findings,
        "secrets_masked": all_secrets,
        "errors": errors,
    }
