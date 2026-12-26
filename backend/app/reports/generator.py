"""
Professional HTML, DOCX, and PDF Report Generator for FlawHawk.
Supports project-level and scan/run-level reporting with colorful, organized layouts,
inline SVG charts, ALL tools results summary, dedicated PathPlunderer / directory discovery
tables, clean discovered endpoints & suspected parameters, evidence artifacts, exact commands,
and safe screenshots inside SCREENSHOTS_DIR while strictly redacting all secrets.
"""

from __future__ import annotations

import base64
import html
import json
import math
import re
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from docx import Document
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.shared import Inches, Pt, RGBColor
from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Image as RLImage, Paragraph, Preformatted, SimpleDocTemplate, Spacer, Table, TableStyle

from urllib.parse import urlparse

from app.config import APP_NAME, APP_SUBTITLE, APP_TAGLINE, APP_VERSION, DATA_DIR, REPORTS_DIR, SCREENSHOTS_DIR, ensure_data_directories
from app.core.database import Database, row_to_dict, rows_to_dicts, utcnow_iso
from app.core.output_filter import classify_output_line, clean_tool_output, count_output_highlights, extract_command_from_raw, strip_ansi_and_ctrl
from app.core.scope_engine import ScopeEngine
from app.core.security import SecretVault, redact_secrets
from app.core.severity_engine import SEVERITY_ORDER
from app.reports._logo_data import FLAWHAWK_LOGO_B64
from app.services.findings_service import compute_finding_fingerprint

_NOISY_URL_RE = re.compile(r"(.{6,20}?)\1{3,}|union\s+all\s+select|createelement\(|onfocus=|eval\(atob", re.IGNORECASE)
_SENSITIVE_PATH_HINTS = (
    ".env", ".git", "phpinfo", "server-status", "server-info", "web.config", ".htpasswd",
    ".htaccess", "wp-config", "_vti_cnf", "_vti_bin", "cgi-bin", "aspnet_client",
    "admin", "backup", "config", "debug", "logs", "robots.txt", "sitemap.xml",
    "swagger", "openapi", "api-docs", "graphql", "templates", "uploads",
)
_SEV_COLORS = {
    "critical": "#ef4444",
    "high": "#f97316",
    "medium": "#eab308",
    "low": "#38bdf8",
    "informational": "#94a3b8",
}
_TOOL_PALETTE = ["#22d3ee", "#a78bfa", "#34d399", "#fbbf24", "#f472b6", "#60a5fa", "#fb923c", "#4ade80", "#c084fc", "#f87171"]


def _is_sensitive_path(url: str) -> bool:
    low = (url or "").lower()
    return any(tok in low for tok in _SENSITIVE_PATH_HINTS)


def _is_clean_report_url(url: str) -> bool:
    return len(url or "") <= 220 and not _NOISY_URL_RE.search(url or "")


def _status_color(code: Optional[int]) -> str:
    if code is None:
        return "#64748b"
    if 200 <= code < 300:
        return "#10b981"
    if 300 <= code < 400:
        return "#06b6d4"
    if code in (401, 403):
        return "#f59e0b"
    return "#f43f5e"


def _status_pill_html(code: Optional[int]) -> str:
    if code is None:
        return '<span class="pill pill-muted">—</span>'
    if 200 <= code < 300:
        cls = "pill-ok"
    elif 300 <= code < 400:
        cls = "pill-cyan"
    elif code in (401, 403):
        cls = "pill-amber"
    else:
        cls = "pill-rose"
    return f'<span class="pill {cls}">{int(code)}</span>'


def _norm_dedup_url(url: str) -> str:
    try:
        p = urlparse((url or "").strip())
        host = (p.hostname or "").lower()
        port = p.port
        if (p.scheme.lower() == "http" and port == 80) or (p.scheme.lower() == "https" and port == 443):
            port = None
        netloc = f"{host}:{port}" if port else host
        path = (p.path or "").lower().rstrip("/")
        q = f"?{p.query}" if p.query else ""
        return f"{p.scheme.lower()}://{netloc}{path}{q}"
    except Exception:
        return (url or "").lower().strip().rstrip("/")


_XML_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


_MODULE_META: Dict[str, Dict[str, Any]] = {
    "combined": {"title": "Combined VAPT Security Assessment Report", "accent": "#0e7490", "hero_grad": "linear-gradient(135deg, #0f172a 0%, #1e1b4b 52%, #0c4a6e 100%)"},
    "web": {"title": "Web Application Security Assessment Report", "accent": "#0284c7", "hero_grad": "linear-gradient(135deg, #0f172a 0%, #0c4a6e 55%, #164e63 100%)"},
    "api": {"title": "API Security Assessment Report", "accent": "#4f46e5", "hero_grad": "linear-gradient(135deg, #0f172a 0%, #312e81 55%, #1e3a8a 100%)"},
    "network": {"title": "Network & Service Posture Assessment Report", "accent": "#0f766e", "hero_grad": "linear-gradient(135deg, #0f172a 0%, #134e4a 55%, #0e7490 100%)"},
    "cloud": {"title": "Cloud, Container & IaC Security Report", "accent": "#7c3aed", "hero_grad": "linear-gradient(135deg, #0f172a 0%, #4c1d95 55%, #3730a3 100%)"},
    "redteam": {"title": "Red Team Reconnaissance & Attack Surface Report", "accent": "#b91c1c", "hero_grad": "linear-gradient(135deg, #0f172a 0%, #450a0a 52%, #312e81 100%)"},
}

_MODULE_TOOL_SETS: Dict[str, set] = {
    "web": {"pathplunderer", "gobuster", "feroxbuster", "nuclei", "katana", "wapiti", "whatweb", "nikto", "arjun", "sqlmap", "ghauri", "wpscan", "zap", "httpx", "wayback_cdx", "flawhawk_js_analyzer", "js_analyzer", "web_assessor", "html_form", "builtin_crawler", "nmap", "sslscan", "testssl", "exploitdb", "searchsploit", "flawhawk_version_intel", "nessus", "nessus_csv", "nessus_xml", "nessus_evidence", "dns_axfr", "flawhawk_dns_audit"},
    "api": {"offat", "kiterunner", "arjun", "schemathesis", "pynt", "api_assessor", "katana", "nuclei", "httpx", "wapiti", "wayback_cdx", "flawhawk_js_analyzer", "param_classifier", "js_analyzer", "exploitdb", "searchsploit", "flawhawk_version_intel", "nessus_evidence"},
    "network": {"nmap", "sslscan", "testssl", "ssh-audit", "ssh_audit", "smbclient", "rpcclient", "ldapsearch", "snmpwalk", "showmount", "rpcinfo", "netexec", "nxc", "enum4linux", "enum4linux-ng", "network_assessor", "flawhawk_network_assessor", "version_intel", "flawhawk_version_intel", "searchsploit", "exploitdb", "surface-ip-inventory", "nuclei", "dns_axfr", "flawhawk_dns_audit", "nessus", "nessus_csv", "nessus_xml", "nessus_evidence"},
    "cloud": {"trivy", "prowler", "cloud_enum", "cloudenum", "lazys3", "gcloud", "cloud_assessor", "exploitdb", "searchsploit", "flawhawk_version_intel"},
    "redteam": {"endpointgalaxy", "endpoint_galaxy", "subfinder", "dnsx", "amass", "surface-ip-inventory", "bloodhound", "bloodhound_python", "netexec", "nxc", "enum4linux", "enum4linux-ng", "smbclient", "rpcclient", "ldapsearch", "nmap", "nuclei", "wapiti", "katana", "whatweb", "nikto", "httpx", "pathplunderer", "dns_audit", "dns_axfr", "flawhawk_dns_audit", "searchsploit", "exploitdb", "flawhawk_version_intel", "nessus", "nessus_csv", "nessus_xml", "nessus_evidence"},
}

_EDB_URL_RE = re.compile(r"https?://(?:www\.)?exploit-db\.com/exploits/(\d+)", re.IGNORECASE)
_EDB_ID_RE = re.compile(r"\bEDB-(\d+)\b", re.IGNORECASE)
_PROD_VER_BANNER_RE = re.compile(
    r"\b(apache|nginx|openssh|openssl|vsftpd|proftpd|exim|postfix|sendmail|samba|microsoft[- ]iis|iis|asp\.?net|php|tomcat|wordpress|drupal|joomla|mysql|mariadb|postgresql|redis|mongodb|elasticsearch|jenkins|grafana|struts|spring|log4j|bind|dovecot|squid|haproxy|lighttpd|jetty|caddy|node\.?js|express|django|flask|rails|weblogic|glassfish|zimbra|exchange|sharepoint|confluence|jira|gitlab)\b[^0-9\n]{0,18}?(\d+(?:\.\d+)+[a-z0-9._-]*)",
    re.IGNORECASE,
)


def _load_local_edb_index() -> List[Dict[str, str]]:
    """Read metadata-only Exploit-DB `files_exploits.csv` from intel cache (or baked copy). Never fetches exploit code."""
    import csv
    for cand in (DATA_DIR / "intel_cache" / "files_exploits.csv", Path("/opt/flawhawk-intel/files_exploits.csv")):
        if cand.is_file():
            try:
                rows: List[Dict[str, str]] = []
                with cand.open("r", encoding="utf-8", errors="ignore", newline="") as fh:
                    for r in csv.DictReader(fh):
                        eid = str(r.get("id") or "").strip()
                        if eid.isdigit():
                            rows.append({
                                "id": eid,
                                "title": str(r.get("description") or "").strip(),
                                "date": str(r.get("date_published") or "").strip(),
                                "platform": str(r.get("platform") or "").strip(),
                                "codes": str(r.get("codes") or "").strip(),
                            })
                if rows:
                    return rows
            except Exception:
                continue
    return []


def _collect_exploitdb_pocs(
    findings: List[Dict[str, Any]],
    evidence_items: List[Dict[str, Any]],
    assets: List[Dict[str, Any]],
    mod_key: str,
) -> List[Dict[str, Any]]:
    """Build deduplicated list of ALL matching Exploit-DB PoC metadata rows (name, vulnerable version, URL) for any module report."""
    from app.services.version_intel import extract_vulnerable_version_spec

    idx_rows = _load_local_edb_index()
    by_id: Dict[str, Dict[str, str]] = {r["id"]: r for r in idx_rows}

    cves_needed: Dict[str, str] = {}
    referenced_ids: Dict[str, str] = {}
    prod_ver_pairs: Dict[tuple[str, str], str] = {}

    def _add_banner_pairs(text: str, label: str) -> None:
        for m in _PROD_VER_BANNER_RE.finditer(text or ""):
            prod = m.group(1).lower().replace("-", " ").replace("microsoft ", "").replace("asp net", "asp.net").strip()
            if prod == "iis":
                prod = "iis"
            ver = m.group(2).strip().rstrip(".,;:")
            if prod and ver and len(ver) >= 3:
                prod_ver_pairs.setdefault((prod, ver.lower()), label)

    for f in findings:
        tgt_label = f"{f.get('asset') or ''} ({f.get('cve') or f.get('title', '')[:45]})".strip()
        if f.get("cve"):
            for cm in re.findall(r"CVE-\d{4}-\d{4,7}", str(f["cve"]), re.IGNORECASE):
                cves_needed.setdefault(cm.upper(), tgt_label)
        blob = " ".join(str(x or "") for x in (f.get("title"), f.get("description"), f.get("evidence"), " ".join(f.get("references") or [])))
        for em in _EDB_URL_RE.findall(blob) + _EDB_ID_RE.findall(blob):
            referenced_ids.setdefault(em, tgt_label)
        _add_banner_pairs(f"{f.get('title', '')} {f.get('evidence', '')}", f"{f.get('asset') or ''}")

    for ev in evidence_items:
        ev_label = f"{ev.get('target') or ev.get('tool') or ''}"
        blob = f"{ev.get('summary', '')}\n{ev.get('raw_output', '')}"
        for em in _EDB_URL_RE.findall(blob) + _EDB_ID_RE.findall(blob):
            referenced_ids.setdefault(em, ev_label)
        if mod_key in ("combined", "web", "api", "network", "redteam"):
            _add_banner_pairs(blob[:25000], ev_label)

    if mod_key in ("combined", "network", "redteam"):
        for a in assets:
            sv = f"{a.get('service_name') or ''} {a.get('service_version') or ''}".strip()
            if sv:
                _add_banner_pairs(sv, f"{a.get('value') or ''}:{a.get('port') or ''}")

    out_map: Dict[str, Dict[str, Any]] = {}

    def _add_row(eid: str, title: str, vuln_ver: str, platform: str, date_pub: str, codes: str, matched_on: str) -> None:
        if not eid.isdigit():
            return
        url = f"https://www.exploit-db.com/exploits/{eid}"
        vv = (vuln_ver or extract_vulnerable_version_spec(title)).strip() or "-"
        cur = out_map.get(eid)
        if cur is None:
            out_map[eid] = {
                "id": eid,
                "title": title or f"Exploit-DB Entry {eid}",
                "vulnerable_version": vv,
                "platform": platform or "-",
                "date": date_pub or "-",
                "codes": codes or "-",
                "matched_on": matched_on or "-",
                "url": url,
            }
        elif cur["matched_on"] == "-" and matched_on:
            cur["matched_on"] = matched_on

    for eid, lbl in referenced_ids.items():
        r = by_id.get(eid)
        if r:
            _add_row(eid, r["title"], extract_vulnerable_version_spec(r["title"]), r["platform"], r["date"], r["codes"], lbl)
        else:
            _add_row(eid, f"Exploit-DB Reference EDB-{eid}", "", "-", "-", "-", lbl)

    if idx_rows and (cves_needed or prod_ver_pairs):
        pv_compiled = [
            (
                re.compile(rf"\b{re.escape(prod)}\b", re.IGNORECASE) if prod.isalpha() else None,
                prod,
                ver,
                re.compile(rf"(?<![0-9.]){re.escape(ver)}(?![0-9.])"),
                lbl,
            )
            for (prod, ver), lbl in prod_ver_pairs.items()
        ]
        for r in idx_rows:
            eid = r["id"]
            if eid in out_map:
                continue
            desc = r["title"]
            desc_low = desc.lower()
            codes_up = r["codes"].upper()
            matched_lbl = ""
            matched_ver = ""
            for cid, lbl in cves_needed.items():
                if cid in codes_up or cid in desc.upper():
                    matched_lbl = f"{cid} — {lbl}"
                    break
            if not matched_lbl:
                for pre, prod, ver, vre, lbl in pv_compiled:
                    p_hit = bool(pre.search(desc)) if pre is not None else (prod in desc_low)
                    if p_hit and vre.search(desc_low):
                        matched_lbl = f"{prod} {ver} ({lbl})"
                        matched_ver = extract_vulnerable_version_spec(desc, fallback_version=ver)
                        break
            if matched_lbl:
                _add_row(eid, desc, matched_ver or extract_vulnerable_version_spec(desc), r["platform"], r["date"], r["codes"], matched_lbl)

    rows_sorted = sorted(out_map.values(), key=lambda x: (x["date"] if x["date"] != "-" else "", int(x["id"])), reverse=True)
    return rows_sorted


def _norm_module_key(module: Optional[str]) -> str:
    m = (module or "combined").strip().lower()
    if m in ("", "all", "combined"):
        return "combined"
    if m in ("red_team", "red-team", "recon"):
        return "redteam"
    return m if m in _MODULE_META else "combined"


def _canon_tool_name(name: str) -> str:
    low = (name or "unknown").strip().lower()
    if low.startswith("pathplunderer"):
        return "pathplunderer"
    if low.startswith("endpointgalaxy") or low.startswith("endpoint_galaxy"):
        return "endpointgalaxy"
    if low.startswith("katana"):
        return "katana"
    return low


def _tool_matches_module(tool_name: str, module: Optional[str]) -> bool:
    mk = _norm_module_key(module)
    if mk == "combined":
        return True
    allowed = _MODULE_TOOL_SETS.get(mk, set())
    ck = _canon_tool_name(tool_name)
    base = ck.split(" ", 1)[0].split("+", 1)[0].strip()
    return ck in allowed or base in allowed or any(tok in ck for tok in allowed)


def _task_matches_module(task: Dict[str, Any], module: Optional[str]) -> bool:
    mk = _norm_module_key(module)
    if mk == "combined":
        return True
    mode_low = str(task.get("mode") or "").lower()
    tool_low = str(task.get("tool") or "").lower()
    if mk == "web":
        return any(k in mode_low for k in ("web", "mode_3", "param_min", "wapiti", "sqli")) or _tool_matches_module(tool_low, mk)
    if mk == "api":
        return any(k in mode_low for k in ("api", "offat", "kiterunner", "schemathesis", "pynt", "param_min")) or _tool_matches_module(tool_low, mk)
    if mk == "network":
        return any(k in mode_low for k in ("network", "mode_1", "mode_2", "ad_audit", "version", "tls", "ssh", "nmap")) or _tool_matches_module(tool_low, mk)
    if mk == "cloud":
        return any(k in mode_low for k in ("cloud", "trivy", "prowler", "iac")) or _tool_matches_module(tool_low, mk)
    if mk == "redteam":
        return any(k in mode_low for k in ("redteam", "red_team", "recon", "surface", "bloodhound", "endpoint", "network")) or _tool_matches_module(tool_low, mk)
    return True


def _render_html_raw_lines(raw_text: str, tool: str = "") -> str:
    """Render raw tool output lines with semantic vulnerability/warning/info/cmd highlighting."""
    out_parts: List[str] = []
    for ln in clean_tool_output(raw_text or "", strip_flawhawk_telemetry=True).splitlines():
        esc = html.escape(ln)
        cls = classify_output_line(ln, tool=tool)
        if cls == "vuln":
            out_parts.append(f'<span class="hl-vuln">{esc}</span>')
        elif cls == "warn":
            out_parts.append(f'<span class="hl-warn">{esc}</span>')
        elif cls == "info":
            out_parts.append(f'<span class="hl-info">{esc}</span>')
        elif cls == "cmd":
            out_parts.append(f'<span class="hl-cmd">{esc}</span>')
        else:
            out_parts.append(esc)
    return "\n".join(out_parts)


def _docx_shade_paragraph(paragraph: Any, hex_color: str) -> None:
    pPr = paragraph._p.get_or_add_pPr()
    pPr.append(parse_xml(f'<w:shd {nsdecls("w")} w:val="clear" w:color="auto" w:fill="{hex_color.lstrip("#")}"/>'))


def _docx_append_highlighted_raw(doc: Any, raw_text: str, tool: str = "") -> None:
    """Emit full raw output into DOCX, shading vulnerable/warning/info/cmd lines distinctly."""
    styles = {
        "vuln": ("FEE2E2", RGBColor(153, 27, 27), True),
        "warn": ("FEF3C7", RGBColor(146, 64, 14), False),
        "info": ("E0F2FE", RGBColor(7, 89, 133), False),
        "cmd": ("DBEAFE", RGBColor(30, 64, 175), True),
    }
    buf: List[str] = []

    def _flush_normal() -> None:
        if not buf:
            return
        joined = "\n".join(buf)
        buf.clear()
        for start in range(0, len(joined), 18000):
            p = doc.add_paragraph(joined[start:start + 18000])
            p.paragraph_format.space_before = Pt(0)
            p.paragraph_format.space_after = Pt(0)
            for r in p.runs:
                r.font.name = "Courier New"
                r.font.size = Pt(6.8)

    for ln in clean_tool_output(raw_text or "", strip_flawhawk_telemetry=True).splitlines():
        cls = classify_output_line(ln, tool=tool)
        if cls in styles:
            _flush_normal()
            bg_hex, fg_rgb, is_bold = styles[cls]
            p = doc.add_paragraph(ln[:18000])
            p.paragraph_format.space_before = Pt(0.5)
            p.paragraph_format.space_after = Pt(0.5)
            _docx_shade_paragraph(p, bg_hex)
            for r in p.runs:
                r.font.name = "Courier New"
                r.font.size = Pt(6.8)
                r.font.color.rgb = fg_rgb
                r.font.bold = is_bold
        else:
            buf.append(ln)
    _flush_normal()


def _build_pdf_raw_flowables(raw_text: str, tool: str, style_map: Dict[str, ParagraphStyle], width: int = 114) -> List[Any]:
    """Emit full wrapped raw tool output into ReportLab flowables with color-coded vulnerable lines."""
    import textwrap
    flows: List[Any] = []
    cur_cls: Optional[str] = None
    cur_lines: List[str] = []

    def _flush() -> None:
        nonlocal cur_cls, cur_lines
        if not cur_lines:
            return
        st = style_map.get(cur_cls or "", style_map[""])
        flows.append(Preformatted("\n".join(cur_lines), st))
        cur_lines = []

    for ln in clean_tool_output(raw_text or "", strip_flawhawk_telemetry=True).splitlines():
        cls = classify_output_line(ln, tool=tool)
        wrapped = textwrap.wrap(ln, width=width, replace_whitespace=False, drop_whitespace=False) or [""]
        if cls != cur_cls or len(cur_lines) >= 60:
            _flush()
            cur_cls = cls
        for wl in wrapped:
            if len(cur_lines) >= 60:
                _flush()
                cur_cls = cls
            cur_lines.append(wl)
    _flush()
    return flows


def _clean_text_output(text: str) -> str:
    return clean_tool_output(text or "", strip_flawhawk_telemetry=True)


def _read_safe_artifact_raw(raw_path: str, max_chars: Optional[int] = None) -> str:
    if not raw_path:
        return ""
    try:
        ev_root = (DATA_DIR / "evidence").resolve()
        cand = Path(raw_path).resolve()
        if ev_root in cand.parents and cand.is_file():
            txt = _clean_text_output(cand.read_text(encoding="utf-8", errors="replace"))
            return txt[:max_chars] if max_chars is not None else txt
    except Exception:
        pass
    return ""


def _wrap_for_pdf(text: str, width: int = 115) -> List[str]:
    """Wrap long raw tool lines cleanly so ReportLab Preformatted paginates full output without clipping."""
    import textwrap
    chunks: List[str] = []
    cur_lines: List[str] = []
    for raw_ln in _clean_text_output(text).splitlines():
        wrapped = textwrap.wrap(raw_ln, width=width, replace_whitespace=False, drop_whitespace=False) or [""]
        for wl in wrapped:
            cur_lines.append(wl)
            if len(cur_lines) >= 65:
                chunks.append("\n".join(cur_lines))
                cur_lines = []
    if cur_lines:
        chunks.append("\n".join(cur_lines))
    return chunks or [""]


def _build_severity_donut_svg(sev: Dict[str, int]) -> str:
    total = sum(int(sev.get(k, 0)) for k in ("critical", "high", "medium", "low", "informational"))
    cx, cy, r, sw = 72, 72, 52, 18
    if total <= 0:
        return (
            f'<svg width="144" height="144" viewBox="0 0 144 144" aria-label="Severity Donut">'
            f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="#1e293b" stroke-width="{sw}"/>'
            f'<text x="{cx}" y="{cy + 4}" text-anchor="middle" fill="#94a3b8" font-size="13" font-weight="700">0</text>'
            f'</svg>'
        )
    circ = 2 * math.pi * r
    offset = 0.0
    arcs: List[str] = []
    for k in ("critical", "high", "medium", "low", "informational"):
        val = int(sev.get(k, 0))
        if val <= 0:
            continue
        seg = (val / total) * circ
        arcs.append(
            f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="{_SEV_COLORS[k]}" '
            f'stroke-width="{sw}" stroke-dasharray="{seg:.2f} {circ:.2f}" '
            f'stroke-dashoffset="{-offset:.2f}" transform="rotate(-90 {cx} {cy})"/>'
        )
        offset += seg
    return (
        f'<svg width="144" height="144" viewBox="0 0 144 144" aria-label="Severity Donut">'
        f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="#1e293b" stroke-width="{sw}"/>'
        + "".join(arcs)
        + f'<text x="{cx}" y="{cy - 2}" text-anchor="middle" fill="#f8fafc" font-size="22" font-weight="800">{total}</text>'
        + f'<text x="{cx}" y="{cy + 14}" text-anchor="middle" fill="#94a3b8" font-size="9" letter-spacing="0.08em">FINDINGS</text>'
        + "</svg>"
    )


def _build_tool_bars_html(counts: List[Dict[str, Any]]) -> str:
    if not counts:
        return '<p class="muted">No tool findings recorded yet.</p>'
    max_v = max(int(c["count"]) for c in counts) or 1
    rows: List[str] = []
    for i, item in enumerate(counts[:12]):
        color = _TOOL_PALETTE[i % len(_TOOL_PALETTE)]
        pct = max(4.0, (int(item["count"]) / max_v) * 100.0)
        rows.append(
            f'<div class="bar-row">'
            f'<div class="bar-label" title="{html.escape(item["tool"])}">{html.escape(item["tool"])}</div>'
            f'<div class="bar-track"><div class="bar-fill" style="width:{pct:.1f}%;background:{color};"></div></div>'
            f'<div class="bar-val">{int(item["count"])}</div>'
            f'</div>'
        )
    return "".join(rows)


def _docx_shade_cell(cell: Any, hex_color: str) -> None:
    shading = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{hex_color.lstrip("#")}"/>')
    cell._tc.get_or_add_tcPr().append(shading)


def _docx_set_table_borders(table: Any, color_hex: str = "CBD5E1") -> None:
    tblPr = table._tbl.tblPr
    borders = OxmlElement("w:tblBorders")
    for side in ("top", "left", "bottom", "right", "insideH", "insideV"):
        el = OxmlElement(f"w:{side}")
        el.set(qn("w:val"), "single")
        el.set(qn("w:sz"), "4")
        el.set(qn("w:space"), "0")
        el.set(qn("w:color"), color_hex.lstrip("#"))
        borders.append(el)
    tblPr.append(borders)


class ReportGenerator:
    """Builds project-level or scan-level assessment bundles and exports HTML, DOCX, and PDF."""

    def __init__(self, db: Database, scope_engine: ScopeEngine, vault: SecretVault) -> None:
        self.db = db
        self.scope_engine = scope_engine
        self.vault = vault

    def _active_secrets_list(self) -> List[str]:
        out: List[str] = []
        for k in ("openrouter_api_key", "wpscan_api_key", "burp_rest_api_key"):
            val = self.vault.get_secret(k)
            if val:
                out.append(val)
        return out

    def _scrub(self, text: Any) -> str:
        return strip_ansi_and_ctrl(redact_secrets(str(text or ""), self._active_secrets_list()), strip_cr=False)

    @staticmethod
    def _safe_screenshot_path(raw_path: str) -> Optional[Path]:
        if not raw_path:
            return None
        try:
            cand = Path(raw_path).resolve()
            if SCREENSHOTS_DIR.resolve() in cand.parents and cand.is_file() and cand.suffix.lower() in (".png", ".jpg", ".jpeg"):
                return cand
        except Exception:
            pass
        return None

    @staticmethod
    def _matches_module(f: Dict[str, Any], module: Optional[str]) -> bool:
        mod = (module or "").strip().lower()
        if not mod or mod in ("combined", "all"):
            return True
        cat = str(f.get("finding_category") or "").strip().lower()
        svc = str(f.get("service") or "").lower()
        tool = str(f.get("detection_tool") or "").lower()
        if mod == "web":
            return cat in ("web", "web_js", "web_sqli") or (cat == "imported" and svc in ("http", "https", "http/https", "www")) or (not cat and svc == "http/https")
        if mod == "api":
            return cat == "api" or (not cat and (svc == "api" or "offat" in tool or "api_assessor" in tool or "kiterunner" in tool))
        if mod == "network":
            return cat in ("network", "imported") or (not cat and ("network_assessor" in tool or "version_intel" in tool or "nmap" in tool or "dns_audit" in tool or "nessus" in tool))
        if mod == "cloud":
            return cat == "cloud" or (not cat and ("trivy" in tool or "cloud" in tool))
        if mod == "redteam":
            return cat in ("redteam", "redteam_ad", "imported") or (not cat and ("bloodhound" in tool or "dns_audit" in tool or "endpoint" in tool))
        return cat == mod

    async def capture_authorized_screenshot(
        self,
        project_id: str,
        url: str,
        *,
        finding_id: str = "",
    ) -> Dict[str, Any]:
        ensure_data_directories()
        try:
            from playwright.async_api import async_playwright
        except ImportError:
            return {"captured": False, "screenshot_path": "", "reason": "Playwright not installed in this environment; screenshot skipped."}

        out_path = (SCREENSHOTS_DIR / f"evidence_{project_id}_{uuid.uuid4().hex[:8]}.png").resolve()
        try:
            async with async_playwright() as pw:
                browser = await pw.chromium.launch(headless=True)
                try:
                    page = await browser.new_page(viewport={"width": 1280, "height": 800}, ignore_https_errors=False)
                    await page.goto(url, wait_until="domcontentloaded", timeout=12000)
                    await page.screenshot(path=str(out_path), full_page=False)
                finally:
                    await browser.close()
        except Exception as exc:
            return {"captured": False, "screenshot_path": "", "reason": f"Screenshot capture skipped ({self._scrub(str(exc))})."}

        if finding_id:
            with self.db.connection() as conn:
                conn.execute("UPDATE findings SET screenshot_path = ?, updated_at = ? WHERE id = ? AND project_id = ?", (str(out_path), utcnow_iso(), finding_id, project_id))
        return {"captured": True, "screenshot_path": str(out_path), "reason": ""}

    def gather_project_bundle(self, project_id: str, run_id: Optional[str] = None, module: Optional[str] = None) -> Dict[str, Any]:
        with self.db.connection() as conn:
            project = row_to_dict(conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone())
            if not project:
                raise ValueError(f"Project not found: {project_id}")
            assets = rows_to_dicts(conn.execute("SELECT * FROM assets WHERE project_id = ? ORDER BY asset_type, value", (project_id,)).fetchall())
            if run_id:
                findings = rows_to_dicts(conn.execute("SELECT * FROM findings WHERE project_id = ? AND assessment_run_id = ?", (project_id, run_id)).fetchall())
                runs = rows_to_dicts(conn.execute("SELECT * FROM assessment_runs WHERE project_id = ? AND id = ?", (project_id, run_id)).fetchall())
            else:
                findings = rows_to_dicts(conn.execute("SELECT * FROM findings WHERE project_id = ?", (project_id,)).fetchall())
                runs = rows_to_dicts(conn.execute("SELECT * FROM assessment_runs WHERE project_id = ? ORDER BY started_at DESC", (project_id,)).fetchall())
            tasks = rows_to_dicts(conn.execute("SELECT * FROM tasks WHERE project_id = ? ORDER BY created_at DESC LIMIT 100", (project_id,)).fetchall())
            evidence_rows = rows_to_dicts(conn.execute("SELECT * FROM evidence_artifacts WHERE project_id = ? ORDER BY created_at DESC LIMIT 100", (project_id,)).fetchall())
            ep_rows = rows_to_dicts(conn.execute("SELECT * FROM discovered_endpoints WHERE project_id = ? ORDER BY updated_at DESC, url ASC LIMIT 1000", (project_id,)).fetchall())
            tool_states = rows_to_dicts(conn.execute("SELECT * FROM tool_states").fetchall())

        mod_key = _norm_module_key(module)
        mod_meta = _MODULE_META[mod_key]
        findings = [f for f in findings if self._matches_module(f, mod_key)]
        if mod_key != "combined":
            evidence_rows = [ev for ev in evidence_rows if _tool_matches_module(str(ev.get("tool") or ""), mod_key)]
            ep_rows = [r for r in ep_rows if _tool_matches_module(str(r.get("source") or ""), mod_key)]
            tasks = [t for t in tasks if _task_matches_module(t, mod_key)]
        # Deduplicate findings across reruns by normalized fingerprint (keep highest severity / latest)
        dedup_f_map: Dict[str, Dict[str, Any]] = {}
        for f in findings:
            nfp = compute_finding_fingerprint(
                asset=str(f.get("asset") or ""),
                title=str(f.get("title") or ""),
                port=f.get("port"),
                affected_endpoint=str(f.get("affected_endpoint") or ""),
                cve=str(f.get("cve") or ""),
            )
            cur = dedup_f_map.get(nfp)
            if cur is None or SEVERITY_ORDER.get(str(f.get("severity") or ""), 0) > SEVERITY_ORDER.get(str(cur.get("severity") or ""), 0):
                dedup_f_map[nfp] = f
        findings = list(dedup_f_map.values())
        scope = self.scope_engine.get_scope(project_id)
        settings = self.db.get_setting("global_settings", {}) or {}
        org_name = self._scrub(settings.get("report_organization", "FlawHawk Security Assessment"))

        findings.sort(key=lambda f: SEVERITY_ORDER.get(f["severity"], 0), reverse=True)
        sev_counts = {k: 0 for k in ("critical", "high", "medium", "low", "informational")}
        tool_finding_counts: Dict[str, int] = {}
        for f in findings:
            sev = f["severity"].lower()
            sev_counts[sev] = sev_counts.get(sev, 0) + 1
            for t_tok in [x.strip() for x in str(f.get("detection_tool") or "flawhawk").split(",") if x.strip()]:
                tool_finding_counts[t_tok] = tool_finding_counts.get(t_tok, 0) + 1

        clean_findings = []
        for f in findings:
            refs = json.loads(f.get("references_json") or "[]")
            sc_path = self._safe_screenshot_path(f.get("screenshot_path", ""))
            clean_findings.append({
                "id": f["id"],
                "title": self._scrub(f["title"]),
                "severity": f["severity"],
                "confidence": f["confidence"],
                "likelihood": f.get("likelihood") or "medium",
                "verification_status": f["verification_status"],
                "asset": self._scrub(f["asset"]),
                "ip_address": self._scrub(f["ip_address"]),
                "domain": self._scrub(f["domain"]),
                "port": f["port"],
                "service": self._scrub(f["service"]),
                "cve": self._scrub(f["cve"]),
                "cwe": self._scrub(f["cwe"]),
                "cvss": f.get("cvss"),
                "owasp_category": self._scrub(f.get("owasp_category", "")),
                "evidence": self._scrub(f["evidence"]),
                "raw_output": self._scrub(f.get("raw_output", "")),
                "screenshot_path": str(sc_path) if sc_path else "",
                "affected_endpoint": self._scrub(f["affected_endpoint"]),
                "description": self._scrub(f["description"]),
                "technical_impact": self._scrub(f.get("technical_impact", "")),
                "reproduction_summary": self._scrub(f.get("reproduction_summary", "")),
                "evidence_source_type": self._scrub(f.get("evidence_source_type") or "scanner_detected"),
                "http_request_excerpt": self._scrub(f.get("http_request_excerpt", "")),
                "http_response_excerpt": self._scrub(f.get("http_response_excerpt", "")),
                "finding_category": self._scrub(f.get("finding_category", "")),
                "recommended_fix": self._scrub(f["recommended_fix"]),
                "detection_tool": self._scrub(f["detection_tool"]),
                "tool_version": self._scrub(f.get("tool_version", "")),
                "detection_timestamp": f["detection_timestamp"],
                "assessment_method": self._scrub(f["assessment_method"]),
                "references": [self._scrub(r) for r in refs],
            })

        # Parse & organize discovered endpoints (separate PathPlunderer/dir discovery + filter noisy archive fuzz URLs)
        all_endpoints: List[Dict[str, Any]] = []
        ep_counts_by_source: Dict[str, int] = {}
        for r in ep_rows:
            u_clean = self._scrub(r.get("url", ""))
            src = str(r.get("source") or "unknown")
            ep_counts_by_source[src] = ep_counts_by_source.get(src, 0) + 1
            try:
                params = json.loads(r.get("parameters_json") or "[]")
            except Exception:
                params = []
            try:
                cats = json.loads(r.get("suspected_categories_json") or "[]")
            except Exception:
                cats = []
            all_endpoints.append({
                "url": u_clean,
                "method": str(r.get("method") or "GET"),
                "source": src,
                "status_code": r.get("status_code"),
                "parameters": [self._scrub(p) for p in params],
                "suspected_categories": [str(c) for c in cats],
                "sensitive": _is_sensitive_path(u_clean),
                "noisy": not _is_clean_report_url(u_clean),
            })

        # Deduplicate PathPlunderer & directory discovery results by normalized URL (prefer 200, 3xx, sensitive)
        raw_dir_results = [
            e for e in all_endpoints
            if any(p in e["source"].lower() for p in ("pathplunderer", "gobuster", "feroxbuster"))
        ]
        dir_dedup: Dict[str, Dict[str, Any]] = {}
        for e in raw_dir_results:
            dk = _norm_dedup_url(e["url"])
            cur = dir_dedup.get(dk)
            def _rank(x: Dict[str, Any]) -> tuple:
                sc = x.get("status_code")
                sr = 0 if sc == 200 else (1 if sc and 300 <= sc < 400 else (2 if sc in (401, 403) else 3))
                return (sr, 0 if x.get("sensitive") else 1)
            if cur is None or _rank(e) < _rank(cur):
                dir_dedup[dk] = e
        dir_discovery_results = sorted(
            dir_dedup.values(),
            key=lambda e: (
                0 if e["status_code"] == 200 else (1 if e["status_code"] and 300 <= e["status_code"] < 400 else 2),
                0 if e["sensitive"] else 1,
                e["url"].lower(),
            ),
        )
        clean_endpoints = [e for e in all_endpoints if not e["noisy"]]
        clean_endpoints.sort(
            key=lambda e: (
                0 if any(p in e["source"].lower() for p in ("pathplunderer", "gobuster", "feroxbuster")) else 1,
                0 if (e["status_code"] is not None and 200 <= e["status_code"] < 400) else 1,
                0 if e["parameters"] else 1,
                0 if e["sensitive"] else 1,
                e["url"].lower(),
            )
        )

        clean_evidence = [
            {
                "tool": self._scrub(ev.get("tool", "")),
                "tool_version": self._scrub(ev.get("tool_version", "")),
                "artifact_type": self._scrub(ev.get("artifact_type", "")),
                "target": self._scrub(ev.get("target", "")),
                "summary": self._scrub(ev.get("summary", "")),
                "executed_command": self._scrub(ev.get("executed_command", "")),
                "created_at": str(ev.get("created_at", "")),
                "file_path": str(ev.get("file_path", "")),
                "raw_output": self._scrub(_read_safe_artifact_raw(str(ev.get("file_path", "")))),
            }
            for ev in evidence_rows
        ]

        # Build legacy fallback raw outputs grouped from task_logs for older runs without saved artifact files
        raw_tool_outputs: List[Dict[str, Any]] = []
        for ev in clean_evidence:
            if ev["raw_output"]:
                cmd_resolved = ev["executed_command"] or extract_command_from_raw(ev["raw_output"])
                raw_tool_outputs.append({
                    "tool": ev["tool"] or "tool",
                    "target": ev["target"],
                    "command": cmd_resolved,
                    "created_at": ev["created_at"],
                    "raw_output": ev["raw_output"],
                })
        if not raw_tool_outputs and tasks:
            try:
                t_ids = [t["id"] for t in tasks[:5]]
                by_t_bucket: Dict[str, List[str]] = {}
                cmd_by_bucket: Dict[str, str] = {}
                with self.db.connection() as conn:
                    for tid in t_ids:
                        lrows = conn.execute(
                            "SELECT timestamp, level, message FROM task_logs WHERE task_id = ? ORDER BY id ASC",
                            (tid,),
                        ).fetchall()
                        cur_tool = "general"
                        for lr in lrows:
                            msg = str(lr["message"] or "")
                            low = msg.lower()
                            if "executing:" in low:
                                for cand_t in ("nmap", "nuclei", "katana", "wapiti", "whatweb", "nikto", "arjun", "subfinder", "dnsx", "sqlmap", "ghauri", "prowler", "trivy", "bloodhound", "surface-ip-inventory", "ssh-audit", "sslscan", "smbclient", "rpcclient", "ldapsearch", "snmpwalk", "showmount", "rpcinfo"):
                                    if f"/{cand_t}" in low or f" {cand_t} " in low:
                                        cur_tool = cand_t
                                        break
                                if cur_tool not in cmd_by_bucket:
                                    cmd_by_bucket[cur_tool] = msg.split(":", 1)[1].strip() if ":" in msg else msg
                            elif "pathplunderer" in low:
                                cur_tool = "pathplunderer"
                                if cur_tool not in cmd_by_bucket and "running bundled" in low and ":" in msg:
                                    cmd_by_bucket[cur_tool] = msg.split(":", 1)[1].strip()
                            elif "passive archive intel" in low:
                                cur_tool = "wayback_cdx"
                            by_t_bucket.setdefault(cur_tool, []).append(f"[{str(lr['timestamp'])[11:19]}] [{lr['level']}] {self._scrub(msg)}")
                for tk_name, lines in by_t_bucket.items():
                    if mod_key != "combined" and tk_name != "general" and not _tool_matches_module(tk_name, mod_key):
                        continue
                    cleaned_raw = _clean_text_output("\n".join(lines))
                    if cleaned_raw:
                        cmd_resolved = cmd_by_bucket.get(tk_name) or extract_command_from_raw(cleaned_raw)
                        raw_tool_outputs.append({
                            "tool": tk_name,
                            "target": self._scrub(project["name"]),
                            "command": self._scrub(cmd_resolved),
                            "created_at": "",
                            "raw_output": cleaned_raw,
                        })
            except Exception:
                pass

        # Enrich every raw tool output with resolved command and highlight counts
        task_cmd_by_tool: Dict[str, str] = {}
        for t in tasks:
            if t.get("executed_command"):
                task_cmd_by_tool.setdefault(_canon_tool_name(str(t.get("tool") or "")), self._scrub(t["executed_command"]))
        total_hl_vuln = 0
        total_hl_warn = 0
        for ro in raw_tool_outputs:
            if not ro.get("command") or str(ro.get("command")).startswith("(recovered"):
                ro["command"] = (
                    extract_command_from_raw(ro["raw_output"])
                    or task_cmd_by_tool.get(_canon_tool_name(ro["tool"]), "")
                )
            hl = count_output_highlights(ro["raw_output"], tool=ro["tool"])
            ro["highlights"] = hl
            total_hl_vuln += hl["vuln"]
            total_hl_warn += hl["warn"]

        # Build unified All Tools Results Matrix (collapse versioned source aliases like pathplunderer_v4.3 -> pathplunderer)
        def _canon_tool(name: str) -> str:
            return _canon_tool_name(name)

        ts_map = {_canon_tool(str(t["tool_name"])): t for t in tool_states if t.get("tool_name")}
        ev_by_tool: Dict[str, List[Dict[str, Any]]] = {}
        for ev in clean_evidence:
            ev_by_tool.setdefault(_canon_tool(ev["tool"]), []).append(ev)
        ep_by_canon: Dict[str, int] = {}
        for src_k, v in ep_counts_by_source.items():
            ck = _canon_tool(src_k)
            ep_by_canon[ck] = ep_by_canon.get(ck, 0) + v
        f_by_canon: Dict[str, int] = {}
        for tk_raw, v in tool_finding_counts.items():
            ck = _canon_tool(tk_raw)
            f_by_canon[ck] = f_by_canon.get(ck, 0) + v

        active_ts_keys = {
            k for k, v in ts_map.items()
            if v.get("last_execution") and _tool_matches_module(k, mod_key)
        }
        all_tool_keys = sorted(
            set(f_by_canon.keys())
            | set(ev_by_tool.keys())
            | set(ep_by_canon.keys())
            | {_canon_tool(ro["tool"]) for ro in raw_tool_outputs}
            | active_ts_keys
        )
        raw_cmd_by_canon = {_canon_tool(ro["tool"]): ro["command"] for ro in raw_tool_outputs if ro.get("command")}
        tool_results_matrix: List[Dict[str, Any]] = []
        for tk in all_tool_keys:
            evs = ev_by_tool.get(tk, [])
            st = ts_map.get(tk) or ts_map.get(tk.split("_", 1)[0]) or {}
            fcnt = f_by_canon.get(tk, 0)
            ecnt = ep_by_canon.get(tk, 0)
            cmd_txt = (evs[0]["executed_command"] if evs and evs[0]["executed_command"] else "") or raw_cmd_by_canon.get(tk, "") or task_cmd_by_tool.get(tk, "")
            ver_txt = evs[0]["tool_version"] if evs else ""
            summary_txt = evs[0]["summary"] if evs else (
                f"{fcnt} finding(s)" if fcnt else (f"{ecnt} endpoint(s)" if ecnt else "")
            )
            status_val = str(st.get("last_status") or ("completed" if (evs or fcnt or ecnt) else "recorded"))
            tool_results_matrix.append({
                "tool": tk,
                "status": status_val,
                "version": ver_txt,
                "findings_count": fcnt,
                "endpoints_count": ecnt,
                "artifacts_count": len(evs),
                "command": cmd_txt,
                "summary": summary_txt,
                "last_execution": str(st.get("last_execution") or (evs[0]["created_at"] if evs else "")),
            })
        tool_results_matrix.sort(key=lambda x: (-x["findings_count"], -x["endpoints_count"], -x["artifacts_count"], x["tool"]))

        findings_by_tool = [
            {"tool": k, "count": v}
            for k, v in sorted(tool_finding_counts.items(), key=lambda kv: (-kv[1], kv[0]))
        ]

        clean_tasks = [
            {
                "id": t["id"],
                "mode": t["mode"],
                "target": self._scrub(t["target"]),
                "tool": self._scrub(t["tool"]),
                "tool_version": self._scrub(t["tool_version"]),
                "status": t["status"],
                "executed_command": self._scrub(t["executed_command"]),
                "started_at": t["started_at"] or "",
                "finished_at": t["finished_at"] or "",
                "stdout_tail": self._scrub(t["stdout_tail"]),
            }
            for t in tasks
        ]

        clean_assets_list = [
            {
                "asset_type": a["asset_type"],
                "value": self._scrub(a["value"]),
                "ip_address": self._scrub(a["ip_address"]),
                "domain": self._scrub(a["domain"]),
                "port": a["port"],
                "protocol": a["protocol"],
                "service_name": self._scrub(a["service_name"]),
                "service_version": self._scrub(a["service_version"]),
                "url": self._scrub(a["url"]),
                "verification_status": a["verification_status"],
            }
            for a in assets
        ]
        exploitdb_pocs = _collect_exploitdb_pocs(clean_findings, clean_evidence, clean_assets_list, mod_key)
        nessus_evidence_items = [
            f for f in clean_findings
            if "nessus" in str(f.get("detection_tool") or "").lower()
            or str(f.get("evidence_source_type") or "").lower().startswith("nessus_")
        ]

        return {
            "generated_at": utcnow_iso(),
            "generator": f"{APP_NAME} v{APP_VERSION}",
            "organization": org_name,
            "run_filter": run_id or "All Runs",
            "module_filter": mod_key,
            "module_meta": {
                **mod_meta,
                "show_pathplunderer": mod_key in ("combined", "web") or bool(dir_discovery_results),
                "show_endpoints": mod_key in ("combined", "web", "api") or bool(clean_endpoints),
            },
            "project": {
                "id": project["id"],
                "name": self._scrub(project["name"]),
                "description": self._scrub(project["description"]),
                "notes": self._scrub(project["notes"]),
                "created_at": project["created_at"],
            },
            "scope": {
                "authorized_ips": scope.authorized_ips,
                "authorized_cidrs": scope.authorized_cidrs,
                "authorized_domains": scope.authorized_domains,
                "excluded_ips": scope.excluded_ips,
                "excluded_domains": scope.excluded_domains,
                "rate_limit_rps": scope.rate_limit_rps,
                "max_concurrent_targets": scope.max_concurrent_targets,
                "authorization_notes": self._scrub(scope.authorization_notes),
            },
            "summary": {
                "total_assets": len(assets),
                "total_findings": len(clean_findings),
                "total_endpoints": len(all_endpoints),
                "clean_endpoints": len(clean_endpoints),
                "noisy_endpoints_filtered": len(all_endpoints) - len(clean_endpoints),
                "dir_discovery_count": len(dir_discovery_results),
                "tools_count": len(tool_results_matrix),
                "exploitdb_pocs_count": len(exploitdb_pocs),
                "highlighted_vuln_lines": total_hl_vuln,
                "highlighted_warn_lines": total_hl_warn,
                "severity_distribution": sev_counts,
                "runs_count": len(runs),
                "assessment_dates": [r["started_at"] for r in runs[:10]],
            },
            "assets": clean_assets_list,
            "exploitdb_pocs": exploitdb_pocs,
            "nessus_evidence_items": nessus_evidence_items,
            "findings": clean_findings,
            "findings_by_tool": findings_by_tool,
            "tool_results_matrix": tool_results_matrix,
            "dir_discovery_results": dir_discovery_results,
            "endpoints": clean_endpoints,
            "endpoint_counts_by_source": ep_counts_by_source,
            "tasks": clean_tasks,
            "evidence_artifacts": clean_evidence,
            "raw_tool_outputs": raw_tool_outputs,
        }

    def generate_html(self, project_id: str, output_path: Optional[Path] = None, run_id: Optional[str] = None, module: Optional[str] = None) -> Path:
        ensure_data_directories()
        data = self.gather_project_bundle(project_id, run_id=run_id, module=module)
        mod_sfx = f"_{module}" if module and module != "combined" else ""
        suffix = f"_{run_id}" if run_id else ""
        out = output_path or (REPORTS_DIR / f"flawhawk_report_{project_id}{mod_sfx}{suffix}.html")

        sev = data["summary"]["severity_distribution"]
        donut_svg = _build_severity_donut_svg(sev)
        tool_bars_html = _build_tool_bars_html(data["findings_by_tool"])

        sev_legend_html = "".join(
            f'<div class="legend-item"><span class="dot" style="background:{_SEV_COLORS[k]}"></span>'
            f'<span class="lbl">{k.title()}</span><strong>{int(sev.get(k, 0))}</strong></div>'
            for k in ("critical", "high", "medium", "low", "informational")
        )

        # Tool Execution Matrix rows
        tools_matrix_rows = ""
        for tr in data["tool_results_matrix"]:
            st_cls = "pill-ok" if "comp" in tr["status"].lower() else ("pill-rose" if "fail" in tr["status"].lower() else "pill-cyan")
            tools_matrix_rows += (
                f"<tr>"
                f"<td><span class='tool-chip'>{html.escape(tr['tool'])}</span></td>"
                f"<td><span class='pill {st_cls}'>{html.escape(tr['status'])}</span></td>"
                f"<td>{html.escape(tr['version'] or '—')}</td>"
                f"<td style='text-align:center'><strong>{tr['findings_count']}</strong></td>"
                f"<td style='text-align:center'><strong>{tr['endpoints_count']}</strong></td>"
                f"<td style='text-align:center'><strong>{tr['artifacts_count']}</strong></td>"
                f"<td>{html.escape(tr['summary'] or '—')}</td>"
                f"<td><code class='cmd-inline'>{html.escape(tr['command'] or '—')}</code></td>"
                f"</tr>"
            )

        # PathPlunderer & Directory Discovery Results rows
        dir_rows = ""
        for d in data["dir_discovery_results"]:
            sens_badge = '<span class="pill pill-amber">Sensitive / Check</span>' if d["sensitive"] else '<span class="pill pill-muted">Directory</span>'
            safe_href = html.escape(d["url"], quote=True)
            dir_rows += (
                f"<tr>"
                f"<td><a class='url-link' href='{safe_href}' target='_blank' rel='noreferrer'>{html.escape(d['url'])}</a></td>"
                f"<td>{_status_pill_html(d['status_code'])}</td>"
                f"<td><span class='tool-chip'>{html.escape(d['source'])}</span></td>"
                f"<td>{sens_badge}</td>"
                f"</tr>"
            )

        # Complete Clean Discovered Endpoints & Suspected Params (no truncation)
        ep_rows_html = ""
        for ep in data["endpoints"]:
            cats_html = "".join(f'<span class="cat-pill">{html.escape(c)}</span>' for c in ep["suspected_categories"]) or '<span class="muted">—</span>'
            params_html = html.escape(", ".join(ep["parameters"])) if ep["parameters"] else '<span class="muted">—</span>'
            safe_href = html.escape(ep["url"], quote=True)
            ep_rows_html += (
                f"<tr>"
                f"<td><a class='url-link' href='{safe_href}' target='_blank' rel='noreferrer'>{html.escape(ep['url'])}</a></td>"
                f"<td><span class='method-pill'>{html.escape(ep['method'])}</span></td>"
                f"<td><span class='tool-chip'>{html.escape(ep['source'])}</span></td>"
                f"<td>{_status_pill_html(ep['status_code'])}</td>"
                f"<td class='mono-sm'>{params_html}</td>"
                f"<td>{cats_html}</td>"
                f"</tr>"
            )

        # Detailed Technical Findings
        findings_html = ""
        for idx, f in enumerate(data["findings"], 1):
            refs_html = "".join(f"<li>{html.escape(r)}</li>" for r in f["references"])
            img_html = ""
            if f["screenshot_path"] and Path(f["screenshot_path"]).is_file():
                b64 = base64.b64encode(Path(f["screenshot_path"]).read_bytes()).decode("ascii")
                img_html = f'<div class="screenshot"><img src="data:image/png;base64,{b64}" alt="Finding Evidence"/></div>'
            http_ex = ""
            if f["http_request_excerpt"] or f["http_response_excerpt"]:
                http_ex = f"""<pre class="evidence">REQUEST EXCERPT:\n{html.escape(f['http_request_excerpt'] or '-')}\n\nRESPONSE EXCERPT:\n{html.escape(f['http_response_excerpt'] or '-')}</pre>"""
            repro_html = f"<p><strong>Safe Reproduction / Validation:</strong> {html.escape(f['reproduction_summary'])}</p>" if f.get("reproduction_summary") else ""
            cvss_str = str(f["cvss"]) if f.get("cvss") is not None else "N/A"
            findings_html += f"""
            <div class="finding-card sev-{html.escape(f['severity'])}">
              <div class="finding-header">
                <span class="badge badge-{html.escape(f['severity'])}">{html.escape(f['severity'].upper())}</span>
                <h3>#{idx} {html.escape(f['title'])}</h3>
                <span class="tool-chip ml-auto">{html.escape(f['detection_tool'])}</span>
              </div>
              <div class="meta-chips">
                <span>Asset: <strong>{html.escape(f['asset'])}</strong></span>
                <span>Endpoint: <strong>{html.escape(f['affected_endpoint'] or 'N/A')}</strong></span>
                <span>Port/Svc: <strong>{html.escape(str(f['port'] or '-'))}/{html.escape(f['service'] or '-')}</strong></span>
                <span>Confidence: <strong>{html.escape(f['confidence'])}</strong></span>
                <span>CVSS: <strong>{html.escape(cvss_str)}</strong></span>
                <span>OWASP: <strong>{html.escape(f['owasp_category'] or '-')}</strong></span>
                <span>CWE: <strong>{html.escape(f['cwe'] or '-')}</strong></span>
                <span>CVE: <strong>{html.escape(f['cve'] or '-')}</strong></span>
              </div>
              <p><strong>Summary &amp; Impact:</strong> {html.escape(f['technical_impact'] or f['description'])}</p>
              <p><strong>Command / Method:</strong> <code class="cmd-inline">{html.escape(f['assessment_method'] or '-')}</code></p>
              <pre class="evidence">{html.escape(f['evidence'] or 'No raw evidence recorded.')}</pre>
              {http_ex}
              {repro_html}
              {img_html}
              <div class="remediation"><strong>Recommended Remediation:</strong> {html.escape(f['recommended_fix'] or 'Review and harden affected configuration.')}</div>
              {f'<ul class="ref-list">{refs_html}</ul>' if refs_html else ''}
            </div>
            """

        assets_rows = "".join(
            f"<tr><td><span class='tool-chip'>{html.escape(a['asset_type'])}</span></td><td class='mono-sm'>{html.escape(a['value'])}</td><td>{html.escape(str(a['port'] or '-'))}</td><td>{html.escape(a['service_name'] or '-')}</td><td>{html.escape(a['service_version'] or '-')}</td><td><span class='pill pill-ok'>{html.escape(a['verification_status'])}</span></td></tr>"
            for a in data["assets"]
        )
        ev_rows_html = "".join(
            f"<tr><td><span class='tool-chip'>{html.escape(ev['tool'])}</span></td><td>{html.escape(ev['artifact_type'])}</td><td class='mono-sm'>{html.escape(ev['target'])}</td><td>{html.escape(ev['summary'])}</td><td><code class='cmd-inline'>{html.escape(ev['executed_command'] or '-')}</code></td></tr>"
            for ev in data["evidence_artifacts"]
        )
        tasks_rows = "".join(
            f"<tr><td class='mono-sm'>{html.escape(t['id'])}</td><td>{html.escape(t['mode'])}</td><td><span class='tool-chip'>{html.escape(t['tool'])}</span></td><td>{html.escape(t['tool_version'] or '-')}</td><td><span class='pill {'pill-ok' if t['status']=='completed' else 'pill-amber'}'>{html.escape(t['status'])}</span></td><td><code class='cmd-inline'>{html.escape(t['executed_command'] or '-')}</code></td></tr>"
            for t in data["tasks"]
        )
        raw_outputs_parts: List[str] = []
        for ro in (data.get("raw_tool_outputs") or []):
            hl = ro.get("highlights") or {}
            badges = ""
            if hl.get("vuln"):
                badges += f"<span class='pill pill-rose'>{hl['vuln']} vuln</span> "
            if hl.get("warn"):
                badges += f"<span class='pill pill-amber'>{hl['warn']} check</span> "
            if hl.get("info"):
                badges += f"<span class='pill pill-cyan'>{hl['info']} open</span> "
            cmd_bar = (
                f"<div class='cmd-banner'><span class='cmd-lbl'>CMD USED</span><code>{html.escape(ro['command'])}</code></div>"
                if ro.get("command")
                else "<div class='cmd-banner cmd-banner-empty'><span class='cmd-lbl'>CMD USED</span><code>(not recorded for this legacy artifact)</code></div>"
            )
            raw_outputs_parts.append(
                f"<details class='raw-block' open><summary><span class='tool-chip'>{html.escape(ro['tool'])}</span> "
                f"<strong>{html.escape(ro['target'])}</strong> "
                f"<span class='muted'>({len(ro['raw_output'].splitlines()):,} lines &bull; {len(ro['raw_output']):,} chars)</span> "
                f"{badges}"
                f"{' &bull; <span class=\"muted\">' + html.escape(ro['created_at']) + '</span>' if ro['created_at'] else ''}</summary>"
                f"{cmd_bar}"
                f"<pre class='raw-pre'>{_render_html_raw_lines(ro['raw_output'], tool=ro['tool'])}</pre></details>"
            )
        raw_outputs_html = "".join(raw_outputs_parts)
        appendices_html = "".join(
            f"<div class='appendix-block'><div class='appendix-hdr'><strong>{html.escape(t['id'])}</strong> &bull; {html.escape(t['target'])} &bull; <span class='muted'>{html.escape(t['started_at'])}</span></div><pre>{_render_html_raw_lines(t['stdout_tail'] or '', tool=t['tool'])}</pre></div>"
            for t in data["tasks"] if t["stdout_tail"]
        )

        ep_source_pills = "".join(
            f'<span class="src-summary-pill">{html.escape(src)}: <strong>{cnt}</strong></span>'
            for src, cnt in sorted(data["endpoint_counts_by_source"].items(), key=lambda kv: -kv[1])
        )

        mod_meta = data["module_meta"]
        show_pp = bool(mod_meta.get("show_pathplunderer"))
        show_ep = bool(mod_meta.get("show_endpoints"))
        hero_grad = mod_meta["hero_grad"]
        report_title = f"{APP_NAME} — {mod_meta['title']}"
        pp_nav = f'<a href="#pathplunderer">3. PathPlunderer &amp; Dir Discovery ({data["summary"]["dir_discovery_count"]})</a>' if show_pp else ""
        ep_nav = f'<a href="#endpoints">4. Endpoints &amp; Params ({data["summary"]["clean_endpoints"]})</a>' if show_ep else ""
        pp_section_html = f"""
  <section id="pathplunderer">
    <h2><span class="sec-num">3</span> PathPlunderer &amp; Directory Discovery Results</h2>
    <div class="highlight-box">
      <strong>Manual Verification View:</strong> All directories and files discovered by <strong>PathPlunderer</strong> (and Gobuster/Feroxbuster fallbacks) are listed below with live HTTP status codes and clickable links.
      Paths marked <em>Sensitive / Check</em> should be verified manually for exposure, directory listing, or legacy extensions.
    </div>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Discovered Path URL</th><th>HTTP Status</th><th>Tool / Source</th><th>Classification</th></tr></thead>
        <tbody>{dir_rows or '<tr><td colspan="4">No PathPlunderer or directory discovery paths recorded yet.</td></tr>'}</tbody>
      </table>
    </div>
  </section>""" if show_pp else ""
        ep_section_html = f"""
  <section id="endpoints">
    <h2><span class="sec-num">4</span> Discovered Endpoints &amp; Suspected Parameters</h2>
    <p class="muted">Showing all {len(data['endpoints'])} clean, deduplicated endpoints ({data['summary']['noisy_endpoints_filtered']} noisy/oversized archive fuzz strings filtered out). Working 2xx/3xx and parameterized endpoints appear first.</p>
    <div style="margin-bottom:10px">{ep_source_pills}</div>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Endpoint URL</th><th>Method</th><th>Source</th><th>Status</th><th>Parameters</th><th>Suspected Review Categories</th></tr></thead>
        <tbody>{ep_rows_html or '<tr><td colspan="6">No endpoints recorded yet.</td></tr>'}</tbody>
      </table>
    </div>
  </section>""" if show_ep else ""

        html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{html.escape(report_title)} — {html.escape(data['project']['name'])}</title>
<style>
  :root {{
    --bg: #050811;
    --surface: #0b1222;
    --card: #0f172a;
    --border: #1e293b;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --cyan: #22d3ee;
    --violet: #a78bfa;
    --emerald: #34d399;
    --amber: #fbbf24;
    --orange: #fb923c;
    --rose: #f43f5e;
  }}
  * {{ box-sizing: border-box; }}
  body {{ font-family: 'Inter', 'Segoe UI', system-ui, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 24px; line-height: 1.55; }}
  .container {{ max-width: 1220px; margin: 0 auto; }}
  .hero {{ background: {hero_grad}; border: 1px solid #334155; border-radius: 16px; padding: 32px; margin-bottom: 18px; box-shadow: 0 20px 50px rgba(0,0,0,0.45); }}
  .hero-top {{ display: flex; align-items: center; gap: 14px; flex-wrap: wrap; }}
  .hero h1 {{ margin: 0; font-size: 28px; color: #f8fafc; letter-spacing: -0.02em; }}
  .hero-sub {{ color: #cbd5e1; margin: 8px 0 14px; font-size: 13px; }}
  .hero-chips {{ display: flex; flex-wrap: wrap; gap: 8px; }}
  .hero-chip {{ background: rgba(15,23,42,0.68); border: 1px solid rgba(56,189,248,0.35); color: #e0f2fe; font-size: 11px; padding: 4px 10px; border-radius: 999px; }}
  .nav-pills {{ display: flex; flex-wrap: wrap; gap: 8px; margin: 0 0 22px; padding: 12px 14px; background: var(--surface); border: 1px solid var(--border); border-radius: 12px; }}
  .nav-pills a {{ color: #7dd3fc; text-decoration: none; font-size: 12px; font-weight: 600; padding: 5px 11px; border-radius: 999px; background: rgba(14,165,233,0.10); border: 1px solid rgba(56,189,248,0.25); }}
  .nav-pills a:hover {{ background: rgba(14,165,233,0.22); }}
  section {{ background: var(--surface); border: 1px solid var(--border); border-radius: 14px; padding: 24px 26px; margin-bottom: 20px; }}
  h2 {{ margin: 0 0 14px; font-size: 19px; color: #f8fafc; padding-bottom: 8px; border-bottom: 2px solid #1e293b; display: flex; align-items: center; gap: 8px; }}
  .sec-num {{ display: inline-flex; align-items: center; justify-content: center; width: 24px; height: 24px; border-radius: 6px; font-size: 12px; font-weight: 800; background: linear-gradient(135deg,#06b6d4,#6366f1); color: #fff; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(118px, 1fr)); gap: 10px; margin: 16px 0 20px; }}
  .kpi {{ background: var(--card); border: 1px solid var(--border); border-top: 3px solid var(--cyan); border-radius: 10px; padding: 14px 10px; text-align: center; }}
  .kpi.k-crit {{ border-top-color: #ef4444; }}
  .kpi.k-high {{ border-top-color: #f97316; }}
  .kpi.k-med {{ border-top-color: #eab308; }}
  .kpi.k-low {{ border-top-color: #38bdf8; }}
  .kpi.k-info {{ border-top-color: #94a3b8; }}
  .kpi.k-path {{ border-top-color: #34d399; }}
  .kpi.k-ep {{ border-top-color: #a78bfa; }}
  .kpi .num {{ font-size: 26px; font-weight: 800; color: #f8fafc; }}
  .kpi .lbl {{ font-size: 10px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.06em; margin-top: 2px; }}
  .charts-grid {{ display: grid; grid-template-columns: 320px 1fr; gap: 16px; margin-top: 10px; }}
  .chart-card {{ background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px; }}
  .chart-card h3 {{ margin: 0 0 12px; font-size: 13px; color: #cbd5e1; text-transform: uppercase; letter-spacing: 0.06em; }}
  .donut-wrap {{ display: flex; align-items: center; gap: 16px; }}
  .legend-item {{ display: flex; align-items: center; gap: 8px; font-size: 12px; margin-bottom: 6px; }}
  .legend-item .lbl {{ color: #cbd5e1; min-width: 82px; }}
  .dot {{ width: 10px; height: 10px; border-radius: 50%; display: inline-block; }}
  .bar-row {{ display: grid; grid-template-columns: 170px 1fr 34px; align-items: center; gap: 8px; margin-bottom: 8px; font-size: 12px; }}
  .bar-label {{ color: #cbd5e1; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; font-family: ui-monospace, monospace; font-size: 11px; }}
  .bar-track {{ height: 12px; background: #1e293b; border-radius: 999px; overflow: hidden; }}
  .bar-fill {{ height: 100%; border-radius: 999px; }}
  .bar-val {{ text-align: right; font-weight: 700; color: #f8fafc; }}
  table {{ width: 100%; border-collapse: collapse; margin: 12px 0; font-size: 12px; }}
  th, td {{ border: 1px solid var(--border); padding: 8px 10px; text-align: left; vertical-align: top; }}
  th {{ background: #111c34; color: #93c5fd; font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; }}
  tbody tr:nth-child(even) {{ background: rgba(15,23,42,0.55); }}
  .table-wrap {{ overflow-x: auto; }}
  .tool-chip {{ display: inline-block; padding: 2px 7px; border-radius: 5px; font-family: ui-monospace, monospace; font-size: 11px; background: rgba(139,92,246,0.18); border: 1px solid rgba(167,139,250,0.4); color: #ddd6fe; }}
  .pill {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 10px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em; }}
  .pill-ok {{ background: rgba(16,185,129,0.2); border: 1px solid rgba(52,211,153,0.45); color: #6ee7b7; }}
  .pill-cyan {{ background: rgba(6,182,212,0.2); border: 1px solid rgba(34,211,238,0.45); color: #67e8f9; }}
  .pill-amber {{ background: rgba(245,158,11,0.2); border: 1px solid rgba(251,191,36,0.45); color: #fde68a; }}
  .pill-rose {{ background: rgba(244,63,94,0.2); border: 1px solid rgba(251,113,133,0.45); color: #fda4af; }}
  .pill-muted {{ background: #1e293b; color: #94a3b8; }}
  .method-pill {{ font-family: ui-monospace, monospace; font-size: 10px; padding: 2px 6px; border-radius: 4px; background: rgba(34,211,238,0.15); color: #67e8f9; font-weight: 700; }}
  .cat-pill {{ display: inline-block; margin: 1px 3px 1px 0; padding: 2px 6px; border-radius: 4px; font-size: 10px; background: rgba(251,191,36,0.16); border: 1px solid rgba(251,191,36,0.4); color: #fde68a; }}
  .src-summary-pill {{ display: inline-block; margin: 2px 6px 2px 0; padding: 3px 9px; border-radius: 999px; font-size: 11px; background: #0f172a; border: 1px solid #334155; color: #cbd5e1; }}
  .url-link {{ color: #7dd3fc; font-family: ui-monospace, monospace; font-size: 11px; word-break: break-all; text-decoration: none; }}
  .url-link:hover {{ text-decoration: underline; }}
  .mono-sm {{ font-family: ui-monospace, monospace; font-size: 11px; word-break: break-word; }}
  .cmd-inline {{ font-family: ui-monospace, monospace; font-size: 10.5px; color: #cbd5e1; background: #04070f; padding: 2px 5px; border-radius: 4px; word-break: break-word; }}
  .muted {{ color: var(--muted); font-size: 12px; }}
  .ml-auto {{ margin-left: auto; }}
  .highlight-box {{ background: linear-gradient(135deg, rgba(16,185,129,0.10), rgba(6,182,212,0.08)); border: 1px solid rgba(52,211,153,0.35); border-radius: 10px; padding: 12px 14px; margin-bottom: 12px; font-size: 12px; color: #d1fae5; }}
  .finding-card {{ background: var(--card); border: 1px solid var(--border); border-left: 5px solid #64748b; border-radius: 10px; padding: 16px 18px; margin-bottom: 14px; break-inside: avoid; }}
  .sev-critical {{ border-left-color: #ef4444; }}
  .sev-high {{ border-left-color: #f97316; }}
  .sev-medium {{ border-left-color: #eab308; }}
  .sev-low {{ border-left-color: #38bdf8; }}
  .sev-informational {{ border-left-color: #64748b; }}
  .finding-header {{ display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 8px; }}
  .finding-header h3 {{ margin: 0; font-size: 15px; color: #f8fafc; }}
  .badge {{ padding: 3px 9px; border-radius: 5px; font-size: 10.5px; font-weight: 800; letter-spacing: 0.04em; }}
  .badge-critical {{ background: #991b1b; color: #fee2e2; }}
  .badge-high {{ background: #9a3412; color: #ffedd5; }}
  .badge-medium {{ background: #854d0e; color: #fef9c3; }}
  .badge-low {{ background: #075985; color: #e0f2fe; }}
  .badge-informational {{ background: #334155; color: #e2e8f0; }}
  .meta-chips {{ display: flex; flex-wrap: wrap; gap: 6px 12px; font-size: 11px; color: #cbd5e1; background: #070d1b; border: 1px solid #1e293b; border-radius: 7px; padding: 7px 10px; margin-bottom: 8px; }}
  pre {{ background: #04070f; border: 1px solid #1e293b; padding: 10px; border-radius: 7px; overflow-x: auto; font-size: 11.5px; color: #e2e8f0; white-space: pre-wrap; word-break: break-word; }}
  .remediation {{ background: rgba(16,185,129,0.08); border-left: 3px solid #10b981; border-radius: 6px; padding: 8px 12px; font-size: 12.5px; color: #d1fae5; }}
  .ref-list {{ font-size: 11.5px; color: #93c5fd; margin: 8px 0 0; padding-left: 18px; }}
  .screenshot img {{ max-width: 100%; border-radius: 8px; margin: 8px 0; border: 1px solid #334155; }}
  .appendix-block {{ margin-bottom: 12px; }}
  .appendix-hdr {{ font-size: 12px; color: #7dd3fc; margin-bottom: 4px; }}
  details.raw-block {{ background: var(--card); border: 1px solid var(--border); border-radius: 9px; padding: 10px 14px; margin-bottom: 10px; }}
  details.raw-block summary {{ cursor: pointer; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; font-size: 12.5px; color: #f8fafc; }}
  details.raw-block pre {{ margin-top: 8px; overflow-x: auto; white-space: pre-wrap; word-break: break-word; line-height: 1.5; }}
  .cmd-banner {{ display: flex; align-items: flex-start; gap: 10px; margin: 8px 0 4px; padding: 8px 10px; border-radius: 7px; background: rgba(14,165,233,0.12); border: 1px solid rgba(56,189,248,0.38); }}
  .cmd-banner-empty {{ opacity: 0.72; }}
  .cmd-lbl {{ flex-shrink: 0; font-size: 9.5px; font-weight: 800; letter-spacing: 0.06em; padding: 2px 6px; border-radius: 4px; background: #0284c7; color: #f0f9ff; }}
  .cmd-banner code {{ font-family: ui-monospace, monospace; font-size: 11px; color: #bae6fd; word-break: break-all; }}
  .hl-legend {{ display: flex; flex-wrap: wrap; gap: 8px; margin: 8px 0 12px; font-size: 11px; }}
  .hl-vuln {{ display: block; background: rgba(239,68,68,0.22); border-left: 3px solid #ef4444; color: #fecaca; padding: 1px 6px; margin: 1px -6px; border-radius: 2px; font-weight: 600; }}
  .hl-warn {{ display: block; background: rgba(245,158,11,0.17); border-left: 3px solid #f59e0b; color: #fde68a; padding: 1px 6px; margin: 1px -6px; border-radius: 2px; }}
  .hl-info {{ display: block; background: rgba(14,165,233,0.15); border-left: 3px solid #38bdf8; color: #bae6fd; padding: 1px 6px; margin: 1px -6px; border-radius: 2px; }}
  .hl-cmd {{ display: block; background: rgba(59,130,246,0.16); border-left: 3px solid #60a5fa; color: #bfdbfe; padding: 1px 6px; margin: 1px -6px; border-radius: 2px; font-weight: 600; }}
  .vuln-ver-pill {{ display: inline-block; padding: 2px 8px; border-radius: 5px; font-family: ui-monospace, monospace; font-size: 11px; font-weight: 800; background: rgba(239,68,68,0.22); border: 1px solid rgba(248,113,113,0.6); color: #fecaca; }}
  @media (max-width: 820px) {{ .charts-grid {{ grid-template-columns: 1fr; }} }}
  @media print {{
    body {{ background: #fff; color: #0f172a; padding: 0; }}
    .hero {{ background: #0f172a !important; color: #fff !important; -webkit-print-color-adjust: exact; print-color-adjust: exact; }}
    section, .finding-card, .chart-card, .kpi {{ background: #fff !important; color: #0f172a !important; border-color: #cbd5e1 !important; }}
    .nav-pills {{ display: none; }}
    pre, .cmd-inline {{ background: #f1f5f9 !important; color: #0f172a !important; border-color: #cbd5e1 !important; }}
    .hl-vuln {{ background: #fee2e2 !important; color: #991b1b !important; }}
    .hl-warn {{ background: #fef3c7 !important; color: #92400e !important; }}
    .hl-info {{ background: #e0f2fe !important; color: #075985 !important; }}
    .hl-cmd {{ background: #dbeafe !important; color: #1e40af !important; }}
    .url-link {{ color: #0369a1 !important; }}
    * {{ -webkit-print-color-adjust: exact; print-color-adjust: exact; }}
  }}
</style>
</head>
<body>
<div class="container">
  <div class="hero">
    <div class="hero-top">
      <img width="50" height="50" src="data:image/png;base64,{FLAWHAWK_LOGO_B64}" alt="FlawHawk" style="border-radius:12px;display:block;border:1px solid rgba(255,255,255,0.2)"/>
      <div>
        <h1>{html.escape(report_title)}</h1>
        <div class="hero-sub">{html.escape(APP_SUBTITLE)} &bull; {html.escape(APP_TAGLINE)} &bull; {html.escape(data['organization'])}</div>
      </div>
    </div>
    <div class="hero-chips">
      <span class="hero-chip">Project: {html.escape(data['project']['name'])}</span>
      <span class="hero-chip">Module: {html.escape(data['module_filter'].upper())}</span>
      <span class="hero-chip">Run Filter: {html.escape(data['run_filter'])}</span>
      <span class="hero-chip">Generated: {html.escape(data['generated_at'])}</span>
      <span class="hero-chip">{html.escape(data['generator'])}</span>
    </div>
  </div>

  <nav class="nav-pills">
    <a href="#exec">1. Executive Summary</a>
    <a href="#tools">2. All Tools Results ({data['summary']['tools_count']})</a>
    {pp_nav}
    {ep_nav}
    <a href="#findings">5. Findings ({data['summary']['total_findings']})</a>
    <a href="#exploitdb">Exploit-DB PoCs ({data['summary']['exploitdb_pocs_count']})</a>
    <a href="#assets">6. Assets &amp; Ports ({data['summary']['total_assets']})</a>
    <a href="#evidence">7. Evidence Artifacts ({len(data['evidence_artifacts'])})</a>
    <a href="#raw-outputs">8. Raw Tool Results ({len(data.get('raw_tool_outputs') or [])})</a>
    <a href="#appendix">9. Appendix</a>
  </nav>

  <section id="exec">
    <h2><span class="sec-num">1</span> Executive Summary &amp; Authorized Scope</h2>
    <p><strong>Description:</strong> {html.escape(data['project']['description'] or 'Authorized VAPT & attack surface assessment.')}<br/>
    <strong>Authorized IPs:</strong> {html.escape(', '.join(data['scope']['authorized_ips']) or 'None')} | <strong>CIDRs:</strong> {html.escape(', '.join(data['scope']['authorized_cidrs']) or 'None')} | <strong>Domains:</strong> {html.escape(', '.join(data['scope']['authorized_domains']) or 'None')}<br/>
    <strong>Exclusions:</strong> {html.escape(', '.join(data['scope']['excluded_ips'] + data['scope']['excluded_domains']) or 'None')} | <strong>Rate Policy:</strong> {data['scope']['rate_limit_rps']} req/s (max concurrent targets: {data['scope']['max_concurrent_targets']})</p>

    <div class="kpi-grid">
      <div class="kpi"><div class="num">{data['summary']['total_assets']}</div><div class="lbl">Assets</div></div>
      <div class="kpi"><div class="num">{data['summary']['total_findings']}</div><div class="lbl">Findings</div></div>
      <div class="kpi k-crit"><div class="num">{sev['critical']}</div><div class="lbl">Critical</div></div>
      <div class="kpi k-high"><div class="num">{sev['high']}</div><div class="lbl">High</div></div>
      <div class="kpi k-med"><div class="num">{sev['medium']}</div><div class="lbl">Medium</div></div>
      <div class="kpi k-low"><div class="num">{sev['low']}</div><div class="lbl">Low</div></div>
      <div class="kpi k-info"><div class="num">{sev['informational']}</div><div class="lbl">Info</div></div>
      <div class="kpi k-path"><div class="num">{data['summary']['dir_discovery_count']}</div><div class="lbl">PathPlunderer</div></div>
      <div class="kpi k-ep"><div class="num">{data['summary']['clean_endpoints']}</div><div class="lbl">Clean URLs</div></div>
      <div class="kpi k-crit"><div class="num">{data['summary']['highlighted_vuln_lines']}</div><div class="lbl">Vuln Lines</div></div>
      <div class="kpi k-high"><div class="num">{data['summary']['exploitdb_pocs_count']}</div><div class="lbl">Exploit-DB PoCs</div></div>
      <div class="kpi"><div class="num">{data['summary']['tools_count']}</div><div class="lbl">Tools Run</div></div>
    </div>

    <div class="charts-grid">
      <div class="chart-card">
        <h3>Severity Distribution</h3>
        <div class="donut-wrap">{donut_svg}<div>{sev_legend_html}</div></div>
      </div>
      <div class="chart-card">
        <h3>Findings by Detection Tool</h3>
        {tool_bars_html}
      </div>
    </div>
  </section>

  <section id="tools">
    <h2><span class="sec-num">2</span> All Tools Results &amp; Execution Matrix</h2>
    <p class="muted">Consolidated status, counts, and command summaries across every tool that executed or produced findings, endpoints, or artifacts for this project.</p>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Tool</th><th>Status</th><th>Version</th><th>Findings</th><th>Endpoints</th><th>Artifacts</th><th>Summary</th><th>Command</th></tr></thead>
        <tbody>{tools_matrix_rows or '<tr><td colspan="8">No tool results recorded yet.</td></tr>'}</tbody>
      </table>
    </div>
  </section>

  {pp_section_html}
  {ep_section_html}

  <section id="findings">
    <h2><span class="sec-num">5</span> Detailed Technical Findings</h2>
    {findings_html or '<p class="muted">No security findings recorded for this selection.</p>'}
  </section>

  <section id="exploitdb">
    <h2><span class="sec-num">E</span> Exploit-DB PoC References &amp; Vulnerable Versions ({len(data.get('exploitdb_pocs') or [])})</h2>
    <p class="muted">Metadata-only references from Exploit-DB <code>files_exploits.csv</code> (PoC name, highlighted vulnerable version, and official Exploit-DB URL). Raw exploit source code is never bundled or downloaded. Always verify distro backport status manually.</p>
    <div class="table-wrap">
      <table>
        <thead><tr><th>EDB ID</th><th>PoC Name / Title</th><th>Vulnerable Version</th><th>Platform / Date / Codes</th><th>Matched On</th><th>Exploit URL</th></tr></thead>
        <tbody>{''.join(f"<tr><td><span class='badge badge-critical'>EDB-{html.escape(p['id'])}</span></td><td>{html.escape(p['title'])}</td><td><span class='vuln-ver-pill'>{html.escape(p['vulnerable_version'])}</span></td><td class='mono-sm'>{html.escape(p['platform'])} &bull; {html.escape(p['date'])}<br/>{html.escape(p['codes'])}</td><td class='mono-sm'>{html.escape(p['matched_on'])}</td><td><a class='url-link' href='{html.escape(p['url'], quote=True)}' target='_blank' rel='noreferrer'>{html.escape(p['url'])}</a></td></tr>" for p in (data.get('exploitdb_pocs') or [])) or '<tr><td colspan="6">No matching Exploit-DB PoC metadata references recorded for this module.</td></tr>'}</tbody>
      </table>
    </div>
  </section>

  {"" if not (data.get("nessus_evidence_items") or []) else f'''<section id="nessus-evidence">
    <h2><span class="sec-num">N</span> Nessus Vulnerability Verification Evidence ({len(data["nessus_evidence_items"])})</h2>
    <p class="muted">Side-by-side original Nessus plugin output and non-destructive live verification evidence collected by FlawHawk.</p>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Severity</th><th>Vulnerability &amp; Host:Port</th><th>CVE</th><th>Verification Status</th><th>Original Nessus Output &amp; Live Evidence</th></tr></thead>
        <tbody>{"".join(f"<tr><td><span class='badge badge-{html.escape(nf['severity'])}'>{html.escape(nf['severity'].upper())}</span></td><td><strong>{html.escape(nf['title'])}</strong><br/><span class='mono-sm'>{html.escape(nf['affected_endpoint'] or nf['asset'])}</span></td><td class='mono-sm'>{html.escape(nf['cve'] or '-')}</td><td><span class='pill {'pill-ok' if nf['verification_status']=='confirmed' else ('pill-cyan' if nf['verification_status']=='corroborated_banner' else 'pill-amber')}'>{html.escape(nf['verification_status'])}</span></td><td><pre style='margin:0;max-width:640px'>{_render_html_raw_lines(nf['evidence'] or '', tool='nessus_evidence')}</pre></td></tr>" for nf in data["nessus_evidence_items"])}</tbody>
      </table>
    </div>
  </section>'''}

  <section id="assets">
    <h2><span class="sec-num">6</span> Assets, Open Ports &amp; Services</h2>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Type</th><th>Asset</th><th>Port</th><th>Service</th><th>Version</th><th>Scope Status</th></tr></thead>
        <tbody>{assets_rows or '<tr><td colspan="6">No assets recorded.</td></tr>'}</tbody>
      </table>
    </div>
  </section>

  <section id="evidence">
    <h2><span class="sec-num">7</span> Evidence Artifacts (All Tools)</h2>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Tool</th><th>Artifact Type</th><th>Target</th><th>Summary</th><th>Command Executed</th></tr></thead>
        <tbody>{ev_rows_html or '<tr><td colspan="5">No evidence artifacts recorded yet.</td></tr>'}</tbody>
      </table>
    </div>
  </section>

  <section id="raw-outputs">
    <h2><span class="sec-num">8</span> Raw Tool Results (Full Manual Review)</h2>
    <p class="muted">Each tool block shows the exact command used and its complete, noise-filtered, secret-redacted output with vulnerable lines highlighted for fast manual triage.</p>
    <div class="hl-legend">
      <span class="pill pill-rose">Red: Vulnerability / CVE / Secret / Critical-High</span>
      <span class="pill pill-amber">Amber: Warning / Misconfig / Sensitive Path / Check</span>
      <span class="pill pill-cyan">Blue: Open Port / Command Executed</span>
    </div>
    {raw_outputs_html or '<p class="muted">No raw tool outputs recorded yet.</p>'}
  </section>

  <section id="appendix">
    <h2><span class="sec-num">9</span> Methodology, Tasks &amp; Raw Output Appendix</h2>
    <p class="muted">Assessments followed FlawHawk deterministic scope validation, non-destructive service posture checks, and rule-based severity evaluation. Automated password brute-forcing and raw exploitation payloads are excluded by policy; secrets are redacted prior to export.</p>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Task ID</th><th>Mode</th><th>Tool</th><th>Version</th><th>Status</th><th>Command Executed</th></tr></thead>
        <tbody>{tasks_rows or '<tr><td colspan="6">No tasks executed yet.</td></tr>'}</tbody>
      </table>
    </div>
    {appendices_html or '<p class="muted">No raw scan excerpts recorded.</p>'}
  </section>
</div>
</body>
</html>"""
        out.write_text(html_doc, encoding="utf-8")
        return out

    def generate_docx(self, project_id: str, output_path: Optional[Path] = None, run_id: Optional[str] = None, module: Optional[str] = None) -> Path:
        ensure_data_directories()
        data = self.gather_project_bundle(project_id, run_id=run_id, module=module)
        mod_sfx = f"_{module}" if module and module != "combined" else ""
        suffix = f"_{run_id}" if run_id else ""
        out = output_path or (REPORTS_DIR / f"flawhawk_report_{project_id}{mod_sfx}{suffix}.docx")

        doc = Document()
        mod_meta = data["module_meta"]
        accent_hex = mod_meta["accent"].lstrip("#")
        title_p = doc.add_heading(f"{APP_NAME} — {mod_meta['title']}", level=0)
        for r in title_p.runs:
            r.font.color.rgb = RGBColor(int(accent_hex[0:2], 16), int(accent_hex[2:4], 16), int(accent_hex[4:6], 16))
        p_sub = doc.add_paragraph(f"{APP_TAGLINE} | {data['organization']} | Project: {data['project']['name']} | Module: {data['module_filter'].upper()} | Generated: {data['generated_at']}")
        p_sub.runs[0].font.color.rgb = RGBColor(71, 85, 105)

        doc.add_heading("1. Executive Summary & Scope", level=1)
        sev = data["summary"]["severity_distribution"]
        kpi_tbl = doc.add_table(rows=2, cols=8)
        _docx_set_table_borders(kpi_tbl, "94A3B8")
        labels = ["Assets", "Findings", "Critical", "High", "Medium", "Low / Info", "PathPlunderer", "Vuln Lines"]
        vals = [
            data["summary"]["total_assets"], data["summary"]["total_findings"],
            sev["critical"], sev["high"], sev["medium"],
            sev["low"] + sev["informational"], data["summary"]["dir_discovery_count"],
            data["summary"]["highlighted_vuln_lines"],
        ]
        bg_hdrs = ["0F172A", "0E7490", "B91C1C", "C2410C", "A16207", "0369A1", "047857", "991B1B"]
        for i, (lbl, val, bg) in enumerate(zip(labels, vals, bg_hdrs)):
            c_top, c_bot = kpi_tbl.rows[0].cells[i], kpi_tbl.rows[1].cells[i]
            _docx_shade_cell(c_top, bg)
            p1 = c_top.paragraphs[0]
            r1 = p1.add_run(lbl)
            r1.font.bold = True
            r1.font.size = Pt(8.5)
            r1.font.color.rgb = RGBColor(255, 255, 255)
            p2 = c_bot.paragraphs[0]
            r2 = p2.add_run(str(val))
            r2.font.bold = True
            r2.font.size = Pt(12)
        doc.add_paragraph(
            f"Scope IPs: {', '.join(data['scope']['authorized_ips']) or 'None'} | "
            f"CIDRs: {', '.join(data['scope']['authorized_cidrs']) or 'None'} | "
            f"Domains: {', '.join(data['scope']['authorized_domains']) or 'None'}"
        )

        doc.add_heading("2. All Tools Results Summary", level=1)
        ttbl = doc.add_table(rows=1, cols=7)
        _docx_set_table_borders(ttbl)
        for i, h in enumerate(["Tool", "Status", "Findings", "Endpoints", "Artifacts", "Summary", "Command Used"]):
            c = ttbl.rows[0].cells[i]
            _docx_shade_cell(c, "1E293B")
            r = c.paragraphs[0].add_run(h)
            r.font.bold = True
            r.font.color.rgb = RGBColor(255, 255, 255)
        for tr in data["tool_results_matrix"]:
            rc = ttbl.add_row().cells
            rc[0].text, rc[1].text = tr["tool"], tr["status"]
            rc[2].text, rc[3].text, rc[4].text = str(tr["findings_count"]), str(tr["endpoints_count"]), str(tr["artifacts_count"])
            rc[5].text = (tr["summary"] or "-")[:120]
            rc[6].text = tr["command"] or "-"

        if mod_meta.get("show_pathplunderer"):
            doc.add_heading("3. PathPlunderer & Directory Discovery Results", level=1)
            dtbl = doc.add_table(rows=1, cols=4)
            _docx_set_table_borders(dtbl)
            for i, h in enumerate(["Discovered Path URL", "HTTP Status", "Tool / Source", "Classification"]):
                c = dtbl.rows[0].cells[i]
                _docx_shade_cell(c, "047857")
                r = c.paragraphs[0].add_run(h)
                r.font.bold = True
                r.font.color.rgb = RGBColor(255, 255, 255)
            if not data["dir_discovery_results"]:
                rc = dtbl.add_row().cells
                rc[0].text = "No PathPlunderer results recorded."
            for d in data["dir_discovery_results"]:
                rc = dtbl.add_row().cells
                rc[0].text = d["url"]
                rc[1].text = str(d["status_code"] if d["status_code"] is not None else "-")
                rc[2].text = d["source"]
                rc[3].text = "Sensitive / Check" if d["sensitive"] else "Directory"

        if mod_meta.get("show_endpoints"):
            doc.add_heading("4. Discovered Endpoints & Suspected Parameters", level=1)
            etbl = doc.add_table(rows=1, cols=4)
            _docx_set_table_borders(etbl)
            for i, h in enumerate(["URL", "Source", "Status", "Params / Categories"]):
                c = etbl.rows[0].cells[i]
                _docx_shade_cell(c, "4338CA")
                r = c.paragraphs[0].add_run(h)
                r.font.bold = True
                r.font.color.rgb = RGBColor(255, 255, 255)
            for ep in data["endpoints"]:
                rc = etbl.add_row().cells
                rc[0].text = ep["url"]
                rc[1].text = ep["source"]
                rc[2].text = str(ep["status_code"] if ep["status_code"] is not None else "-")
                rc[3].text = (", ".join(ep["parameters"]) + " " + " ".join(f"[{x}]" for x in ep["suspected_categories"])).strip() or "-"

        doc.add_heading("5. Detailed Technical Findings", level=1)
        if not data["findings"]:
            doc.add_paragraph("No security findings recorded.")
        for idx, f in enumerate(data["findings"], 1):
            fh = doc.add_heading(f"{idx}. [{f['severity'].upper()}] {f['title']}", level=2)
            sev_hex = _SEV_COLORS.get(f["severity"], "#334155").lstrip("#")
            for r in fh.runs:
                r.font.color.rgb = RGBColor(int(sev_hex[0:2], 16), int(sev_hex[2:4], 16), int(sev_hex[4:6], 16))
            cvss_str = str(f["cvss"]) if f.get("cvss") is not None else "N/A"
            doc.add_paragraph(
                f"Asset: {f['asset']} | Endpoint: {f['affected_endpoint'] or 'N/A'} | "
                f"Port/Service: {f['port'] or '-'} / {f['service'] or '-'} | Tool: {f['detection_tool']} {f['tool_version']} | "
                f"Confidence: {f['confidence']} | CVSS: {cvss_str} | CWE: {f['cwe'] or '-'} | CVE: {f['cve'] or '-'}"
            )
            doc.add_paragraph(f"Summary & Impact: {f['technical_impact'] or f['description']}")
            doc.add_paragraph(f"Command / Method: {f['assessment_method'] or '-'}")
            doc.add_paragraph(f"Evidence: {f['evidence'] or 'N/A'}")
            if f["screenshot_path"] and Path(f["screenshot_path"]).is_file():
                doc.add_picture(f["screenshot_path"], width=Inches(5.5))
            doc.add_paragraph(f"Recommended Remediation: {f['recommended_fix'] or 'Review configuration.'}")

        doc.add_heading(f"Exploit-DB PoC References & Vulnerable Versions ({len(data.get('exploitdb_pocs') or [])})", level=1)
        etbl_edb = doc.add_table(rows=1, cols=5)
        _docx_set_table_borders(etbl_edb, "991B1B")
        for i, h in enumerate(["EDB ID", "PoC Name / Title", "Vulnerable Version", "Platform / Date / Codes", "Exploit URL"]):
            c = etbl_edb.rows[0].cells[i]
            _docx_shade_cell(c, "991B1B")
            r = c.paragraphs[0].add_run(h)
            r.font.bold = True
            r.font.color.rgb = RGBColor(255, 255, 255)
        if not (data.get("exploitdb_pocs") or []):
            rc = etbl_edb.add_row().cells
            rc[0].text = "No matching Exploit-DB PoC metadata references recorded."
        for ep_p in (data.get("exploitdb_pocs") or []):
            rc = etbl_edb.add_row().cells
            rc[0].text = f"EDB-{ep_p['id']}"
            rc[1].text = ep_p["title"]
            _docx_shade_cell(rc[2], "FEE2E2")
            rv = rc[2].paragraphs[0].add_run(ep_p["vulnerable_version"])
            rv.font.bold = True
            rv.font.color.rgb = RGBColor(153, 27, 27)
            rc[3].text = f"{ep_p['platform']} | {ep_p['date']} | {ep_p['codes']}"
            rc[4].text = ep_p["url"]

        if data.get("nessus_evidence_items"):
            doc.add_heading(f"Nessus Vulnerability Verification Evidence ({len(data['nessus_evidence_items'])})", level=1)
            ntbl = doc.add_table(rows=1, cols=4)
            _docx_set_table_borders(ntbl, "0E7490")
            for i, h in enumerate(["Severity / Status", "Vulnerability & Target", "CVE", "Original Output & Live Evidence"]):
                c = ntbl.rows[0].cells[i]
                _docx_shade_cell(c, "0E7490")
                r = c.paragraphs[0].add_run(h)
                r.font.bold = True
                r.font.color.rgb = RGBColor(255, 255, 255)
            for nf in data["nessus_evidence_items"]:
                rc = ntbl.add_row().cells
                rc[0].text = f"{nf['severity'].upper()}\n({nf['verification_status']})"
                rc[1].text = f"{nf['title']}\n{nf['affected_endpoint'] or nf['asset']}"
                rc[2].text = nf["cve"] or "-"
                rc[3].text = _clean_text_output(nf["evidence"] or "")

        doc.add_heading("6. Assets & Evidence Artifacts", level=1)
        atbl = doc.add_table(rows=1, cols=5)
        _docx_set_table_borders(atbl)
        for i, h in enumerate(["Type", "Asset", "Port", "Service", "Status"]):
            c = atbl.rows[0].cells[i]
            _docx_shade_cell(c, "0F172A")
            r = c.paragraphs[0].add_run(h)
            r.font.bold = True
            r.font.color.rgb = RGBColor(255, 255, 255)
        for a in data["assets"]:
            rc = atbl.add_row().cells
            rc[0].text, rc[1].text, rc[2].text = str(a["asset_type"]), str(a["value"]), str(a["port"] or "-")
            rc[3].text = f"{a['service_name']} {a['service_version']}".strip() or "-"
            rc[4].text = str(a["verification_status"])

        for ev in data["evidence_artifacts"][:30]:
            doc.add_paragraph(f"• [{ev['tool']}] {ev['artifact_type']} — {ev['target']}: {ev['summary']}", style="List Bullet")

        doc.add_heading("7. Complete Raw Tool Results (Manual Review)", level=1)
        p_leg = doc.add_paragraph("Highlight key: Red = Vulnerability / CVE / Secret / High | Amber = Warning / Misconfig / Sensitive / Check | Blue = Open Port / Command Used")
        p_leg.runs[0].font.size = Pt(8)
        for ro in (data.get("raw_tool_outputs") or []):
            hl = ro.get("highlights") or {}
            doc.add_heading(
                f"{ro['tool']} — {ro['target']} ({len((ro['raw_output'] or '').splitlines())} lines | "
                f"{hl.get('vuln', 0)} vuln, {hl.get('warn', 0)} check)",
                level=2,
            )
            p_cmd = doc.add_paragraph(f"CMD USED: {ro.get('command') or '(not recorded for this legacy artifact)'}")
            _docx_shade_paragraph(p_cmd, "DBEAFE")
            for r in p_cmd.runs:
                r.font.name = "Courier New"
                r.font.size = Pt(7.5)
                r.font.bold = True
                r.font.color.rgb = RGBColor(30, 64, 175)
            _docx_append_highlighted_raw(doc, ro["raw_output"] or "", tool=ro["tool"])

        doc.save(str(out))
        return out

    def generate_pdf(self, project_id: str, output_path: Optional[Path] = None, run_id: Optional[str] = None, module: Optional[str] = None) -> Path:
        ensure_data_directories()
        data = self.gather_project_bundle(project_id, run_id=run_id, module=module)
        mod_sfx = f"_{module}" if module and module != "combined" else ""
        suffix = f"_{run_id}" if run_id else ""
        out = output_path or (REPORTS_DIR / f"flawhawk_report_{project_id}{mod_sfx}{suffix}.pdf")

        mod_meta = data["module_meta"]
        doc = SimpleDocTemplate(str(out), pagesize=LETTER, title=f"FlawHawk {mod_meta['title']} - {data['project']['name']}", topMargin=36, bottomMargin=36, leftMargin=36, rightMargin=36)
        styles = getSampleStyleSheet()
        title_s = ParagraphStyle("FHTitle", parent=styles["Title"], textColor=colors.HexColor(mod_meta["accent"]), fontSize=16.5, spaceAfter=4)
        h1 = ParagraphStyle("FHH1", parent=styles["Heading1"], textColor=colors.HexColor("#0f172a"), fontSize=13, spaceBefore=12, spaceAfter=6)
        h2 = ParagraphStyle("FHH2", parent=styles["Heading2"], textColor=colors.HexColor("#1e293b"), fontSize=10.5, spaceBefore=8, spaceAfter=3)
        body = ParagraphStyle("FHBody", parent=styles["BodyText"], fontSize=8.5, leading=11.5)
        mono = ParagraphStyle("MonoSmall", parent=styles["Code"], fontSize=7, leading=9, backColor=colors.HexColor("#f1f5f9"))

        sev = data["summary"]["severity_distribution"]
        story: List[Any] = [
            Paragraph(html.escape(f"{APP_NAME} — {mod_meta['title']}"), title_s),
            Paragraph(html.escape(f"{APP_TAGLINE} | {data['organization']} | Project: {data['project']['name']} | Module: {data['module_filter'].upper()} | Generated {data['generated_at']}"), body),
            Spacer(1, 8),
        ]

        kpi_tbl = Table(
            [
                ["Assets", "Findings", "Critical", "High", "Medium", "Low/Info", "PathPlunderer", "Vuln Lines"],
                [
                    str(data["summary"]["total_assets"]), str(data["summary"]["total_findings"]),
                    str(sev["critical"]), str(sev["high"]), str(sev["medium"]),
                    str(sev["low"] + sev["informational"]), str(data["summary"]["dir_discovery_count"]),
                    str(data["summary"]["highlighted_vuln_lines"]),
                ],
            ],
            colWidths=[67] * 8,
        )
        kpi_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, 0), colors.HexColor("#0f172a")),
            ("BACKGROUND", (1, 0), (1, 0), colors.HexColor(mod_meta["accent"])),
            ("BACKGROUND", (2, 0), (2, 0), colors.HexColor("#b91c1c")),
            ("BACKGROUND", (3, 0), (3, 0), colors.HexColor("#c2410c")),
            ("BACKGROUND", (4, 0), (4, 0), colors.HexColor("#a16207")),
            ("BACKGROUND", (5, 0), (5, 0), colors.HexColor("#0369a1")),
            ("BACKGROUND", (6, 0), (6, 0), colors.HexColor("#047857")),
            ("BACKGROUND", (7, 0), (7, 0), colors.HexColor("#991b1b")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("FONTSIZE", (0, 0), (-1, 0), 7.5),
            ("FONTSIZE", (0, 1), (-1, 1), 11),
            ("FONTNAME", (0, 0), (-1, -1), "Helvetica-Bold"),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("BACKGROUND", (0, 1), (-1, 1), colors.HexColor("#f8fafc")),
        ]))
        story.append(kpi_tbl)
        story.append(Spacer(1, 10))

        # Section 2: All Tools Results
        story.append(Paragraph("2. All Tools Results Summary", h1))
        tm_rows = [["Tool", "Status", "Findings", "Endpoints", "Artifacts", "Summary"]]
        for tr in data["tool_results_matrix"][:30]:
            tm_rows.append([tr["tool"][:24], tr["status"][:14], str(tr["findings_count"]), str(tr["endpoints_count"]), str(tr["artifacts_count"]), (tr["summary"] or "-")[:56]])
        tm_tbl = Table(tm_rows, repeatRows=1, colWidths=[96, 62, 46, 52, 48, 232])
        tm_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 7.2),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f1f5f9")]),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        story.append(tm_tbl)
        story.append(Spacer(1, 8))

        # Section 3: PathPlunderer & Directory Discovery (when applicable)
        if mod_meta.get("show_pathplunderer"):
            story.append(Paragraph("3. PathPlunderer & Directory Discovery Results", h1))
            dd_rows = [["Discovered Path URL", "Status", "Source", "Classification"]]
            for d in data["dir_discovery_results"]:
                dd_rows.append([d["url"][:70], str(d["status_code"] if d["status_code"] is not None else "-"), d["source"][:20], "Sensitive/Check" if d["sensitive"] else "Directory"])
            if len(dd_rows) == 1:
                dd_rows.append(["No PathPlunderer results recorded.", "-", "-", "-"])
            dd_tbl = Table(dd_rows, repeatRows=1, colWidths=[290, 48, 108, 90])
            dd_tbl.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#047857")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTSIZE", (0, 0), (-1, -1), 7.2),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#ecfdf5")]),
            ]))
            story.append(dd_tbl)
            story.append(Spacer(1, 8))

        # Section 4: Detailed Technical Findings
        story.append(Paragraph("4. Detailed Technical Findings", h1))
        if not data["findings"]:
            story.append(Paragraph("No security findings recorded.", body))
        for idx, f in enumerate(data["findings"], 1):
            sc = _SEV_COLORS.get(f["severity"], "#334155")
            fh_style = ParagraphStyle(f"FH_{idx}", parent=h2, textColor=colors.HexColor(sc))
            cvss_str = str(f["cvss"]) if f.get("cvss") is not None else "N/A"
            story.append(Paragraph(html.escape(f"{idx}. [{f['severity'].upper()}] {f['title']} ({f['detection_tool']})"), fh_style))
            story.append(Paragraph(html.escape(
                f"Asset: {f['asset']} | Endpoint: {f['affected_endpoint'] or 'N/A'} | "
                f"Confidence: {f['confidence']} | CVSS: {cvss_str} | CWE: {f['cwe'] or '-'} | CVE: {f['cve'] or '-'}"
            ), body))
            story.append(Paragraph(html.escape(f"Impact: {f['technical_impact'] or f['description']}"), body))
            story.append(Paragraph(html.escape(f"Command / Method: {f['assessment_method'] or '-'}"), mono))
            story.append(Paragraph(html.escape(f"Evidence: {f['evidence'] or 'N/A'}"), mono))
            if f["screenshot_path"] and Path(f["screenshot_path"]).is_file():
                story.append(RLImage(f["screenshot_path"], width=420, height=220, kind="proportional"))
            story.append(Paragraph(html.escape(f"Remediation: {f['recommended_fix'] or 'Review configuration.'}"), body))
            story.append(Spacer(1, 5))

        # Exploit-DB PoC References & Vulnerable Versions (all modules)
        story.append(Paragraph(f"Exploit-DB PoC References & Vulnerable Versions ({len(data.get('exploitdb_pocs') or [])})", h1))
        edb_tbl_rows: List[List[Any]] = [["EDB ID", "PoC Name / Title", "Vulnerable Version", "Matched / Meta", "Exploit URL"]]
        edb_ver_style = ParagraphStyle("EdbVer", parent=body, fontName="Courier-Bold", fontSize=6.8, leading=8.2, textColor=colors.HexColor("#991b1b"))
        edb_cell_style = ParagraphStyle("EdbCell", parent=body, fontSize=6.6, leading=8.0)
        for ep_p in (data.get("exploitdb_pocs") or []):
            edb_tbl_rows.append([
                Paragraph(html.escape(f"EDB-{ep_p['id']}"), edb_ver_style),
                Paragraph(html.escape(ep_p["title"][:180]), edb_cell_style),
                Paragraph(html.escape(ep_p["vulnerable_version"]), edb_ver_style),
                Paragraph(html.escape(f"{ep_p['matched_on'][:60]} | {ep_p['platform']} {ep_p['date']}"), edb_cell_style),
                Paragraph(html.escape(ep_p["url"]), edb_cell_style),
            ])
        if len(edb_tbl_rows) == 1:
            edb_tbl_rows.append(["-", "No matching Exploit-DB PoC metadata references recorded.", "-", "-", "-"])
        edb_tbl = Table(edb_tbl_rows, repeatRows=1, colWidths=[50, 166, 76, 108, 136])
        edb_tbl_style = [
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#991b1b")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, 0), 7.0),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#fef2f2")]),
        ]
        if len(edb_tbl_rows) > 1 and (data.get("exploitdb_pocs") or []):
            edb_tbl_style.append(("BACKGROUND", (2, 1), (2, -1), colors.HexColor("#fee2e2")))
        edb_tbl.setStyle(TableStyle(edb_tbl_style))
        story.append(edb_tbl)
        story.append(Spacer(1, 8))

        if data.get("nessus_evidence_items"):
            story.append(Paragraph(f"Nessus Vulnerability Verification Evidence ({len(data['nessus_evidence_items'])})", h1))
            n_rows: List[List[Any]] = [["Sev / Status", "Vulnerability & Target", "CVE", "Original Output & Live Evidence"]]
            n_cell = ParagraphStyle("NessusCell", parent=body, fontSize=6.3, leading=7.7)
            for nf in data["nessus_evidence_items"]:
                n_rows.append([
                    Paragraph(html.escape(f"{nf['severity'].upper()}\n({nf['verification_status']})"), n_cell),
                    Paragraph(html.escape(f"{nf['title']}\n{nf['affected_endpoint'] or nf['asset']}"), n_cell),
                    Paragraph(html.escape(nf["cve"] or "-"), n_cell),
                    Paragraph(html.escape(_clean_text_output(nf["evidence"] or "")[:2500]).replace("\n", "<br/>"), n_cell),
                ])
            n_tbl = Table(n_rows, repeatRows=1, colWidths=[72, 130, 74, 260])
            n_tbl.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0e7490")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#ecfeff")]),
            ]))
            story.append(n_tbl)
            story.append(Spacer(1, 8))

        # Section 5: Assets & Evidence
        story.append(Paragraph("5. Assets, Open Ports & Evidence Artifacts", h1))
        table_data = [["Type", "Asset", "Port", "Service", "Status"]]
        for a in data["assets"][:80]:
            table_data.append([a["asset_type"], a["value"][:42], str(a["port"] or "-"), (a["service_name"] or "-")[:22], a["verification_status"]])
        t = Table(table_data, repeatRows=1, colWidths=[72, 220, 44, 120, 80])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 7.5),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
        ]))
        story.append(t)
        for ev in data["evidence_artifacts"][:25]:
            story.append(Paragraph(html.escape(f"• [{ev['tool']}] {ev['artifact_type']} — {ev['target']}: {ev['summary']}"), mono))

        story.append(Paragraph("6. Complete Raw Tool Results (Manual Review)", h1))
        story.append(Paragraph("Highlight key: Red = Vulnerability / CVE / Secret / High | Amber = Warning / Misconfig / Sensitive / Check | Blue = Open Port / Command Used", body))
        pdf_raw_styles = {
            "": ParagraphStyle("PdfRawNormal", fontName="Courier", fontSize=6.1, leading=7.6, backColor=colors.HexColor("#f1f5f9"), textColor=colors.HexColor("#0f172a")),
            "vuln": ParagraphStyle("PdfRawVuln", fontName="Courier-Bold", fontSize=6.1, leading=7.8, backColor=colors.HexColor("#fee2e2"), textColor=colors.HexColor("#991b1b")),
            "warn": ParagraphStyle("PdfRawWarn", fontName="Courier", fontSize=6.1, leading=7.6, backColor=colors.HexColor("#fef3c7"), textColor=colors.HexColor("#92400e")),
            "info": ParagraphStyle("PdfRawInfo", fontName="Courier", fontSize=6.1, leading=7.6, backColor=colors.HexColor("#e0f2fe"), textColor=colors.HexColor("#075985")),
            "cmd": ParagraphStyle("PdfRawCmd", fontName="Courier-Bold", fontSize=6.1, leading=7.8, backColor=colors.HexColor("#dbeafe"), textColor=colors.HexColor("#1e40af")),
        }
        import textwrap as _tw
        for ro in (data.get("raw_tool_outputs") or []):
            hl = ro.get("highlights") or {}
            story.append(Paragraph(html.escape(
                f"{ro['tool']} — {ro['target']} ({len((ro['raw_output'] or '').splitlines())} lines | "
                f"{hl.get('vuln', 0)} vuln, {hl.get('warn', 0)} check)"
            ), h2))
            cmd_line = f"CMD USED: {ro.get('command') or '(not recorded for this legacy artifact)'}"
            cmd_wrapped = "\n".join(_tw.wrap(cmd_line, width=112, break_long_words=True, replace_whitespace=False) or [cmd_line])
            story.append(Preformatted(cmd_wrapped, pdf_raw_styles["cmd"]))
            story.append(Spacer(1, 2))
            for flow in _build_pdf_raw_flowables(ro["raw_output"] or "", tool=ro["tool"], style_map=pdf_raw_styles, width=114):
                story.append(flow)
            story.append(Spacer(1, 5))

        doc.build(story)
        return out
