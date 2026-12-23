"""Segmented, colourful CLI, HTML, DOCX, and PDF reporting for EndpointGalaxy."""

from __future__ import annotations

import html
import io
import os
import re
import unicodedata
import xml.etree.ElementTree as ET
import zipfile
import zlib
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from .__version__ import __version__
from .models import ValidationCategory
from .utils import COLORS, atomic_write_bytes, atomic_write_text, safe_print

# Semantic color palette shared across CLI, HTML badges, DOCX cells, and PDF graphics:
# tone -> (css_class, hex_bg_light, hex_fg, pdf_rgb)
_TONE_PALETTE: Dict[str, Tuple[str, str, str, Tuple[float, float, float]]] = {
    "good": ("badge-good", "#DCFCE7", "#166534", (0.06, 0.50, 0.25)),
    "warn": ("badge-warn", "#FEF3C7", "#92400E", (0.72, 0.42, 0.02)),
    "danger": ("badge-danger", "#FEE2E2", "#991B1B", (0.78, 0.14, 0.14)),
    "info": ("badge-info", "#E0F2FE", "#075985", (0.02, 0.46, 0.68)),
    "purple": ("badge-purple", "#F3E8FF", "#6B21A8", (0.45, 0.18, 0.68)),
    "muted": ("badge-muted", "#F1F5F9", "#334155", (0.35, 0.42, 0.50)),
}

_SECTION_COLORS = {
    "cyan": ("#06B6D4", (0.03, 0.57, 0.70)),
    "emerald": ("#10B981", (0.02, 0.59, 0.41)),
    "violet": ("#8B5CF6", (0.49, 0.23, 0.93)),
    "amber": ("#F59E0B", (0.85, 0.47, 0.02)),
    "rose": ("#EF4444", (0.86, 0.15, 0.15)),
    "blue": ("#3B82F6", (0.15, 0.39, 0.92)),
}

_XML_INVALID_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x84\x86-\x9f]")


def _tone_for_value(value: Any) -> str:
    """Classify a status, HTTP code, severity, or category label into a semantic tone."""
    txt = str(value or "").strip().lower()
    if not txt or txt in ("-", "none", "not_tested", "disabled"):
        return "muted"
    if txt.isdigit():
        code = int(txt)
        if 200 <= code < 300:
            return "good"
        if 300 <= code < 400:
            return "info"
        if code in (401, 403, 429):
            return "warn"
        if code >= 500:
            return "danger"
        return "muted"
    if any(k in txt for k in ("high", "critical", "rejected", "tls_error", "quota", "invalid", "manually_verified", "expired", "dangling", "missing registrar", "+all", "secret", "takeover", "cve", "private key")):
        return "danger"
    if any(k in txt for k in ("medium", "potential", "timeout", "rate limit", "unresolved", "403", "warning", "unavailable", "missing", "unsigned", "weak", "unprivileged", "skipped", "sensitive", "whois", "dns / mx", "email auth", "tls", "http security", "well-known", "protected / error")):
        return "warn"
    if "open port" in txt:
        return "info"
    if any(k in txt for k in ("valid", "resolved", "good", "working", "tested", "available", "completed", "open", "signed")):
        return "good"
    if any(k in txt for k in ("wildcard", "company", "cloud", "bucket", "workspace", "dir-scan", "leaked", "external dev", "robots")):
        return "purple"
    if any(k in txt for k in ("low", "info", "javascript", "in_scope", "open port", "high-value", "js asset", "favicon")):
        return "info"
    return "muted"


def _cli_color_for_tone(tone: str) -> str:
    if tone == "good":
        return COLORS.Fore.GREEN
    if tone == "warn":
        return COLORS.Fore.YELLOW
    if tone == "danger":
        return COLORS.Fore.RED
    if tone == "info":
        return COLORS.Fore.CYAN
    if tone == "purple":
        return COLORS.Fore.MAGENTA
    return COLORS.Fore.WHITE


def _trunc(text: Any, limit: int = 80) -> str:
    s = _XML_INVALID_RE.sub("", str(text if text is not None else ""))
    if len(s) <= limit:
        return s
    return s[: max(1, limit - 3)] + "..."


_PRIORITY_RANK: Dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}

_HIGH_RISK_PORTS = {
    21, 22, 23, 445, 1433, 1521, 2375, 2376, 3306, 3389,
    5432, 5900, 5985, 5986, 6379, 9200, 27017,
}
_MED_RISK_PORTS = {3000, 5000, 8000, 8080, 8443, 8888, 9000, 9090, 9443}
_INTERESTING_JS_RE = re.compile(r"(?:\.map(?:$|\?)|(?:config|env|auth|admin|api|swagger|graphql|secret|token|internal|staging|debug))", re.I)


def _highlight_severity_counts(highlights: Sequence[Dict[str, Any]]) -> Dict[str, int]:
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for h in highlights:
        p = str(h.get("priority") or "Info")
        if p in counts:
            counts[p] += 1
        else:
            counts["Info"] += 1
    return counts


def _norm_priority(raw: Any, default: str = "Info") -> str:
    txt = str(raw or "").strip().lower()
    if any(k in txt for k in ("critical", "manually_verified")):
        return "Critical"
    if "high" in txt:
        return "High"
    if "med" in txt or txt == "potential":
        return "Medium"
    if "low" in txt:
        return "Low"
    if "info" in txt:
        return default
    return default


def build_juicy_highlights(report_data: Dict[str, Any]) -> List[Dict[str, str]]:
    """
    Build a prioritized list of 'Potentially Vulnerable or Interesting' findings
    from all report segments (strictly masked values only — never raw secrets).
    """
    ctx = _unpack_report(report_data)
    items: List[Dict[str, str]] = []
    seen: set[Tuple[str, str, str]] = set()

    def _add(priority: str, category: str, target: Any, finding: Any, section: str) -> None:
        t_s = _XML_INVALID_RE.sub("", str(target or "-")).strip() or "-"
        f_s = _XML_INVALID_RE.sub("", str(finding or "-")).strip() or "-"
        key = (category, t_s.lower(), f_s[:100].lower())
        if key in seen:
            return
        seen.add(key)
        items.append({
            "priority": priority,
            "category": category,
            "target": t_s,
            "finding": f_s,
            "section": section,
        })

    # 1. Subdomain takeover indicators
    for t in ctx["takeover"]:
        prio = _norm_priority(t.get("confidence"), default="Medium")
        cname = t.get("cname_target") or ""
        provider = t.get("provider") or "unknown provider"
        reason = t.get("reason") or "Dangling CNAME / provider indicator"
        extra = f" -> {cname}" if cname else ""
        http_s = f" (HTTP {t['http_status']})" if t.get("http_status") is not None else ""
        ev_s = f" | Evidence: {_trunc(t['http_evidence'], 70)}" if t.get("http_evidence") else ""
        rem_s = f" | Fix: {_trunc(t['remediation'], 60)}" if t.get("remediation") else ""
        _add(prio, "Subdomain Takeover", t.get("subdomain", ""), f"[{provider}{extra}]{http_s} {reason}{ev_s}{rem_s}", "Seg 3 · Takeover")

    # 2. JS / Multi-file secrets (masked only)
    for j in ctx["js_secrets"]:
        prio = _norm_priority(j.get("severity"), default="High")
        masked = j.get("masked_value") or "***"
        line = j.get("line_number")
        ftype = j.get("file_type") or "js"
        loc = f"{j.get('url', '')}:{line}" if line else str(j.get("url", ""))
        snip = f" | {_trunc(j['context_snippet'], 60)}" if j.get("context_snippet") else ""
        _add(prio, "Exposed Secret / Key", loc, f"[{ftype}] {j.get('secret_type', 'Secret')} ({masked}){snip}", "Seg 5 · Secrets")

    # 3. GitHub repo secrets (masked only)
    recon = ctx["recon"]
    gh = recon.get("github_recon") or {}
    for sf in gh.get("secret_findings") or []:
        prio = "Critical" if sf.get("verified") else "High"
        masked = sf.get("masked_value") or "***"
        repo = sf.get("repository") or ""
        fpath = sf.get("file") or ""
        tgt = f"{repo}/{fpath}" if fpath else repo
        _add(prio, "GitHub Secret", tgt, f"{sf.get('tool', 'gh')} {sf.get('secret_type', 'Secret')} ({masked})", "Seg 7 · GitHub")

    # 4. PathPlunderer dir-scan masked secrets
    dir_scan = ctx["dir_scan"]
    for ds_sec in dir_scan.get("secrets_masked") or []:
        _add("High", "Dir-Scan Secret", ds_sec.get("url", ""), f"{ds_sec.get('type', 'Secret')} ({ds_sec.get('masked_value') or '***'})", "Seg 10 · Dir Scan")

    # 5. Passive CVEs from Reverse IP / Shodan / Censys
    for rev in recon.get("reverse_ip") or []:
        cves = rev.get("cves") or []
        if cves:
            _add("High", "Passive CVE", rev.get("ip", ""), f"Known CVEs: {', '.join(cves[:6])}", "Seg 8 · Reverse IP")
    for cs in recon.get("shodan_censys_services") or []:
        cves = cs.get("cves") or []
        if cves:
            _add("High", "Passive CVE", cs.get("ip", ""), f"{cs.get('provider', 'Shodan/Censys')} CVEs: {', '.join(cves[:6])}", "Seg 8 · Services")

    # 6. Active Nmap open ports (prioritized by service risk)
    low_port_added = 0
    for sc in (recon.get("port_scan") or {}).get("scans") or []:
        ip = sc.get("ip", "")
        for op in sc.get("open_ports") or []:
            if op.get("state") != "open":
                continue
            port_num = int(op.get("port") or 0)
            proto = op.get("protocol", "tcp")
            svc = op.get("service") or "unknown"
            ver = f" {op.get('version')}" if op.get("version") else ""
            if port_num in _HIGH_RISK_PORTS:
                prio = "High"
            elif port_num in _MED_RISK_PORTS:
                prio = "Medium"
            else:
                if low_port_added >= 30:
                    continue
                low_port_added += 1
                prio = "Low"
            _add(prio, "Open Port (Nmap)", f"{ip}:{port_num}/{proto}", f"open {svc}{ver}".strip(), "Seg 8 · Nmap")

    # 7. Context-aware sensitive URLs
    for s in ctx["sens_findings"]:
        prio = _norm_priority(s.get("confidence"), default="Low")
        http_s = f" [HTTP {s['http_status']}]" if s.get("http_status") is not None else ""
        score = s.get("score")
        score_s = f" (score {score})" if score is not None else ""
        _add(prio, "Sensitive URL", s.get("url", ""), f"{s.get('category', '')}{score_s}{http_s}: {s.get('reason', '')}", "Seg 4 · Sensitive")

    # 8. WHOIS & DNS/MX risks
    for v in (recon.get("whois") or {}).get("vulnerabilities") or []:
        _add(_norm_priority(v.get("severity"), "Medium"), "WHOIS Risk", ctx["target"], f"{v.get('check', '')}: {v.get('detail', '')}", "Seg 7 · WHOIS")
    for v in (recon.get("dns_mx_audit") or {}).get("vulnerabilities") or []:
        _add(_norm_priority(v.get("severity"), "Medium"), "DNS / MX Risk", ctx["target"], f"{v.get('check', '')}: {v.get('detail', '')}", "Seg 7 · DNS/MX")

    # 9. Extended passive red-team issues & buckets
    ext = recon.get("extended_passive") or {}
    for issue in (ext.get("tls_audit") or {}).get("issues") or []:
        _add(_norm_priority(issue.get("severity"), "Medium"), "TLS / SSL Issue", issue.get("host") or ctx["target"], f"{issue.get('check', '')}: {issue.get('detail', '')}", "Seg 9 · TLS")
    for issue in (ext.get("http_security") or {}).get("issues") or []:
        _add(_norm_priority(issue.get("severity"), "Medium"), "HTTP Security", issue.get("host") or ctx["target"], f"{issue.get('check', '')}: {issue.get('detail', '')}", "Seg 9 · HTTP Sec")
    for issue in (ext.get("email_auth_extended") or {}).get("issues") or []:
        _add(_norm_priority(issue.get("severity"), "Medium"), "Email Auth Risk", ctx["target"], f"{issue.get('check', '')}: {issue.get('detail', '')}", "Seg 9 · Email Auth")
    for issue in (ext.get("well_known") or {}).get("issues") or []:
        _add(_norm_priority(issue.get("severity"), "Medium"), "Well-Known Policy", ctx["target"], f"{issue.get('check', '')}: {issue.get('detail', '')}", "Seg 9 · Well-Known")
    for b in ((ext.get("cloud_references") or {}).get("cloud_buckets") or [])[:50]:
        _add("Medium", "Cloud Bucket Ref", b.get("reference", ""), f"{b.get('provider', 'Cloud')} ref found in {b.get('source', '-')}", "Seg 9 · Cloud")
    for w in ((ext.get("cloud_references") or {}).get("external_workspace_links") or [])[:30]:
        _add("Medium", "Workspace Link", w.get("url", ""), f"{w.get('service', 'Workspace')} link found in {w.get('source', '-')}", "Seg 9 · Cloud")
    for dev in (ext.get("external_dev_footprint") or [])[:30]:
        _add("Info", "External Dev Asset", dev.get("url") or dev.get("name", ""), f"[{dev.get('platform', 'dev')}] {dev.get('name', '')} {dev.get('detail', '')}".strip(), "Seg 9 · Dev Footprint")
    wk = ext.get("well_known") or {}
    for rp in (wk.get("sensitive_robots_paths") or [])[:30]:
        _add("Low", "Robots Disallow", rp, "Disallowed path listed in robots.txt", "Seg 9 · Well-Known")
    if wk.get("shodan_favicon_query"):
        _add("Info", "Favicon Hash Pivot", f"{ctx['target']}/favicon.ico", wk["shodan_favicon_query"], "Seg 9 · Well-Known")

    # 10. Notable leaked file paths, dir-scan hits, protected/error hosts & interesting JS
    for p in ctx["file_paths"][:50]:
        _add("Medium", "Leaked File Path", p.get("source_url", ""), f"{p.get('category', 'path')}: {p.get('file_path', '')}", "Seg 5 · File Paths")
    ds_hit_count = 0
    for f in dir_scan.get("findings") or []:
        st = int(f.get("status") or 0)
        if st in (200, 401, 403) or f.get("note"):
            if ds_hit_count >= 50:
                break
            ds_hit_count += 1
            note_s = f" ({f.get('note')})" if f.get("note") else ""
            sz_s = f" size={f.get('size')}" if f.get("size") else ""
            ct_s = f" [{f.get('content_type')}]" if f.get("content_type") else ""
            _add("Medium" if st in (200, 401) else "Low", "Dir-Scan Hit", f.get("url", ""), f"{f.get('tool', 'dir-scan')} HTTP {st}{sz_s}{ct_s}{note_s}", "Seg 10 · Dir Scan")

    err_host_added = 0
    for row in list(ctx["domain_hosts"]) + list(ctx["alive_rows"]):
        code = row.get("http_status")
        if code is None:
            continue
        code_i = int(code)
        if code_i in (401, 403) or code_i >= 500:
            if err_host_added >= 40:
                break
            tgt = row.get("url") or row.get("host") or ""
            if tgt:
                err_host_added += 1
                prio = "Medium" if (code_i == 401 or code_i >= 500) else "Low"
                lbl = "Unauthorized (401)" if code_i == 401 else ("Forbidden (403)" if code_i == 403 else f"Server Error ({code_i})")
                _add(prio, "Protected / Error Host", tgt, f"HTTP {code_i} - {lbl} (worth manual review)", "Seg 2/6 · HTTP Probe")

    js_added = 0
    for jr in ctx["js_rows"]:
        ju = str(jr.get("url") or "")
        if ju and _INTERESTING_JS_RE.search(ju):
            if js_added >= 30:
                break
            js_added += 1
            st_s = f" [HTTP {jr['http_status']}]" if jr.get("http_status") is not None else ""
            _add("Low", "Interesting JS Asset", ju, f"High-signal JS/source-map asset{st_s}", "Seg 6 · JS Assets")

    # 11. High-value subdomain naming patterns
    for h in ((ext.get("osint_pivots") or {}).get("high_value_subdomains") or [])[:50]:
        _add("Info", "High-Value Host", h.get("subdomain", ""), f"Keywords: {h.get('keywords', '')}", "Seg 9 · OSINT")

    items.sort(key=lambda it: (_PRIORITY_RANK.get(it["priority"].lower(), 9), it["category"], it["target"].lower()))
    return items


def _unpack_report(report_data: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize report payload access across ValidationCategory lowercase and legacy keys."""
    summary = report_data.get("summary") or {}
    subdomains = report_data.get("subdomains") or {}
    endpoints = report_data.get("endpoints") or {}
    return {
        "target": str(report_data.get("target") or ""),
        "company": str(report_data.get("company") or ""),
        "mode": str(report_data.get("mode") or ""),
        "generated_at": str(report_data.get("generated_at") or ""),
        "summary": summary,
        "resolved": subdomains.get(ValidationCategory.VALID_RESOLVED) or subdomains.get("VALID_RESOLVED") or [],
        "unresolved": subdomains.get(ValidationCategory.VALID_UNRESOLVED) or subdomains.get("VALID_UNRESOLVED") or [],
        "wildcards": subdomains.get(ValidationCategory.POTENTIAL_WILDCARD) or subdomains.get("POTENTIAL_WILDCARD") or [],
        "rejected": subdomains.get(ValidationCategory.REJECTED) or subdomains.get("REJECTED") or [],
        "company_domains": report_data.get("company_domains") or [],
        "domain_hosts": report_data.get("domain_hosts") or [],
        "takeover": report_data.get("takeover_findings") or [],
        "preflight": report_data.get("preflight") or [],
        "tool_inventory": report_data.get("tool_inventory") or {},
        "sens_findings": endpoints.get("sensitive_findings") or [],
        "js_secrets": endpoints.get("js_secrets") or [],
        "file_paths": endpoints.get("file_paths") or [],
        "recon": report_data.get("recon") or {},
        "alive_rows": endpoints.get("alive_detailed") or [],
        "js_rows": endpoints.get("javascript_urls") or [],
        "company_eps": endpoints.get("company_candidates") or [],
        "excluded_eps": endpoints.get("excluded") or [],
        "detailed_eps": endpoints.get("detailed") or [],
        "in_scope_eps": endpoints.get("in_scope") or [],
        "ep_stats": summary.get("endpoint_stats") or {},
        "src_counts": report_data.get("source_counts") or {},
        "tool_counts": endpoints.get("tool_counts") or {},
        "src_errors": endpoints.get("source_errors") or {},
        "dir_scan": report_data.get("dir_scan") or {},
    }


def _extract_recon_rows(recon: Dict[str, Any]) -> Dict[str, Any]:
    """Build normalized rows from report['recon'] shared across CLI, HTML, DOCX, and PDF."""
    whois = recon.get("whois") or {}
    whois_meta = [
        ("Domain", whois.get("domain") or "-"),
        ("Source", whois.get("source") or "-"),
        ("Registrar", whois.get("registrar") or "-"),
        ("Registrant Org / Country", f"{whois.get('registrant_org') or '-'} / {whois.get('registrant_country') or '-'}"),
        ("Creation Date", whois.get("creation_date") or "-"),
        ("Updated Date", whois.get("updated_date") or "-"),
        ("Expiration Date", f"{whois.get('expiration_date') or '-'} ({whois.get('days_until_expiry')}d left)" if whois.get("days_until_expiry") is not None else (whois.get("expiration_date") or "-")),
        ("DNSSEC", whois.get("dnssec") or "-"),
        ("Statuses", ", ".join(whois.get("statuses") or []) or "-"),
        ("Name Servers", ", ".join(whois.get("name_servers") or []) or "-"),
    ] if whois else []
    whois_vulns = [
        (v.get("severity", ""), v.get("check", ""), v.get("detail", ""))
        for v in (whois.get("vulnerabilities") or [])
    ]

    dns_audit = recon.get("dns_mx_audit") or {}
    dns_recs = dns_audit.get("records") or {}
    dns_rows = [
        (rtype, ", ".join(vals) if vals else "-")
        for rtype, vals in dns_recs.items()
    ]
    mx_rows = [
        (m.get("preference", ""), m.get("exchange", ""), ", ".join(m.get("ips") or []) or "UNRESOLVED")
        for m in (dns_audit.get("mx_details") or [])
    ]
    dns_vulns = [
        (v.get("severity", ""), v.get("check", ""), v.get("detail", ""))
        for v in (dns_audit.get("vulnerabilities") or [])
    ]

    rev_rows = [
        (
            r.get("ip", ""),
            r.get("ptr") or "-",
            ", ".join(r.get("known_hosts") or []) or "-",
            ", ".join(r.get("in_scope_domains") or []) or "-",
            f"{r.get('external_count', 0)}: {', '.join((r.get('external_cohosted') or [])[:5])}" if r.get("external_count") else "0",
            ", ".join(str(p) for p in (r.get("open_ports_passive") or [])) or "-",
            ", ".join(r.get("cves") or []) or "-",
            ", ".join(r.get("sources") or []) or "-",
        )
        for r in (recon.get("reverse_ip") or [])
    ]

    cloud_rows = [
        (
            c.get("provider", ""),
            c.get("ip", ""),
            ", ".join(c.get("hosts") or []) or "-",
            ", ".join(str(p) for p in (c.get("ports") or [])) or "-",
            ", ".join(c.get("cves") or []) or "-",
            c.get("banner_info") or "-",
        )
        for c in (recon.get("shodan_censys_services") or [])
    ]

    email_rows = [
        (e.get("email", ""), ", ".join(e.get("sources") or []), e.get("context") or "-")
        for e in (recon.get("emails") or [])
    ]

    gh = recon.get("github_recon") or {}
    gh_repos = [
        (
            rp.get("full_name", ""),
            rp.get("language") or "-",
            rp.get("stars", 0),
            rp.get("discovery_source") or "-",
            rp.get("html_url") or "",
        )
        for rp in (gh.get("repositories") or [])
    ]
    gh_secrets = [
        (
            sf.get("tool", ""),
            sf.get("repository", ""),
            sf.get("secret_type", ""),
            "verified" if sf.get("verified") else "candidate",
            sf.get("masked_value", ""),
            sf.get("file") or "-",
            sf.get("url") or "",
        )
        for sf in (gh.get("secret_findings") or [])
    ]

    mgmt_rows = [
        (m.get("name", ""), m.get("title", ""), m.get("organization", ""), m.get("source_url", ""))
        for m in (recon.get("senior_management") or [])
    ]

    pscan = recon.get("port_scan") or {}
    port_rows = []
    for s in pscan.get("scans") or []:
        ip = s.get("ip", "")
        hosts_s = ", ".join((s.get("hosts") or [])[:3]) or ip
        scan_t = s.get("scan_type", "-sS")
        if s.get("open_ports"):
            for op in s["open_ports"]:
                port_rows.append((
                    ip,
                    hosts_s,
                    scan_t,
                    f"{op.get('port')}/{op.get('protocol', 'tcp')}",
                    op.get("state", "open"),
                    op.get("service") or "-",
                    op.get("version") or "-",
                    op.get("scripts") or "-",
                ))
        elif s.get("error"):
            port_rows.append((ip, hosts_s, scan_t, "-", "error", "-", s.get("error", ""), "-"))

    return {
        "whois_meta": whois_meta,
        "whois_vulns": whois_vulns,
        "dns_rows": dns_rows,
        "mx_rows": mx_rows,
        "dns_vulns": dns_vulns,
        "rev_rows": rev_rows,
        "cloud_rows": cloud_rows,
        "email_rows": email_rows,
        "gh_repos": gh_repos,
        "gh_secrets": gh_secrets,
        "gh_tools": gh.get("tools_used") or [],
        "gh_orgs": [o.get("login", "") for o in (gh.get("organizations") or []) if o.get("login")],
        "mgmt_rows": mgmt_rows,
        "port_status": pscan.get("status") or "skipped",
        "port_detail": pscan.get("detail") or "",
        "port_rows": port_rows,
        **_extract_extended_passive_rows(recon.get("extended_passive") or {}),
    }


def _extract_extended_passive_rows(ext: Dict[str, Any]) -> Dict[str, Any]:
    """Flatten extended_passive red-team checks into display-ready rows."""
    tls = ext.get("tls_audit") or {}
    tls_rows = [
        (
            c.get("host", ""),
            c.get("tls_version") or "-",
            "valid" if c.get("verified") else "untrusted",
            c.get("issuer") or "-",
            c.get("not_after") or "-",
            f"{c.get('days_until_expiry')}d" if c.get("days_until_expiry") is not None else "-",
            ", ".join((c.get("sans") or [])[:4]) or "-",
        )
        for c in (tls.get("certificates") or [])
    ]
    tls_issues = [
        (i.get("severity", ""), i.get("host", ""), i.get("check", ""), i.get("detail", ""))
        for i in (tls.get("issues") or [])
    ]

    hsec = ext.get("http_security") or {}
    http_hosts = [
        (
            h.get("host", ""),
            h.get("http_status") if h.get("http_status") is not None else "-",
            ", ".join(h.get("wafs") or []) or "-",
            ", ".join(h.get("technologies") or []) or "-",
            ", ".join(h.get("missing_headers") or []) or "none",
        )
        for h in (hsec.get("hosts") or [])
    ]
    http_issues = [
        (i.get("severity", ""), i.get("host", ""), i.get("check", ""), i.get("detail", ""))
        for i in (hsec.get("issues") or [])
    ]

    em_ext = ext.get("email_auth_extended") or {}
    email_ext_meta = [
        ("MTA-STS", "present" if em_ext.get("mta_sts_present") else "missing"),
        ("TLS-RPT", "present" if em_ext.get("tls_rpt_present") else "missing"),
        ("BIMI", "present" if em_ext.get("bimi_present") else "missing"),
        ("DKIM Selectors", ", ".join(s.get("selector", "") for s in (em_ext.get("dkim_selectors") or [])) or "none matched"),
        ("SPF DNS Lookups", str(em_ext.get("spf_lookup_count", 0))),
    ] if em_ext else []
    email_ext_issues = [
        (i.get("severity", ""), i.get("check", ""), i.get("detail", ""))
        for i in (em_ext.get("issues") or [])
    ]

    saas_obj = ext.get("saas_idp") or {}
    saas_rows = [(s.get("service", ""), s.get("evidence", "")) for s in (saas_obj.get("saas_services") or [])]
    srv_rows = [(s.get("record", ""), s.get("target", "")) for s in (saas_obj.get("srv_records") or [])]
    idp = saas_obj.get("idp") or {}
    idp_rows = []
    if idp.get("azure_tenant_id"):
        idp_rows.append(("Azure AD / Entra Tenant ID", idp["azure_tenant_id"]))
    if idp.get("oidc_issuer"):
        idp_rows.append(("OIDC Issuer", idp["oidc_issuer"]))
    if idp.get("federation_endpoint"):
        idp_rows.append(("Federation Endpoint", idp["federation_endpoint"]))

    asn_rows = [
        (a.get("ip", ""), a.get("asn", "-"), a.get("org", "-"), a.get("prefix", "-"), a.get("country", "-"), ", ".join((a.get("hosts") or [])[:3]))
        for a in (ext.get("asn_netblocks") or [])
    ]

    crefs = ext.get("cloud_references") or {}
    bucket_rows = [(b.get("provider", ""), b.get("reference", ""), b.get("source", "")) for b in (crefs.get("cloud_buckets") or [])]
    ws_rows = [(w.get("service", ""), w.get("url", ""), w.get("source", "")) for w in (crefs.get("external_workspace_links") or [])]

    dev_rows = [(d.get("platform", ""), d.get("name", ""), d.get("url", ""), d.get("detail", "")) for d in (ext.get("external_dev_footprint") or [])]

    wk = ext.get("well_known") or {}
    wk_files = [(f.get("file", ""), f.get("status", ""), f.get("detail", "")) for f in (wk.get("files") or [])]
    if wk.get("shodan_favicon_query"):
        wk_files.append(("/favicon.ico", "hashed", wk["shodan_favicon_query"]))
    for ma in wk.get("mobile_apps") or []:
        wk_files.append(("Mobile App Link", "discovered", ma))
    for rp in wk.get("sensitive_robots_paths") or []:
        wk_files.append(("robots.txt Disallow", "interesting", rp))
    wk_issues = [(i.get("severity", ""), i.get("check", ""), i.get("detail", "")) for i in (wk.get("issues") or [])]

    piv = ext.get("osint_pivots") or {}
    social_rows = [(s.get("platform", ""), s.get("url", ""), s.get("found_on", "")) for s in (piv.get("social_profiles") or [])]
    hv_subs = [(h.get("subdomain", ""), h.get("keywords", "")) for h in (piv.get("high_value_subdomains") or [])]
    dork_rows = [(d.get("engine", ""), d.get("query", "")) for d in (piv.get("osint_dorks") or [])]

    return {
        "has_extended_passive": bool(ext),
        "tls_rows": tls_rows,
        "tls_issues": tls_issues,
        "http_hosts": http_hosts,
        "http_issues": http_issues,
        "email_ext_meta": email_ext_meta,
        "email_ext_issues": email_ext_issues,
        "saas_rows": saas_rows,
        "srv_rows": srv_rows,
        "idp_rows": idp_rows,
        "asn_rows": asn_rows,
        "bucket_rows": bucket_rows,
        "ws_rows": ws_rows,
        "dev_rows": dev_rows,
        "wk_files": wk_files,
        "wk_issues": wk_issues,
        "social_rows": social_rows,
        "hv_subs": hv_subs,
        "dork_rows": dork_rows,
    }


# ── Segmented Colourful CLI Reporter ──────────────────────────────────────────

def _print_cli_section(title: str, subtitle: str = "") -> None:
    c_hdr = COLORS.Style.BRIGHT + COLORS.Fore.CYAN
    c_sub = COLORS.Fore.WHITE
    c_rst = COLORS.Style.RESET_ALL
    bar = "=" * max(24, min(78, len(title) + 12))
    safe_print(f"\n{c_hdr}{bar}{c_rst}")
    safe_print(f"{c_hdr}  {title}{c_rst}" + (f" {c_sub}({subtitle}){c_rst}" if subtitle else ""))
    safe_print(f"{c_hdr}{bar}{c_rst}")


def _print_cli_table(
    headers: Sequence[str],
    rows: Sequence[Sequence[Any]],
    *,
    col_widths: Sequence[int],
    tone_cols: Sequence[int] = (),
    empty_msg: str = "  (none)",
) -> None:
    if not rows:
        safe_print(COLORS.Fore.YELLOW + empty_msg)
        return
    c_th = COLORS.Style.BRIGHT + COLORS.Fore.BLUE
    c_rst = COLORS.Style.RESET_ALL
    hdr_cells = [f"{str(h):<{w}}" for h, w in zip(headers, col_widths)]
    sep_cells = ["-" * w for w in col_widths]
    safe_print("  " + c_th + " | ".join(hdr_cells) + c_rst)
    safe_print("  " + "-+-".join(sep_cells))
    for row in rows:
        rendered: List[str] = []
        for idx, (val, w) in enumerate(zip(row, col_widths)):
            cell_txt = _trunc(val, w)
            padded = f"{cell_txt:<{w}}"
            if idx in tone_cols:
                clr = _cli_color_for_tone(_tone_for_value(val))
                rendered.append(f"{clr}{padded}{c_rst}")
            else:
                rendered.append(padded)
        safe_print("  " + " | ".join(rendered))


def print_segmented_cli_report(
    report_data: Dict[str, Any],
    *,
    quiet: bool = False,
    verbose: bool = False,
    saved_paths: Optional[Dict[str, Path]] = None,
) -> None:
    """Print complete, properly segmented, colorful scan results directly to CLI."""
    if quiet:
        return

    ctx = _unpack_report(report_data)
    summary = ctx["summary"]
    resolved = ctx["resolved"]
    unresolved = ctx["unresolved"]
    wildcards = ctx["wildcards"]
    rejected = ctx["rejected"]
    company_domains = ctx["company_domains"]
    domain_hosts = ctx["domain_hosts"]
    takeover = ctx["takeover"]
    preflight = ctx["preflight"]
    tool_inv = ctx["tool_inventory"]
    avail_tools = tool_inv.get("available") or []
    missing_tools = tool_inv.get("missing") or []
    sens_findings = ctx["sens_findings"]
    js_secrets = ctx["js_secrets"]
    file_paths = ctx["file_paths"]
    recon = ctx["recon"]
    r_ctx = _extract_recon_rows(recon)
    alive_rows = ctx["alive_rows"]
    js_rows = ctx["js_rows"]
    company_eps = ctx["company_eps"]
    excluded_eps = ctx["excluded_eps"]
    in_scope_eps = ctx["in_scope_eps"]
    ep_stats = ctx["ep_stats"]
    src_counts = ctx["src_counts"]
    tool_counts = ctx["tool_counts"]
    src_errors = ctx["src_errors"]
    dir_scan = ctx["dir_scan"]
    ds_findings = dir_scan.get("findings") or []
    ds_secrets = dir_scan.get("secrets_masked") or []
    ds_errors = dir_scan.get("errors") or []
    highlights = report_data.get("potentially_vulnerable_or_interesting")
    if highlights is None:
        highlights = build_juicy_highlights(report_data)

    _print_cli_section(
        f"SCAN REPORT SUMMARY :: {report_data.get('target', '')}",
        f"mode={report_data.get('mode', '')}",
    )
    kv_rows = [
        ("Potentially Vulnerable / Interesting", len(highlights)),
        ("Valid & DNS-Resolved Subdomains", summary.get("valid_resolved", 0)),
        ("Unresolved Valid Subdomains", summary.get("valid_unresolved", 0)),
        ("Potential Wildcard Subdomains", summary.get("potential_wildcard", 0)),
        ("Rejected / Invalid Candidates", summary.get("rejected_candidates", 0)),
        ("Company-Associated Domains", len(company_domains)),
        ("Probed Hosts", len(domain_hosts)),
        ("Subdomain Takeover Indicators", len(takeover)),
        ("Sensitive URL Findings", len(sens_findings)),
        ("JS / File Secrets Found", len(js_secrets)),
        ("Leaked File Paths Found", len(file_paths)),
        ("Surface-Web Emails", len(r_ctx["email_rows"])),
        ("GitHub Repos / Secrets", f"{len(r_ctx['gh_repos'])} / {len(r_ctx['gh_secrets'])}"),
        ("Senior Management Info", len(r_ctx["mgmt_rows"])),
        ("Open Ports (Nmap)", sum(1 for r in r_ctx["port_rows"] if r[4] == "open")),
        ("Available External Tools", len(avail_tools)),
        ("Missing External Tools", len(missing_tools)),
        ("In-Scope Endpoints", summary.get("in_scope_endpoints", 0)),
        ("Company-Candidate Endpoints", len(company_eps)),
        ("Out-of-Scope Excluded URLs", len(excluded_eps)),
    ]
    if dir_scan.get("enabled") or ds_findings:
        kv_rows.append(("Directory Scan Findings", len(ds_findings)))
    _print_cli_table(["Metric", "Count"], kv_rows, col_widths=(36, 12), empty_msg="")

    max_hl = len(highlights) if verbose else min(len(highlights), 60)
    sev_c = _highlight_severity_counts(highlights)
    _print_cli_section(
        "POTENTIALLY VULNERABLE OR INTERESTING (TOP FINDINGS)",
        f"showing {max_hl} of {len(highlights)}",
    )
    safe_print(
        f"  {COLORS.Style.BRIGHT}{COLORS.Fore.RED}Critical: {sev_c['Critical']}{COLORS.Style.RESET_ALL}  |  "
        f"{COLORS.Fore.RED}High: {sev_c['High']}{COLORS.Style.RESET_ALL}  |  "
        f"{COLORS.Fore.YELLOW}Medium: {sev_c['Medium']}{COLORS.Style.RESET_ALL}  |  "
        f"{COLORS.Fore.CYAN}Low: {sev_c['Low']}{COLORS.Style.RESET_ALL}  |  "
        f"{COLORS.Fore.MAGENTA}Info: {sev_c['Info']}{COLORS.Style.RESET_ALL}"
    )
    _print_cli_table(
        ["Priority", "Category", "Asset / Target", "Finding / Reason", "Section"],
        [
            (h.get("priority", ""), h.get("category", ""), h.get("target", ""), h.get("finding", ""), h.get("section", ""))
            for h in highlights[:max_hl]
        ],
        col_widths=(10, 22, 30, 38, 18),
        tone_cols=(0, 1),
        empty_msg="  No high-signal vulnerable or interesting findings flagged.",
    )
    if len(highlights) > max_hl:
        safe_print(COLORS.Fore.YELLOW + f"  ... {len(highlights) - max_hl} more priority finding(s) in report.html / report.json (use -v to display all in CLI).")

    if preflight or src_errors or avail_tools or missing_tools:
        _print_cli_section("PREFLIGHT, TOOL INVENTORY & DIAGNOSTICS")
        if avail_tools or missing_tools:
            tool_rows = [(t, "Available") for t in avail_tools] + [(t, "Missing") for t in missing_tools]
            _print_cli_table(["External Tool", "Status"], tool_rows, col_widths=(26, 16), tone_cols=(1,))
        if preflight:
            pf_rows = [
                (p.get("service", ""), p.get("masked_key") or "--", p.get("status", ""), p.get("detail", ""))
                for p in preflight
                if p.get("status") != "Missing"
            ]
            if pf_rows:
                _print_cli_table(
                    ["Service", "Masked Key", "Status", "Detail"],
                    pf_rows,
                    col_widths=(22, 16, 22, 42),
                    tone_cols=(2,),
                )
        if src_errors:
            err_rows = [(src, msg) for src, msg in sorted(src_errors.items())]
            _print_cli_table(["Source", "Warning / Error"], err_rows, col_widths=(20, 82), tone_cols=(0,))

    _print_cli_section("DOMAINS & SUBDOMAINS (SEGMENTED)")

    safe_print(COLORS.Style.BRIGHT + COLORS.Fore.GREEN + f"\n  [3A] Valid & DNS-Resolved ({len(resolved)})")
    _print_cli_table(
        ["Domain", "Scope", "HTTP", "Conf.", "IPs", "Sources"],
        [
            (
                r.get("domain", ""),
                r.get("scope", ""),
                r.get("http_status") if r.get("http_status") is not None else "-",
                r.get("confidence", ""),
                ",".join(r.get("resolved_ips") or []) or "-",
                ",".join(r.get("sources") or []),
            )
            for r in resolved
        ],
        col_widths=(32, 16, 6, 8, 20, 26),
        tone_cols=(2, 3),
        empty_msg="    No resolved subdomains in this category.",
    )

    safe_print(COLORS.Style.BRIGHT + COLORS.Fore.CYAN + f"\n  [3B] Live Host HTTP Probe Results ({len(domain_hosts)})")
    _print_cli_table(
        ["Host", "Status", "Probe Detail"],
        [
            (d.get("host", ""), d.get("status_label", ""), d.get("probe_status", ""))
            for d in domain_hosts
        ],
        col_widths=(42, 18, 28),
        tone_cols=(1, 2),
        empty_msg="    No host probe results recorded.",
    )

    if company_domains:
        safe_print(COLORS.Style.BRIGHT + COLORS.Fore.MAGENTA + f"\n  [3C] Company-Associated Domains ({len(company_domains)})")
        _print_cli_table(
            ["Domain", "DNS", "HTTP", "IPs", "Sources"],
            [
                (
                    r.get("domain", ""),
                    r.get("dns_status", ""),
                    r.get("http_status") if r.get("http_status") is not None else "-",
                    ",".join(r.get("resolved_ips") or []) or "-",
                    ",".join(r.get("sources") or []),
                )
                for r in company_domains
            ],
            col_widths=(32, 14, 6, 20, 30),
            tone_cols=(1, 2),
        )

    safe_print(COLORS.Style.BRIGHT + COLORS.Fore.YELLOW + f"\n  [3D] Syntactically Valid — Unresolved ({len(unresolved)})")
    _print_cli_table(
        ["Domain", "DNS Status", "Sources"],
        [(r.get("domain", ""), r.get("dns_status", ""), ",".join(r.get("sources") or [])) for r in unresolved],
        col_widths=(42, 16, 44),
        tone_cols=(1,),
        empty_msg="    No unresolved candidates.",
    )

    safe_print(COLORS.Style.BRIGHT + COLORS.Fore.MAGENTA + f"\n  [3E] Potential Wildcard Subdomains ({len(wildcards)})")
    _print_cli_table(
        ["Domain", "Wildcard Reason", "IPs", "Sources"],
        [
            (
                r.get("domain", ""),
                r.get("wildcard_reason", "") or "wildcard_dns",
                ",".join(r.get("resolved_ips") or []) or "-",
                ",".join(r.get("sources") or []),
            )
            for r in wildcards
        ],
        col_widths=(32, 34, 18, 22),
        empty_msg="    No potential wildcard matches.",
    )

    safe_print(COLORS.Style.BRIGHT + COLORS.Fore.RED + f"\n  [3F] Rejected / Invalid Candidates ({len(rejected)})")
    _print_cli_table(
        ["Raw Candidate", "Source", "Rejection Reason"],
        [(r.get("raw", ""), r.get("source", ""), r.get("reason", "")) for r in rejected],
        col_widths=(36, 18, 48),
        tone_cols=(2,),
        empty_msg="    No invalid/rejected candidates.",
    )

    _print_cli_section("SUBDOMAIN TAKEOVER INDICATORS", f"count={len(takeover)}")
    _print_cli_table(
        ["Subdomain", "Confidence", "Provider", "CNAME Target", "HTTP", "Reason"],
        [
            (
                t.get("subdomain", ""),
                t.get("confidence", ""),
                t.get("provider", ""),
                t.get("cname_target", "") or "-",
                t.get("http_status") if t.get("http_status") is not None else "-",
                t.get("reason", ""),
            )
            for t in takeover
        ],
        col_widths=(26, 12, 18, 24, 6, 36),
        tone_cols=(1, 4),
        empty_msg="  No subdomain takeover indicators detected.",
    )

    _print_cli_section("SENSITIVE URL ANALYSIS", f"count={len(sens_findings)}")
    _print_cli_table(
        ["Category", "Conf.", "Score", "HTTP", "URL", "Reason"],
        [
            (
                s.get("category", ""),
                s.get("confidence", ""),
                s.get("score", ""),
                s.get("http_status") if s.get("http_status") is not None else "-",
                s.get("url", ""),
                s.get("reason", ""),
            )
            for s in sens_findings
        ],
        col_widths=(26, 10, 6, 6, 38, 30),
        tone_cols=(1, 3),
        empty_msg="  No contextual sensitive URLs flagged.",
    )

    _print_cli_section("JAVASCRIPT SECRETS & KEYS (MASKED) — ALL SCANNED FILES", f"secrets={len(js_secrets)}, file_paths={len(file_paths)}")
    _print_cli_table(
        ["Severity", "File Type", "Secret Type", "Masked Value", "Line", "File URL", "Context Snippet"],
        [
            (
                j.get("severity", ""),
                j.get("file_type", "js"),
                j.get("secret_type", ""),
                j.get("masked_value", ""),
                j.get("line_number", ""),
                j.get("url", ""),
                j.get("context_snippet", ""),
            )
            for j in js_secrets
        ],
        col_widths=(10, 9, 24, 18, 6, 32, 33),
        tone_cols=(0, 1),
        empty_msg="  No exposed API keys or secrets identified across scanned files.",
    )
    if file_paths:
        safe_print(COLORS.Style.BRIGHT + COLORS.Fore.CYAN + f"\n  [5B] Extracted Internal File Paths & References ({len(file_paths)})")
        _print_cli_table(
            ["Category", "Type", "Extracted File Path", "Line", "Source URL"],
            [
                (p.get("category", ""), p.get("file_type", ""), p.get("file_path", ""), p.get("line_number", ""), p.get("source_url", ""))
                for p in file_paths[:100]
            ],
            col_widths=(22, 7, 36, 6, 38),
            tone_cols=(0,),
        )

    if recon.get("enabled"):
        _print_cli_section("PASSIVE OSINT & ACTIVE RECON SUITE")
        if r_ctx["whois_meta"]:
            safe_print(COLORS.Style.BRIGHT + COLORS.Fore.CYAN + "\n  [7A] WHOIS Lookup Results")
            _print_cli_table(["WHOIS Field", "Value"], r_ctx["whois_meta"], col_widths=(26, 76), tone_cols=(0,))
            if r_ctx["whois_vulns"]:
                safe_print(COLORS.Style.BRIGHT + COLORS.Fore.RED + "  [7A-!] WHOIS Vulnerability & Risk Highlights")
                _print_cli_table(["Severity", "Check", "Detail"], r_ctx["whois_vulns"], col_widths=(10, 30, 62), tone_cols=(0,))
            else:
                safe_print(COLORS.Fore.GREEN + "  [+] WHOIS checks: no immediate registrar/expiration issues flagged.")

        if r_ctx["dns_rows"]:
            safe_print(COLORS.Style.BRIGHT + COLORS.Fore.CYAN + "\n  [7B] DNS & MX Record Lookup")
            _print_cli_table(["Type", "Records"], r_ctx["dns_rows"], col_widths=(10, 92), tone_cols=(0,))
            if r_ctx["mx_rows"]:
                _print_cli_table(["Pref", "Mail Exchange", "Resolved IP(s)"], r_ctx["mx_rows"], col_widths=(8, 44, 50), tone_cols=(2,))
            if r_ctx["dns_vulns"]:
                _print_cli_table(["Severity", "DNS/MX Risk", "Detail"], r_ctx["dns_vulns"], col_widths=(10, 30, 62), tone_cols=(0,))

        if r_ctx["rev_rows"] or r_ctx["cloud_rows"]:
            safe_print(COLORS.Style.BRIGHT + COLORS.Fore.CYAN + "\n  [7C] Reverse IP & Shodan / Censys Enumeration")
            if r_ctx["rev_rows"]:
                _print_cli_table(
                    ["IP", "PTR", "Known Hosts", "Co-Hosted (Ext.)", "Ports (Passive)", "CVEs"],
                    [(r[0], r[1], r[2], r[4], r[5], r[6]) for r in r_ctx["rev_rows"]],
                    col_widths=(16, 20, 22, 20, 14, 14),
                )
            if r_ctx["cloud_rows"]:
                _print_cli_table(
                    ["Provider", "IP", "Ports", "CVEs", "Details"],
                    [(c[0], c[1], c[3], c[4], c[5]) for c in r_ctx["cloud_rows"]],
                    col_widths=(18, 16, 18, 22, 28),
                    tone_cols=(0,),
                )

        safe_print(COLORS.Style.BRIGHT + COLORS.Fore.CYAN + f"\n  [7D] Surface-Web Email Addresses ({len(r_ctx['email_rows'])})")
        _print_cli_table(
            ["Email Address", "Discovered At (Source / URL)", "Context"],
            r_ctx["email_rows"],
            col_widths=(30, 44, 30),
            empty_msg="  No surface-web emails discovered.",
        )

        safe_print(COLORS.Style.BRIGHT + COLORS.Fore.CYAN + f"\n  [7E] GitHub Recon (orgs={len(r_ctx['gh_orgs'])}, repos={len(r_ctx['gh_repos'])}, secrets={len(r_ctx['gh_secrets'])})")
        if r_ctx["gh_repos"]:
            _print_cli_table(["Repository", "Lang", "Stars", "Source", "URL"], r_ctx["gh_repos"], col_widths=(26, 12, 7, 18, 39))
        _print_cli_table(
            ["Tool", "Repository", "Secret Type", "Status", "Masked Value", "File"],
            [(g[0], g[1], g[2], g[3], g[4], g[5]) for g in r_ctx["gh_secrets"]],
            col_widths=(14, 22, 22, 11, 18, 17),
            tone_cols=(2, 3),
            empty_msg="  No secrets identified across discovered GitHub repositories.",
        )

        safe_print(COLORS.Style.BRIGHT + COLORS.Fore.CYAN + f"\n  [7F] Senior Management / Leadership Disclosures ({len(r_ctx['mgmt_rows'])})")
        _print_cli_table(
            ["Name", "Role / Title", "Organization", "Source URL"],
            r_ctx["mgmt_rows"],
            col_widths=(24, 28, 18, 34),
            empty_msg="  No public senior management disclosures matched.",
        )

        safe_print(COLORS.Style.BRIGHT + COLORS.Fore.CYAN + f"\n  [7G] Nmap Active Port Scanning ({r_ctx['port_status']}: {r_ctx['port_detail']})")
        _print_cli_table(
            ["IP", "Host(s)", "Scan", "Port", "State", "Service", "Version", "Scripts"],
            r_ctx["port_rows"],
            col_widths=(15, 18, 10, 10, 7, 12, 18, 16),
            tone_cols=(4,),
            empty_msg=f"  {r_ctx['port_detail'] or 'No open ports reported.'}",
        )

        if r_ctx["has_extended_passive"]:
            _print_cli_section("EXTENDED PASSIVE RED-TEAM ANALYSIS")
            if r_ctx["tls_rows"] or r_ctx["tls_issues"]:
                safe_print(COLORS.Style.BRIGHT + COLORS.Fore.CYAN + "\n  [9A] TLS Certificates & Protocol Posture")
                _print_cli_table(["Host", "TLS", "Trust", "Issuer", "Expiry", "Days", "SANs"], r_ctx["tls_rows"], col_widths=(20, 8, 9, 18, 18, 6, 26), tone_cols=(2,))
                if r_ctx["tls_issues"]:
                    _print_cli_table(["Severity", "Host", "Check", "Detail"], r_ctx["tls_issues"], col_widths=(10, 20, 28, 46), tone_cols=(0,))
            if r_ctx["http_hosts"] or r_ctx["http_issues"]:
                safe_print(COLORS.Style.BRIGHT + COLORS.Fore.CYAN + "\n  [9B] HTTP Security Headers, WAF & Tech Stack")
                _print_cli_table(["Host", "HTTP", "WAF / CDN", "Technologies", "Missing Headers"], r_ctx["http_hosts"], col_widths=(20, 5, 18, 28, 34), tone_cols=(1,))
                if r_ctx["http_issues"]:
                    _print_cli_table(["Severity", "Host", "Check", "Detail"], r_ctx["http_issues"], col_widths=(10, 20, 28, 46), tone_cols=(0,))
            if r_ctx["email_ext_meta"]:
                safe_print(COLORS.Style.BRIGHT + COLORS.Fore.CYAN + "\n  [9C] Extended Email Auth (MTA-STS, TLS-RPT, BIMI, DKIM, SPF Depth)")
                _print_cli_table(["Control", "Result"], r_ctx["email_ext_meta"], col_widths=(22, 80), tone_cols=(1,))
                if r_ctx["email_ext_issues"]:
                    _print_cli_table(["Severity", "Check", "Detail"], r_ctx["email_ext_issues"], col_widths=(10, 30, 62), tone_cols=(0,))
            if r_ctx["saas_rows"] or r_ctx["idp_rows"] or r_ctx["srv_rows"]:
                safe_print(COLORS.Style.BRIGHT + COLORS.Fore.CYAN + "\n  [9D] SaaS, IdP / Entra ID Tenant & SRV Fingerprinting")
                if r_ctx["idp_rows"]:
                    _print_cli_table(["IdP Field", "Value"], r_ctx["idp_rows"], col_widths=(26, 76))
                if r_ctx["saas_rows"]:
                    _print_cli_table(["SaaS / Provider", "Evidence"], r_ctx["saas_rows"], col_widths=(32, 70))
                if r_ctx["srv_rows"]:
                    _print_cli_table(["SRV Record", "Target"], r_ctx["srv_rows"], col_widths=(34, 68))
            if r_ctx["asn_rows"]:
                safe_print(COLORS.Style.BRIGHT + COLORS.Fore.CYAN + "\n  [9E] BGP / ASN & Netblock Summary")
                _print_cli_table(["IP", "ASN", "Organization", "Prefix", "CC", "Hosts"], r_ctx["asn_rows"], col_widths=(16, 10, 26, 18, 4, 28))
            if r_ctx["bucket_rows"] or r_ctx["ws_rows"]:
                safe_print(COLORS.Style.BRIGHT + COLORS.Fore.CYAN + "\n  [9F] Passive Cloud Storage & External Workspace References")
                if r_ctx["bucket_rows"]:
                    _print_cli_table(["Provider", "Bucket / Reference", "Source"], r_ctx["bucket_rows"], col_widths=(18, 42, 42))
                if r_ctx["ws_rows"]:
                    _print_cli_table(["Service", "External URL", "Source"], r_ctx["ws_rows"], col_widths=(18, 46, 38))
            if r_ctx["dev_rows"]:
                safe_print(COLORS.Style.BRIGHT + COLORS.Fore.CYAN + "\n  [9G] External Package Registries, Containers & Code Platforms")
                _print_cli_table(["Platform", "Artifact", "URL", "Detail"], r_ctx["dev_rows"], col_widths=(14, 24, 42, 22))
            if r_ctx["wk_files"] or r_ctx["wk_issues"]:
                safe_print(COLORS.Style.BRIGHT + COLORS.Fore.CYAN + "\n  [9H] Well-Known Files, Mobile App Links & Favicon Hash")
                _print_cli_table(["File / Item", "Status", "Detail"], r_ctx["wk_files"], col_widths=(28, 12, 62), tone_cols=(1,))
                if r_ctx["wk_issues"]:
                    _print_cli_table(["Severity", "Check", "Detail"], r_ctx["wk_issues"], col_widths=(10, 30, 62), tone_cols=(0,))
            if r_ctx["social_rows"] or r_ctx["hv_subs"] or r_ctx["dork_rows"]:
                safe_print(COLORS.Style.BRIGHT + COLORS.Fore.CYAN + "\n  [9I] Social Profiles, High-Value Subdomains & OSINT Dork Pivots")
                if r_ctx["social_rows"]:
                    _print_cli_table(["Platform", "Profile URL", "Found On"], r_ctx["social_rows"], col_widths=(16, 48, 38))
                if r_ctx["hv_subs"]:
                    _print_cli_table(["High-Value Subdomain", "Keywords"], r_ctx["hv_subs"], col_widths=(48, 54))
                if r_ctx["dork_rows"]:
                    _print_cli_table(["Engine", "Ready-to-Use Pivot Query"], r_ctx["dork_rows"], col_widths=(22, 80))

    if report_data.get("mode") in ("endpoints", "both"):
        _print_cli_section("ENDPOINT DISCOVERY & BREAKDOWN")
        if ep_stats:
            _print_cli_table(
                ["Endpoint Metric", "Value"],
                [(k.replace("_", " ").title(), v) for k, v in ep_stats.items()],
                col_widths=(36, 14),
            )
        if tool_counts or src_counts:
            combined_src = [(f"tool:{k}", v) for k, v in sorted(tool_counts.items())] + [
                (f"subdomain:{k}", v) for k, v in sorted(src_counts.items())
            ]
            safe_print(COLORS.Style.BRIGHT + COLORS.Fore.CYAN + "\n  [6A] Source Breakdown")
            _print_cli_table(["Source", "Items"], combined_src, col_widths=(34, 12))

        if alive_rows:
            safe_print(COLORS.Style.BRIGHT + COLORS.Fore.GREEN + f"\n  [6B] Live / Probed Endpoint Statuses ({len(alive_rows)})")
            _print_cli_table(
                ["Status", "Probe", "URL"],
                [(r.get("status_label", ""), r.get("probe_status", ""), r.get("url", "")) for r in alive_rows],
                col_widths=(10, 16, 76),
                tone_cols=(0, 1),
            )

        if js_rows:
            safe_print(COLORS.Style.BRIGHT + COLORS.Fore.CYAN + f"\n  [6C] JavaScript Assets ({len(js_rows)})")
            _print_cli_table(
                ["HTTP", "URL", "Sources"],
                [
                    (r.get("http_status") if r.get("http_status") is not None else "-", r.get("url", ""), ",".join(r.get("sources") or []))
                    for r in js_rows
                ],
                col_widths=(6, 70, 26),
                tone_cols=(0,),
            )

        if company_eps:
            safe_print(COLORS.Style.BRIGHT + COLORS.Fore.MAGENTA + f"\n  [6D] Company-Candidate Endpoints ({len(company_eps)})")
            _print_cli_table(["URL"], [(u,) for u in company_eps], col_widths=(100,))

        if excluded_eps:
            safe_print(COLORS.Style.BRIGHT + COLORS.Fore.YELLOW + f"\n  [6E] Out-of-Scope Excluded URLs ({len(excluded_eps)})")
            _print_cli_table(["Excluded URL"], [(u,) for u in excluded_eps], col_widths=(100,))

        max_cli_ep = len(in_scope_eps) if verbose else min(len(in_scope_eps), 50)
        safe_print(COLORS.Style.BRIGHT + COLORS.Fore.CYAN + f"\n  [6F] In-Scope Endpoints (showing {max_cli_ep} of {len(in_scope_eps)}; full list in all_endpoints.txt & reports)")
        if in_scope_eps:
            _print_cli_table(["In-Scope URL"], [(u,) for u in in_scope_eps[:max_cli_ep]], col_widths=(100,))
        else:
            safe_print("    (0 in-scope endpoints collected)")

    if dir_scan.get("enabled") or ds_findings:
        ds_tool = dir_scan.get("tool_used") or dir_scan.get("tool_requested") or "dir-scan"
        _print_cli_section(f"DIRECTORY SCANNING ({ds_tool.upper()})", f"status={dir_scan.get('status', '-')}, findings={len(ds_findings)}")
        _print_cli_table(
            ["Directory Scan Field", "Value"],
            [
                ("Tool Requested / Used", f"{dir_scan.get('tool_requested') or '-'} / {dir_scan.get('tool_used') or '-'}"),
                ("Status", dir_scan.get("status") or "-"),
                ("Targets Scanned", len(dir_scan.get("targets_scanned") or [])),
                ("Detail", dir_scan.get("detail") or "-"),
            ],
            col_widths=(26, 76),
            tone_cols=(1,),
        )
        _print_cli_table(
            ["Tool", "Status", "Size", "Note / Type", "URL"],
            [
                (
                    f.get("tool", ""),
                    f.get("status", 0),
                    f.get("size", 0),
                    f.get("note") or f.get("content_type") or "-",
                    f.get("url", ""),
                )
                for f in ds_findings[:100]
            ],
            col_widths=(14, 7, 8, 18, 55),
            tone_cols=(0, 1),
            empty_msg="  No directory-scan paths discovered.",
        )
        if ds_secrets:
            safe_print(COLORS.Style.BRIGHT + COLORS.Fore.RED + f"\n  [10B] PathPlunderer Masked Secrets ({len(ds_secrets)})")
            _print_cli_table(
                ["Secret Type", "Masked Value", "URL"],
                [(s.get("type", ""), s.get("masked_value", ""), s.get("url", "")) for s in ds_secrets],
                col_widths=(24, 24, 54),
                tone_cols=(0,),
            )
        if ds_errors:
            safe_print(COLORS.Style.BRIGHT + COLORS.Fore.YELLOW + f"\n  [10C] Directory Scan Warnings ({len(ds_errors)})")
            for err_msg in ds_errors:
                safe_print(f"    - {err_msg}")

    if saved_paths:
        _print_cli_section("SAVED OUTPUT ARTIFACTS")
        _print_cli_table(
            ["Format", "Path"],
            [(k, str(v)) for k, v in saved_paths.items()],
            col_widths=(18, 86),
            tone_cols=(0,),
        )


# ── Colourful Interactive HTML Reporter ───────────────────────────────────────

def _html_badge(text: Any) -> str:
    s = str(text if text is not None else "-")
    cls = _TONE_PALETTE[_tone_for_value(s)][0]
    return f'<span class="badge {cls}">{html.escape(s)}</span>'


def _html_table(
    headers: Sequence[str],
    rows: Sequence[Sequence[Any]],
    *,
    badge_cols: Sequence[int] = (),
    mono_cols: Sequence[int] = (),
    empty_msg: str = "No records in this segment.",
    table_id: str = "",
) -> str:
    if not rows:
        return f'<div class="empty-state">{html.escape(empty_msg)}</div>'
    th_html = "".join(f"<th>{html.escape(str(h))}</th>" for h in headers)
    tr_chunks: List[str] = []
    for row in rows:
        tds: List[str] = []
        for idx, cell in enumerate(row):
            if idx in badge_cols:
                tds.append(f"<td>{_html_badge(cell)}</td>")
            elif idx in mono_cols:
                tds.append(f'<td class="mono">{html.escape(str(cell if cell is not None else ""))}</td>')
            else:
                tds.append(f"<td>{html.escape(str(cell if cell is not None else ''))}</td>")
        tr_chunks.append("<tr>" + "".join(tds) + "</tr>")
    tid_attr = f' id="{html.escape(table_id)}"' if table_id else ""
    return (
        f'<div class="table-wrap"><table class="data-table"{tid_attr}>'
        f"<thead><tr>{th_html}</tr></thead>"
        f'<tbody>{"".join(tr_chunks)}</tbody>'
        "</table></div>"
    )


def render_html_report(report_data: Dict[str, Any]) -> str:
    """Render a self-contained, colourful, searchable HTML5 reconnaissance report."""
    ctx = _unpack_report(report_data)
    target = ctx["target"]
    company = ctx["company"]
    mode = ctx["mode"]
    generated_at = ctx["generated_at"]
    summary = ctx["summary"]
    resolved = ctx["resolved"]
    unresolved = ctx["unresolved"]
    wildcards = ctx["wildcards"]
    rejected = ctx["rejected"]
    company_domains = ctx["company_domains"]
    domain_hosts = ctx["domain_hosts"]
    takeover = ctx["takeover"]
    preflight = ctx["preflight"]
    tool_inv = ctx["tool_inventory"]
    avail_tools = tool_inv.get("available") or []
    missing_tools = tool_inv.get("missing") or []
    sens_findings = ctx["sens_findings"]
    js_secrets = ctx["js_secrets"]
    file_paths = ctx["file_paths"]
    recon = ctx["recon"]
    r_ctx = _extract_recon_rows(recon)
    alive_rows = ctx["alive_rows"]
    js_rows = ctx["js_rows"]
    company_eps = ctx["company_eps"]
    excluded_eps = ctx["excluded_eps"]
    detailed_eps = ctx["detailed_eps"]
    in_scope_eps = ctx["in_scope_eps"]
    ep_stats = ctx["ep_stats"]
    tool_counts = ctx["tool_counts"]
    src_counts = ctx["src_counts"]
    src_errors = ctx["src_errors"]
    dir_scan = ctx["dir_scan"]
    ds_findings = dir_scan.get("findings") or []
    ds_secrets = dir_scan.get("secrets_masked") or []
    ds_errors = dir_scan.get("errors") or []
    highlights = report_data.get("potentially_vulnerable_or_interesting")
    if highlights is None:
        highlights = build_juicy_highlights(report_data)

    kpis = [
        ("Potentially Vulnerable", len(highlights), "kpi-danger" if any(h.get("priority") in ("Critical", "High") for h in highlights) else ("kpi-warn" if highlights else "kpi-good")),
        ("Resolved Subdomains", summary.get("valid_resolved", 0), "kpi-good"),
        ("Unresolved Valid", summary.get("valid_unresolved", 0), "kpi-warn"),
        ("Wildcards", summary.get("potential_wildcard", 0), "kpi-purple"),
        ("Rejected Candidates", summary.get("rejected_candidates", 0), "kpi-danger"),
        ("Probed Hosts", len(domain_hosts), "kpi-info"),
        ("Takeover Alerts", len(takeover), "kpi-danger" if takeover else "kpi-good"),
        ("Sensitive Findings", len(sens_findings), "kpi-warn" if sens_findings else "kpi-info"),
        ("Secrets / Keys", len(js_secrets), "kpi-danger" if js_secrets else "kpi-good"),
        ("Extracted File Paths", len(file_paths), "kpi-cyan"),
        ("Emails Found", len(r_ctx["email_rows"]), "kpi-info"),
        ("GitHub Secrets", len(r_ctx["gh_secrets"]), "kpi-danger" if r_ctx["gh_secrets"] else "kpi-good"),
        ("Open Ports (Nmap)", sum(1 for r in r_ctx["port_rows"] if r[4] == "open"), "kpi-purple"),
        ("Missing Tools", len(missing_tools), "kpi-warn" if missing_tools else "kpi-good"),
        ("In-Scope Endpoints", summary.get("in_scope_endpoints", 0), "kpi-cyan"),
        ("Company Endpoints", len(company_eps), "kpi-purple"),
        ("Out-of-Scope Excluded", len(excluded_eps), "kpi-muted"),
    ]
    kpi_html = "".join(
        f'<div class="kpi {cls}"><div class="kpi-val">{val}</div><div class="kpi-lbl">{html.escape(lbl)}</div></div>'
        for lbl, val, cls in kpis
    )

    pf_table = _html_table(
        ["Service", "Environment Var", "Masked Key", "Status", "Enabled", "Detail"],
        [
            (
                p.get("service", ""),
                p.get("env_var", ""),
                p.get("masked_key") or "--",
                p.get("status", ""),
                "Yes" if p.get("enabled_for_scan") else "No",
                p.get("detail", ""),
            )
            for p in preflight
        ],
        badge_cols=(3, 4),
        mono_cols=(1, 2),
        empty_msg="No API keys configured for preflight check.",
    )

    src_summary_rows = [(k, "Subdomain Phase", v) for k, v in sorted(src_counts.items())] + [
        (k, "Endpoint Phase", v) for k, v in sorted(tool_counts.items())
    ]
    src_table = _html_table(
        ["Source", "Phase", "Count"],
        src_summary_rows,
        badge_cols=(1,),
        empty_msg="No discovery source metrics recorded.",
    )
    err_table = _html_table(
        ["Source", "Warning / Error"],
        [(k, v) for k, v in sorted(src_errors.items())],
        badge_cols=(0,),
        empty_msg="No source warnings or transport errors occurred.",
    )
    tool_inv_table = _html_table(
        ["External Tool", "Availability"],
        [(t, "Available") for t in avail_tools] + [(t, "Missing") for t in missing_tools],
        badge_cols=(1,),
        mono_cols=(0,),
        empty_msg="Tool inventory not recorded.",
    )

    resolved_table = _html_table(
        ["Domain", "Scope", "DNS Status", "HTTP", "Confidence", "First Seen", "IPs", "CNAMEs", "Sources"],
        [
            (
                r.get("domain", ""),
                r.get("scope", ""),
                r.get("dns_status", ""),
                r.get("http_status") if r.get("http_status") is not None else "-",
                r.get("confidence", ""),
                r.get("first_seen") or "-",
                ", ".join(r.get("resolved_ips") or []) or "-",
                ", ".join(r.get("cname_targets") or []) or "-",
                ", ".join(r.get("sources") or []),
            )
            for r in resolved
        ],
        badge_cols=(1, 2, 3, 4),
        mono_cols=(0, 6, 7),
        empty_msg="No DNS-resolved subdomains recorded.",
    )

    hosts_table = _html_table(
        ["Host", "Status Label", "Probe Result"],
        [(h.get("host", ""), h.get("status_label", ""), h.get("probe_status", "")) for h in domain_hosts],
        badge_cols=(1, 2),
        mono_cols=(0,),
        empty_msg="No host HTTP probes executed.",
    )

    company_dom_table = _html_table(
        ["Company Domain", "DNS Status", "HTTP", "Confidence", "IPs", "Sources"],
        [
            (
                r.get("domain", ""),
                r.get("dns_status", ""),
                r.get("http_status") if r.get("http_status") is not None else "-",
                r.get("confidence", ""),
                ", ".join(r.get("resolved_ips") or []) or "-",
                ", ".join(r.get("sources") or []),
            )
            for r in company_domains
        ],
        badge_cols=(1, 2, 3),
        mono_cols=(0, 4),
        empty_msg="No external company-associated domains discovered.",
    )

    unresolved_table = _html_table(
        ["Domain", "Scope", "DNS Status", "Sources"],
        [
            (r.get("domain", ""), r.get("scope", ""), r.get("dns_status", ""), ", ".join(r.get("sources") or []))
            for r in unresolved
        ],
        badge_cols=(1, 2),
        mono_cols=(0,),
        empty_msg="No unresolved valid subdomains.",
    )

    wildcard_table = _html_table(
        ["Domain", "Wildcard Reason", "Resolved IPs", "Sources"],
        [
            (
                r.get("domain", ""),
                r.get("wildcard_reason", "") or "wildcard_dns",
                ", ".join(r.get("resolved_ips") or []) or "-",
                ", ".join(r.get("sources") or []),
            )
            for r in wildcards
        ],
        badge_cols=(1,),
        mono_cols=(0, 2),
        empty_msg="No wildcard DNS matches flagged.",
    )

    rejected_table = _html_table(
        ["Raw Candidate", "Source", "Rejection Reason"],
        [(r.get("raw", ""), r.get("source", ""), r.get("reason", "")) for r in rejected],
        badge_cols=(1,),
        mono_cols=(0,),
        empty_msg="No invalid candidates rejected.",
    )

    takeover_table = _html_table(
        ["Subdomain", "Confidence", "Provider", "CNAME Target", "HTTP", "Evidence", "Reason", "Remediation"],
        [
            (
                t.get("subdomain", ""),
                t.get("confidence", ""),
                t.get("provider", ""),
                t.get("cname_target", "") or "-",
                t.get("http_status") if t.get("http_status") is not None else "-",
                t.get("http_evidence", ""),
                t.get("reason", ""),
                t.get("remediation", ""),
            )
            for t in takeover
        ],
        badge_cols=(1, 4),
        mono_cols=(0, 3),
        empty_msg="No subdomain takeover indicators detected.",
    )

    sens_table = _html_table(
        ["Category", "Confidence", "Score", "HTTP", "URL", "Matched Indicators", "Reason", "Sources"],
        [
            (
                s.get("category", ""),
                s.get("confidence", ""),
                s.get("score", ""),
                s.get("http_status") if s.get("http_status") is not None else "-",
                s.get("url", ""),
                ", ".join(s.get("matched_indicators") or []),
                s.get("reason", ""),
                ", ".join(s.get("sources") or []),
            )
            for s in sens_findings
        ],
        badge_cols=(1, 3),
        mono_cols=(4, 5),
        empty_msg="No sensitive URLs identified.",
    )

    js_secrets_table = _html_table(
        ["Severity", "Confidence", "Type", "Secret Type", "Masked Value", "Line", "HTTP", "File URL", "Context Snippet", "Sources"],
        [
            (
                j.get("severity", ""),
                j.get("confidence", ""),
                j.get("file_type", "js"),
                j.get("secret_type", ""),
                j.get("masked_value", ""),
                j.get("line_number", ""),
                j.get("http_status") if j.get("http_status") is not None else "-",
                j.get("url", ""),
                j.get("context_snippet", ""),
                ", ".join(j.get("sources") or []),
            )
            for j in js_secrets
        ],
        badge_cols=(0, 1, 2, 6),
        mono_cols=(4, 7, 8),
        empty_msg="No exposed API keys or secrets detected across scanned files.",
    )
    file_paths_table = _html_table(
        ["Category", "File Type", "Extracted File Path", "Line", "Source URL", "Context Snippet"],
        [
            (
                p.get("category", ""),
                p.get("file_type", ""),
                p.get("file_path", ""),
                p.get("line_number", ""),
                p.get("source_url", ""),
                p.get("context_snippet", ""),
            )
            for p in file_paths
        ],
        badge_cols=(0, 1),
        mono_cols=(2, 4, 5),
        empty_msg="No leaked OS paths, source-map paths, or internal file paths extracted.",
    )
    whois_meta_table = _html_table(["WHOIS Field", "Value"], r_ctx["whois_meta"], badge_cols=(0,), mono_cols=(1,), empty_msg="WHOIS check not executed or no data.")
    whois_vuln_table = _html_table(["Severity", "Vulnerability / Check", "Detail"], r_ctx["whois_vulns"], badge_cols=(0,), empty_msg="No WHOIS vulnerabilities highlighted.")
    dns_rec_table = _html_table(["Record Type", "Values"], r_ctx["dns_rows"], badge_cols=(0,), mono_cols=(1,), empty_msg="DNS/MX posture audit not executed.")
    mx_rec_table = _html_table(["Pref", "Mail Exchange", "Resolved IP(s)"], r_ctx["mx_rows"], badge_cols=(2,), mono_cols=(1, 2), empty_msg="No MX records found.")
    dns_vuln_table = _html_table(["Severity", "DNS/MX Risk", "Detail"], r_ctx["dns_vulns"], badge_cols=(0,), empty_msg="No DNS/MX configuration weaknesses detected.")
    rev_ip_table = _html_table(["IP", "PTR", "Known Hosts", "In-Scope", "Co-Hosted (External)", "Passive Ports", "CVEs", "Sources"], r_ctx["rev_rows"], mono_cols=(0, 1, 2, 5, 6), empty_msg="No Reverse IP enumeration records.")
    shodan_censys_table = _html_table(["Provider", "IP", "Hosts", "Ports", "CVEs", "Banner / Metadata"], r_ctx["cloud_rows"], badge_cols=(0,), mono_cols=(1, 3, 4), empty_msg="No Shodan / Censys service entries.")
    email_table = _html_table(["Email Address", "Discovered At (Source / URL)", "Context"], r_ctx["email_rows"], mono_cols=(0, 1), empty_msg="No surface-web emails scraped.")
    gh_repo_table = _html_table(["Repository", "Language", "Stars", "Discovery Source", "URL"], r_ctx["gh_repos"], mono_cols=(0, 4), empty_msg="No company GitHub repositories found.")
    gh_secret_table = _html_table(["Tool", "Repository", "Secret Type", "Status", "Masked Value", "File", "URL"], r_ctx["gh_secrets"], badge_cols=(0, 3), mono_cols=(1, 4, 5, 6), empty_msg="No GitHub repository secrets found.")
    mgmt_table = _html_table(["Name", "Role / Title", "Organization", "Source URL"], r_ctx["mgmt_rows"], mono_cols=(3,), empty_msg="No public senior management info matched.")
    nmap_table = _html_table(["IP", "Associated Host(s)", "Scan Mode", "Port", "State", "Service", "Version", "NSE Script Output"], r_ctx["port_rows"], badge_cols=(4,), mono_cols=(0, 1, 3, 6, 7), empty_msg=f"Nmap status: {r_ctx['port_status']} ({r_ctx['port_detail'] or 'no open ports'})")
    tls_table = _html_table(["Host", "TLS Version", "Trust", "Issuer", "Expiry", "Days", "SANs"], r_ctx["tls_rows"], badge_cols=(2,), mono_cols=(0, 6), empty_msg="No TLS handshakes recorded.")
    tls_issue_table = _html_table(["Severity", "Host", "Issue", "Detail"], r_ctx["tls_issues"], badge_cols=(0,), mono_cols=(1,), empty_msg="No TLS certificate/protocol issues flagged.")
    http_host_table = _html_table(["Host", "HTTP", "WAF / CDN", "Technologies", "Missing Security Headers"], r_ctx["http_hosts"], badge_cols=(1,), mono_cols=(0,), empty_msg="No HTTP security header profiles recorded.")
    http_issue_table = _html_table(["Severity", "Host", "Issue", "Detail"], r_ctx["http_issues"], badge_cols=(0,), mono_cols=(1,), empty_msg="No HTTP header/cookie/CORS issues flagged.")
    em_ext_meta_table = _html_table(["Email Control", "Status / Value"], r_ctx["email_ext_meta"], badge_cols=(1,), empty_msg="Extended email auth audit not run.")
    em_ext_issue_table = _html_table(["Severity", "Check", "Detail"], r_ctx["email_ext_issues"], badge_cols=(0,), empty_msg="No extended email auth issues flagged.")
    idp_table = _html_table(["IdP / Federation Property", "Value"], r_ctx["idp_rows"], mono_cols=(1,), empty_msg="No Entra ID / OIDC tenant metadata discovered.")
    saas_table = _html_table(["SaaS / Provider", "Evidence"], r_ctx["saas_rows"], empty_msg="No SaaS TXT/MX fingerprints detected.")
    srv_table = _html_table(["SRV Record", "Target"], r_ctx["srv_rows"], mono_cols=(0, 1), empty_msg="No public SRV records detected.")
    asn_table = _html_table(["IP", "ASN", "Organization", "CIDR Prefix", "Country", "Hosts"], r_ctx["asn_rows"], mono_cols=(0, 1, 3, 5), empty_msg="No BGP/ASN summary records.")
    bucket_table = _html_table(["Provider", "Cloud Bucket / Storage Ref", "Source"], r_ctx["bucket_rows"], badge_cols=(0,), mono_cols=(1,), empty_msg="No cloud storage references discovered passively.")
    ws_table = _html_table(["Service", "External Workspace URL", "Source"], r_ctx["ws_rows"], badge_cols=(0,), mono_cols=(1,), empty_msg="No external workspace links discovered.")
    dev_table = _html_table(["Platform", "Package / Project / Image", "URL", "Detail"], r_ctx["dev_rows"], badge_cols=(0,), mono_cols=(1, 2), empty_msg="No public npm/PyPI/Docker Hub/GitLab/SwaggerHub artifacts matched.")
    wk_table = _html_table(["Well-Known / Metadata", "Status", "Detail"], r_ctx["wk_files"], badge_cols=(1,), mono_cols=(0, 2), empty_msg="No well-known metadata files captured.")
    wk_issue_table = _html_table(["Severity", "Check", "Detail"], r_ctx["wk_issues"], badge_cols=(0,), empty_msg="No well-known policy issues flagged.")
    social_table = _html_table(["Platform", "Official Profile URL", "Found On"], r_ctx["social_rows"], badge_cols=(0,), mono_cols=(1,), empty_msg="No official social links extracted.")
    hv_sub_table = _html_table(["High-Value Subdomain", "Matched Keywords"], r_ctx["hv_subs"], mono_cols=(0,), empty_msg="No high-value naming patterns flagged.")
    dork_table = _html_table(["Engine", "Ready-to-Use OSINT Pivot Query"], r_ctx["dork_rows"], mono_cols=(1,), empty_msg="No OSINT pivots generated.")

    ep_stats_table = _html_table(
        ["Aggregation Metric", "Count"],
        [(k.replace("_", " ").title(), v) for k, v in ep_stats.items()],
        empty_msg="Endpoint mode was not executed in this scan.",
    )

    alive_table = _html_table(
        ["Status Label", "Probe State", "URL", "Error"],
        [(r.get("status_label", ""), r.get("probe_status", ""), r.get("url", ""), r.get("error", "")) for r in alive_rows],
        badge_cols=(0, 1),
        mono_cols=(2,),
        empty_msg="Alive endpoint probing (--alive) was not enabled or returned no items.",
    )

    js_table = _html_table(
        ["HTTP", "JavaScript URL", "Sources"],
        [
            (r.get("http_status") if r.get("http_status") is not None else "-", r.get("url", ""), ", ".join(r.get("sources") or []))
            for r in js_rows
        ],
        badge_cols=(0,),
        mono_cols=(1,),
        empty_msg="No JavaScript assets identified.",
    )

    ep_rows = [
        (
            r.get("url", ""),
            r.get("scope_class", ""),
            "Yes" if r.get("is_js") else "No",
            r.get("http_status") if r.get("http_status") is not None else "-",
            r.get("probe_status", ""),
            r.get("first_seen") or "-",
            ", ".join(r.get("sources") or []),
        )
        for r in detailed_eps
    ]
    if not ep_rows and in_scope_eps:
        ep_rows = [(u, "in_scope", "-", "-", "not_tested", "-", "-") for u in in_scope_eps]

    endpoints_table = _html_table(
        ["Endpoint URL", "Scope", "JS", "HTTP", "Probe", "First Seen", "Sources"],
        ep_rows,
        badge_cols=(1, 2, 3, 4),
        mono_cols=(0,),
        empty_msg="No endpoints recorded.",
        table_id="endpoints-table",
    )

    company_ep_table = _html_table(
        ["Company-Candidate Endpoint URL"],
        [(u,) for u in company_eps],
        mono_cols=(0,),
        empty_msg="No company-candidate endpoints collected.",
    )

    excluded_table = _html_table(
        ["Out-of-Scope Excluded URL"],
        [(u,) for u in excluded_eps],
        mono_cols=(0,),
        empty_msg="No out-of-scope URLs excluded.",
    )

    ds_nav_link = ""
    ds_section_html = ""
    if dir_scan.get("enabled") or ds_findings:
        ds_tool = html.escape(str(dir_scan.get("tool_used") or dir_scan.get("tool_requested") or "dir-scan"))
        ds_meta_tbl = _html_table(
            ["Directory Scan Field", "Value"],
            [
                ("Tool Requested / Used", f"{dir_scan.get('tool_requested') or '-'} / {dir_scan.get('tool_used') or '-'}"),
                ("Status", dir_scan.get("status") or "-"),
                ("Targets Scanned", len(dir_scan.get("targets_scanned") or [])),
                ("Findings", len(ds_findings)),
                ("Detail", dir_scan.get("detail") or "-"),
            ],
            badge_cols=(1,),
        )
        ds_findings_tbl = _html_table(
            ["Tool", "Status", "Size", "Content-Type", "Note", "URL"],
            [
                (
                    f.get("tool", ""),
                    f.get("status", 0),
                    f.get("size", 0),
                    f.get("content_type", "") or "-",
                    f.get("note", "") or "-",
                    f.get("url", ""),
                )
                for f in ds_findings
            ],
            badge_cols=(0, 1),
            mono_cols=(5,),
            empty_msg="No directory-scan paths discovered.",
        )
        ds_secrets_tbl = _html_table(
            ["Secret Type", "Masked Value", "URL"],
            [(s.get("type", ""), s.get("masked_value", ""), s.get("url", "")) for s in ds_secrets],
            badge_cols=(0,),
            mono_cols=(1, 2),
            empty_msg="No masked secrets reported by directory scanner.",
        )
        ds_err_tbl = (
            "<h3>10.3 Warnings / Errors</h3>" + _html_table(["Error"], [(e,) for e in ds_errors])
            if ds_errors else ""
        )
        ds_nav_link = '<a href="#sec-dir-scan">Dir Scan</a>'
        ds_section_html = f"""
  <section id="sec-dir-scan" class="section accent-cyan">
    <div class="section-hdr"><h2>10. Optional Directory Scanning ({ds_tool})</h2></div>
    <input class="filter-box" type="search" placeholder="Filter directory-scan findings..." oninput="filterSection(this, 'sec-dir-scan')">
    {ds_meta_tbl}
    <h3>10.1 Discovered Paths ({len(ds_findings)})</h3>
    {ds_findings_tbl}
    <h3>10.2 Masked Secrets ({len(ds_secrets)})</h3>
    {ds_secrets_tbl}
    {ds_err_tbl}
  </section>"""

    sev_c = _highlight_severity_counts(highlights)
    sev_strip_html = (
        '<div class="sev-strip">'
        f'<span class="badge badge-danger">Critical: {sev_c["Critical"]}</span>'
        f'<span class="badge badge-danger">High: {sev_c["High"]}</span>'
        f'<span class="badge badge-warn">Medium: {sev_c["Medium"]}</span>'
        f'<span class="badge badge-info">Low: {sev_c["Low"]}</span>'
        f'<span class="badge badge-purple">Info: {sev_c["Info"]}</span>'
        "</div>"
    )
    highlights_table = _html_table(
        ["Priority", "Category", "Asset / Target", "Finding / Reason", "Section"],
        [
            (h.get("priority", ""), h.get("category", ""), h.get("target", ""), h.get("finding", ""), h.get("section", ""))
            for h in highlights
        ],
        badge_cols=(0, 1),
        mono_cols=(2,),
        empty_msg="No high-signal vulnerable or interesting findings flagged.",
        table_id="juicy-table",
    )

    company_chip = f'<span class="chip">Company: {html.escape(company)}</span>' if company else ""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>EndpointGalaxy Report - {html.escape(target)}</title>
<style>
:root {{
  --bg: #0b1120; --surface: #111827; --card: #1e293b; --border: #334155;
  --text: #f8fafc; --muted: #94a3b8;
  --cyan: #06b6d4; --emerald: #10b981; --amber: #f59e0b; --rose: #ef4444; --violet: #8b5cf6; --blue: #3b82f6;
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  background: linear-gradient(180deg, #070b14 0%, var(--bg) 100%); color: var(--text); line-height: 1.5;
}}
.container {{ max-width: 1440px; margin: 0 auto; padding: 24px; }}
.hero {{
  background: linear-gradient(135deg, #0f172a 0%, #162447 55%, #0e3b4c 100%);
  border: 1px solid #1e3a5f; border-radius: 16px; padding: 28px 32px; margin-bottom: 20px;
  box-shadow: 0 12px 32px rgba(0,0,0,0.45);
}}
.hero h1 {{ margin: 0 0 8px 0; font-size: 28px; color: #38bdf8; letter-spacing: 0.3px; }}
.hero-meta {{ display: flex; flex-wrap: wrap; gap: 10px; margin-top: 12px; }}
.chip {{
  background: rgba(56, 189, 248, 0.14); border: 1px solid rgba(56, 189, 248, 0.35);
  color: #bae6fd; padding: 4px 12px; border-radius: 999px; font-size: 13px;
}}
.nav {{
  display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 24px; position: sticky; top: 8px; z-index: 10;
  background: rgba(11, 17, 32, 0.92); backdrop-filter: blur(8px); padding: 10px 14px;
  border: 1px solid var(--border); border-radius: 12px;
}}
.nav a {{
  color: #cbd5e1; text-decoration: none; font-size: 13px; font-weight: 600; padding: 6px 12px;
  border-radius: 8px; background: var(--card); border: 1px solid var(--border);
}}
.nav a:hover {{ border-color: var(--cyan); color: #38bdf8; }}
.kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 26px; }}
.kpi {{
  background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 16px;
  border-top: 4px solid var(--cyan);
}}
.kpi-val {{ font-size: 26px; font-weight: 800; }}
.kpi-lbl {{ font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.6px; margin-top: 4px; }}
.kpi-good {{ border-top-color: var(--emerald); }} .kpi-good .kpi-val {{ color: #34d399; }}
.kpi-warn {{ border-top-color: var(--amber); }} .kpi-warn .kpi-val {{ color: #fbbf24; }}
.kpi-danger {{ border-top-color: var(--rose); }} .kpi-danger .kpi-val {{ color: #f87171; }}
.kpi-purple {{ border-top-color: var(--violet); }} .kpi-purple .kpi-val {{ color: #a78bfa; }}
.kpi-info {{ border-top-color: var(--blue); }} .kpi-info .kpi-val {{ color: #60a5fa; }}
.kpi-cyan {{ border-top-color: var(--cyan); }} .kpi-cyan .kpi-val {{ color: #22d3ee; }}
.kpi-muted {{ border-top-color: #64748b; }} .kpi-muted .kpi-val {{ color: #94a3b8; }}
.section {{
  background: var(--surface); border: 1px solid var(--border); border-radius: 14px;
  padding: 20px 24px; margin-bottom: 24px;
}}
.section-hdr {{
  display: flex; align-items: center; justify-content: space-between; gap: 12px;
  border-bottom: 2px solid var(--border); padding-bottom: 10px; margin-bottom: 16px;
}}
.section-hdr h2 {{ margin: 0; font-size: 20px; }}
.accent-cyan {{ border-left: 5px solid var(--cyan); }} .accent-cyan h2 {{ color: #22d3ee; }}
.accent-emerald {{ border-left: 5px solid var(--emerald); }} .accent-emerald h2 {{ color: #34d399; }}
.accent-violet {{ border-left: 5px solid var(--violet); }} .accent-violet h2 {{ color: #a78bfa; }}
.accent-rose {{ border-left: 5px solid var(--rose); }} .accent-rose h2 {{ color: #f87171; }}
.accent-amber {{ border-left: 5px solid var(--amber); }} .accent-amber h2 {{ color: #fbbf24; }}
.accent-blue {{ border-left: 5px solid var(--blue); }} .accent-blue h2 {{ color: #60a5fa; }}
h3 {{ margin: 18px 0 10px; font-size: 15px; color: #cbd5e1; }}
.filter-box {{
  width: 100%; max-width: 420px; padding: 8px 12px; border-radius: 8px;
  border: 1px solid var(--border); background: #0f172a; color: var(--text); margin-bottom: 12px;
}}
.table-wrap {{ overflow-x: auto; border: 1px solid var(--border); border-radius: 10px; max-height: 520px; overflow-y: auto; }}
.data-table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
.data-table th {{
  position: sticky; top: 0; background: #1e293b; color: #e2e8f0; text-align: left;
  padding: 10px 12px; border-bottom: 1px solid var(--border); white-space: nowrap;
}}
.data-table td {{ padding: 8px 12px; border-bottom: 1px solid rgba(51,65,85,0.55); vertical-align: top; word-break: break-word; }}
.data-table tbody tr:nth-child(even) {{ background: rgba(30,41,59,0.35); }}
.data-table tbody tr:hover {{ background: rgba(56,189,248,0.08); }}
.mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; }}
.sev-strip {{ display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }}
.badge {{
  display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11.5px; font-weight: 700; white-space: nowrap;
}}
.badge-good {{ background: rgba(16,185,129,0.2); color: #34d399; border: 1px solid rgba(16,185,129,0.45); }}
.badge-warn {{ background: rgba(245,158,11,0.2); color: #fbbf24; border: 1px solid rgba(245,158,11,0.45); }}
.badge-danger {{ background: rgba(239,68,68,0.2); color: #fca5a5; border: 1px solid rgba(239,68,68,0.45); }}
.badge-info {{ background: rgba(6,182,212,0.2); color: #67e8f9; border: 1px solid rgba(6,182,212,0.45); }}
.badge-purple {{ background: rgba(139,92,246,0.2); color: #c4b5fd; border: 1px solid rgba(139,92,246,0.45); }}
.badge-muted {{ background: rgba(148,163,184,0.16); color: #cbd5e1; border: 1px solid rgba(148,163,184,0.35); }}
.empty-state {{ padding: 14px; background: rgba(15,23,42,0.55); border: 1px dashed var(--border); border-radius: 8px; color: var(--muted); font-size: 13px; }}
.footer {{ text-align: center; color: var(--muted); font-size: 12px; margin-top: 24px; }}
@media print {{
  body {{ background: #fff; color: #111827; }}
  .nav, .filter-box {{ display: none; }}
  .section, .kpi {{ background: #fff; border-color: #cbd5e1; }}
  .table-wrap {{ max-height: none; overflow: visible; }}
}}
</style>
</head>
<body>
<div class="container">
  <header class="hero">
    <h1>EndpointGalaxy Reconnaissance Report</h1>
    <div>Authorized Attack Surface &amp; Endpoint Discovery Summary</div>
    <div class="hero-meta">
      <span class="chip">Target: {html.escape(target)}</span>
      {company_chip}
      <span class="chip">Mode: {html.escape(mode)}</span>
      <span class="chip">Version: v{html.escape(__version__)}</span>
      <span class="chip">Generated: {html.escape(generated_at)}</span>
    </div>
  </header>

  <nav class="nav">
    <a href="#sec-overview">Overview</a>
    <a href="#sec-juicy">Potentially Vulnerable / Interesting</a>
    <a href="#sec-preflight">Preflight &amp; Sources</a>
    <a href="#sec-subdomains">Domains &amp; Subdomains</a>
    <a href="#sec-takeover">Takeover Checks</a>
    <a href="#sec-sensitive">Sensitive URLs</a>
    <a href="#sec-js-secrets">Secrets &amp; Paths</a>
    <a href="#sec-endpoints">Endpoints</a>
    <a href="#sec-recon">OSINT Recon</a>
    <a href="#sec-ports">Nmap &amp; Services</a>
    <a href="#sec-passive-rt">Passive Red-Team</a>
    {ds_nav_link}
  </nav>

  <section id="sec-overview" class="kpi-grid">{kpi_html}</section>

  <section id="sec-juicy" class="section accent-rose">
    <div class="section-hdr"><h2>0. Potentially Vulnerable or Interesting ({len(highlights)})</h2></div>
    {sev_strip_html}
    <input class="filter-box" type="search" placeholder="Filter priority findings (takeover, secret, CVE, port, .env)..." oninput="filterSection(this, 'sec-juicy')">
    {highlights_table}
  </section>

  <section id="sec-preflight" class="section accent-blue">
    <div class="section-hdr"><h2>1. Preflight, Discovery Sources &amp; Diagnostics</h2></div>
    <h3>External Tool Inventory (Available &amp; Missing)</h3>
    {tool_inv_table}
    <h3>API Credential Preflight</h3>
    {pf_table}
    <h3>Source Counts</h3>
    {src_table}
    <h3>Source Warnings / Errors</h3>
    {err_table}
  </section>

  <section id="sec-subdomains" class="section accent-emerald">
    <div class="section-hdr"><h2>2. Domains &amp; Subdomains (Segmented)</h2></div>
    <input class="filter-box" type="search" placeholder="Filter domain/subdomain tables..." oninput="filterSection(this, 'sec-subdomains')">
    <h3>2.1 Valid &amp; DNS-Resolved Subdomains ({len(resolved)})</h3>
    {resolved_table}
    <h3>2.2 Live Host HTTP Probe Results ({len(domain_hosts)})</h3>
    {hosts_table}
    <h3>2.3 Company-Associated Domains ({len(company_domains)})</h3>
    {company_dom_table}
    <h3>2.4 Syntactically Valid — Unresolved ({len(unresolved)})</h3>
    {unresolved_table}
    <h3>2.5 Potential Wildcard Subdomains ({len(wildcards)})</h3>
    {wildcard_table}
    <h3>2.6 Rejected / Invalid Candidates ({len(rejected)})</h3>
    {rejected_table}
  </section>

  <section id="sec-takeover" class="section accent-rose">
    <div class="section-hdr"><h2>3. Subdomain Takeover Indicators ({len(takeover)})</h2></div>
    {takeover_table}
  </section>

  <section id="sec-sensitive" class="section accent-amber">
    <div class="section-hdr"><h2>4. Context-Aware Sensitive URL Findings ({len(sens_findings)})</h2></div>
    {sens_table}
  </section>

  <section id="sec-js-secrets" class="section accent-rose">
    <div class="section-hdr"><h2>5. JavaScript Secrets &amp; Exposed Keys &amp; Extracted File Paths ({len(js_secrets)} secrets / {len(file_paths)} paths)</h2></div>
    <h3>5.1 Secrets &amp; Keys Across All Potential Files ({len(js_secrets)})</h3>
    {js_secrets_table}
    <h3>5.2 Extracted File Paths &amp; Internal Routes ({len(file_paths)})</h3>
    {file_paths_table}
  </section>

  <section id="sec-endpoints" class="section accent-cyan">
    <div class="section-hdr"><h2>6. Endpoint Discovery &amp; Classification</h2></div>
    <input class="filter-box" type="search" placeholder="Filter endpoint tables..." oninput="filterSection(this, 'sec-endpoints')">
    <h3>6.1 Aggregation Summary</h3>
    {ep_stats_table}
    <h3>6.2 Live / Probed Endpoint Statuses (--alive) ({len(alive_rows)})</h3>
    {alive_table}
    <h3>6.3 JavaScript Assets ({len(js_rows)})</h3>
    {js_table}
    <h3>6.4 Detailed Endpoints ({len(ep_rows)})</h3>
    {endpoints_table}
    <h3>6.5 Company-Candidate Endpoints ({len(company_eps)})</h3>
    {company_ep_table}
    <h3>6.6 Out-of-Scope Excluded URLs ({len(excluded_eps)})</h3>
    {excluded_table}
  </section>

  <section id="sec-recon" class="section accent-violet">
    <div class="section-hdr"><h2>7. Extended Passive OSINT &amp; Attribution Recon</h2></div>
    <input class="filter-box" type="search" placeholder="Filter WHOIS, DNS, Emails, GitHub, Management..." oninput="filterSection(this, 'sec-recon')">
    <h3>7.1 WHOIS / RDAP Lookup</h3>
    {whois_meta_table}
    <h3>7.2 WHOIS Vulnerability &amp; Risk Highlights ({len(r_ctx['whois_vulns'])})</h3>
    {whois_vuln_table}
    <h3>7.3 DNS &amp; MX Records</h3>
    {dns_rec_table}
    {mx_rec_table}
    <h3>7.4 DNS / MX Configuration Risks ({len(r_ctx['dns_vulns'])})</h3>
    {dns_vuln_table}
    <h3>7.5 Surface-Web Scraped Emails &amp; Exact Source Attribution ({len(r_ctx['email_rows'])})</h3>
    {email_table}
    <h3>7.6 GitHub Recon — Discovered Repositories ({len(r_ctx['gh_repos'])})</h3>
    {gh_repo_table}
    <h3>7.7 GitHub Recon — Secret Findings ({len(r_ctx['gh_secrets'])})</h3>
    {gh_secret_table}
    <h3>7.8 Digital Media &amp; Public Senior Management Disclosures ({len(r_ctx['mgmt_rows'])})</h3>
    {mgmt_table}
  </section>

  <section id="sec-ports" class="section accent-blue">
    <div class="section-hdr"><h2>8. Reverse IP, Shodan / Censys &amp; Nmap Active Port Scanning</h2></div>
    <h3>8.1 Reverse IP Enumeration ({len(r_ctx['rev_rows'])})</h3>
    {rev_ip_table}
    <h3>8.2 Shodan &amp; Censys Passive Service Enumeration ({len(r_ctx['cloud_rows'])})</h3>
    {shodan_censys_table}
    <h3>8.3 Nmap Port Scan (<code>-p- -sS -Pn -n --min-rate 140 --open -sVC</code>) ({len(r_ctx['port_rows'])})</h3>
    {nmap_table}
  </section>

  <section id="sec-passive-rt" class="section accent-emerald">
    <div class="section-hdr"><h2>9. Extended Passive Red-Team Attack-Surface Analysis</h2></div>
    <input class="filter-box" type="search" placeholder="Filter TLS, headers, SaaS, buckets, registries, pivots..." oninput="filterSection(this, 'sec-passive-rt')">
    <h3>9.1 TLS / SSL Certificates &amp; Issues ({len(r_ctx['tls_rows'])} certs / {len(r_ctx['tls_issues'])} issues)</h3>
    {tls_table}
    {tls_issue_table}
    <h3>9.2 HTTP Security Headers, WAF/CDN &amp; Tech Stack ({len(r_ctx['http_hosts'])} hosts / {len(r_ctx['http_issues'])} issues)</h3>
    {http_host_table}
    {http_issue_table}
    <h3>9.3 Extended Email Authentication (MTA-STS, TLS-RPT, BIMI, DKIM, SPF Depth)</h3>
    {em_ext_meta_table}
    {em_ext_issue_table}
    <h3>9.4 SaaS, IdP / Entra ID Tenant &amp; SRV Fingerprinting</h3>
    {idp_table}
    {saas_table}
    {srv_table}
    <h3>9.5 BGP / ASN &amp; Netblock Summary ({len(r_ctx['asn_rows'])})</h3>
    {asn_table}
    <h3>9.6 Passive Cloud Storage Buckets &amp; External Workspace Links ({len(r_ctx['bucket_rows'])} / {len(r_ctx['ws_rows'])})</h3>
    {bucket_table}
    {ws_table}
    <h3>9.7 Package Registries, Docker Hub, GitLab &amp; SwaggerHub ({len(r_ctx['dev_rows'])})</h3>
    {dev_table}
    <h3>9.8 Well-Known Files, Mobile App Links &amp; Shodan Favicon Hash</h3>
    {wk_table}
    {wk_issue_table}
    <h3>9.9 Social Profiles, High-Value Subdomains &amp; OSINT Dork Pivots</h3>
    {social_table}
    {hv_sub_table}
    {dork_table}
  </section>
  {ds_section_html}

  <footer class="footer">
    Generated by EndpointGalaxy v{html.escape(__version__)} &mdash; In-scope endpoints also exported to <code>all_endpoints.txt</code>.
  </footer>
</div>
<script>
function filterSection(input, sectionId) {{
  var q = (input.value || '').toLowerCase();
  var sec = document.getElementById(sectionId);
  if (!sec) return;
  sec.querySelectorAll('tbody tr').forEach(function(tr) {{
    tr.style.display = tr.textContent.toLowerCase().indexOf(q) !== -1 ? '' : 'none';
  }});
}}
</script>
</body>
</html>
"""


# ── Pure-Python Colourful OOXML (.docx) Reporter ──────────────────────────────

def _xml_safe(value: Any) -> str:
    cleaned = _XML_INVALID_RE.sub("", str(value if value is not None else ""))
    return (
        cleaned.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&apos;")
    )


def _docx_run(text: Any, *, bold: bool = False, color: str = "0F172A", size_half_pt: int = 18, mono: bool = False) -> str:
    font = "Consolas" if mono else "Calibri"
    b_tag = "<w:b/>" if bold else ""
    return (
        f'<w:r><w:rPr><w:rFonts w:ascii="{font}" w:hAnsi="{font}" w:cs="{font}"/>'
        f'{b_tag}<w:color w:val="{color}"/><w:sz w:val="{size_half_pt}"/><w:szCs w:val="{size_half_pt}"/>'
        f'</w:rPr><w:t xml:space="preserve">{_xml_safe(text)}</w:t></w:r>'
    )


def _docx_paragraph(runs_xml: str, *, space_before: int = 40, space_after: int = 80, bg_hex: str = "", border_bottom: str = "") -> str:
    shd = f'<w:shd w:val="clear" w:color="auto" w:fill="{bg_hex}"/>' if bg_hex else ""
    bdr = f'<w:pBdr><w:bottom w:val="single" w:sz="12" w:space="4" w:color="{border_bottom}"/></w:pBdr>' if border_bottom else ""
    return (
        f'<w:p><w:pPr><w:spacing w:before="{space_before}" w:after="{space_after}"/>{shd}{bdr}</w:pPr>'
        f"{runs_xml}</w:p>"
    )


def _docx_section_header(title: str, accent_hex: str) -> str:
    return _docx_paragraph(
        _docx_run(title, bold=True, color=accent_hex.lstrip("#"), size_half_pt=26),
        space_before=200,
        space_after=100,
        border_bottom=accent_hex.lstrip("#"),
    )


def _docx_sub_header(title: str) -> str:
    return _docx_paragraph(
        _docx_run(title, bold=True, color="1E293B", size_half_pt=21),
        space_before=130,
        space_after=60,
    )


def _docx_table(
    headers: Sequence[str],
    rows: Sequence[Sequence[Any]],
    *,
    col_widths_dxa: Sequence[int],
    tone_cols: Sequence[int] = (),
    mono_cols: Sequence[int] = (),
    empty_msg: str = "No records in this segment.",
) -> str:
    if not rows:
        return _docx_paragraph(_docx_run(empty_msg, color="64748B", size_half_pt=18), space_before=20, space_after=100)

    total_w = sum(col_widths_dxa)
    grid_xml = "".join(f'<w:gridCol w:w="{w}"/>' for w in col_widths_dxa)

    def _cell(content_xml: str, w_dxa: int, fill_hex: str = "") -> str:
        shd = f'<w:shd w:val="clear" w:color="auto" w:fill="{fill_hex}"/>' if fill_hex else ""
        return (
            f'<w:tc><w:tcPr><w:tcW w:w="{w_dxa}" w:type="dxa"/>{shd}'
            '<w:tcMar><w:top w:w="70" w:type="dxa"/><w:left w:w="100" w:type="dxa"/>'
            '<w:bottom w:w="70" w:type="dxa"/><w:right w:w="100" w:type="dxa"/></w:tcMar>'
            "</w:tcPr>"
            f"{content_xml}</w:tc>"
        )

    hdr_cells = "".join(
        _cell(
            _docx_paragraph(_docx_run(h, bold=True, color="FFFFFF", size_half_pt=17), space_before=10, space_after=10),
            w,
            fill_hex="1E293B",
        )
        for h, w in zip(headers, col_widths_dxa)
    )
    tr_xml = [f"<w:tr><w:trPr><w:tblHeader/><w:cantSplit/></w:trPr>{hdr_cells}</w:tr>"]

    for r_idx, row in enumerate(rows):
        default_bg = "F8FAFC" if r_idx % 2 == 1 else "FFFFFF"
        cells: List[str] = []
        for c_idx, (val, w) in enumerate(zip(row, col_widths_dxa)):
            if c_idx in tone_cols:
                tone = _tone_for_value(val)
                _, hex_bg, hex_fg, _ = _TONE_PALETTE[tone]
                cell_bg = hex_bg.lstrip("#")
                fg = hex_fg.lstrip("#")
                is_b = True
            else:
                cell_bg = default_bg
                fg = "0F172A"
                is_b = False
            run = _docx_run(val if val is not None else "", bold=is_b, color=fg, size_half_pt=16, mono=(c_idx in mono_cols))
            cells.append(_cell(_docx_paragraph(run, space_before=10, space_after=10), w, fill_hex=cell_bg))
        tr_xml.append(f'<w:tr><w:trPr><w:cantSplit/></w:trPr>{"".join(cells)}</w:tr>')

    return (
        f'<w:tbl><w:tblPr><w:tblW w:w="{total_w}" w:type="dxa"/><w:tblLayout w:type="fixed"/>'
        '<w:tblBorders>'
        '<w:top w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>'
        '<w:left w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>'
        '<w:bottom w:val="single" w:sz="6" w:space="0" w:color="94A3B8"/>'
        '<w:right w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>'
        '<w:insideH w:val="single" w:sz="4" w:space="0" w:color="E2E8F0"/>'
        '<w:insideV w:val="single" w:sz="4" w:space="0" w:color="E2E8F0"/>'
        "</w:tblBorders></w:tblPr>"
        f"<w:tblGrid>{grid_xml}</w:tblGrid>{''.join(tr_xml)}</w:tbl>"
    )


def build_docx_bytes(report_data: Dict[str, Any]) -> bytes:
    """Build a valid, colourful Landscape A4 OOXML .docx report without external dependencies."""
    ctx = _unpack_report(report_data)
    target = ctx["target"]
    company = ctx["company"]
    mode = ctx["mode"]
    generated_at = ctx["generated_at"]
    summary = ctx["summary"]
    resolved = ctx["resolved"]
    unresolved = ctx["unresolved"]
    wildcards = ctx["wildcards"]
    rejected = ctx["rejected"]
    company_domains = ctx["company_domains"]
    domain_hosts = ctx["domain_hosts"]
    takeover = ctx["takeover"]
    preflight = ctx["preflight"]
    tool_inv = ctx["tool_inventory"]
    avail_tools = tool_inv.get("available") or []
    missing_tools = tool_inv.get("missing") or []
    sens_findings = ctx["sens_findings"]
    js_secrets = ctx["js_secrets"]
    file_paths = ctx["file_paths"]
    recon = ctx["recon"]
    r_ctx = _extract_recon_rows(recon)
    alive_rows = ctx["alive_rows"]
    js_rows = ctx["js_rows"]
    company_eps = ctx["company_eps"]
    excluded_eps = ctx["excluded_eps"]
    detailed_eps = ctx["detailed_eps"]
    in_scope_eps = ctx["in_scope_eps"]
    ep_stats = ctx["ep_stats"]
    tool_counts = ctx["tool_counts"]
    src_counts = ctx["src_counts"]
    src_errors = ctx["src_errors"]
    dir_scan = ctx["dir_scan"]
    ds_findings = dir_scan.get("findings") or []
    ds_secrets = dir_scan.get("secrets_masked") or []
    ds_errors = dir_scan.get("errors") or []
    highlights = report_data.get("potentially_vulnerable_or_interesting")
    if highlights is None:
        highlights = build_juicy_highlights(report_data)

    parts: List[str] = []

    # Cover header block (navy background, cyan title + metadata)
    banner_tbl = (
        '<w:tbl><w:tblPr><w:tblW w:w="15360" w:type="dxa"/><w:tblLayout w:type="fixed"/>'
        '<w:tblBorders><w:bottom w:val="single" w:sz="24" w:space="0" w:color="06B6D4"/></w:tblBorders></w:tblPr>'
        '<w:tblGrid><w:gridCol w:w="15360"/></w:tblGrid>'
        '<w:tr><w:tc><w:tcPr><w:tcW w:w="15360" w:type="dxa"/><w:shd w:val="clear" w:color="auto" w:fill="0F172A"/>'
        '<w:tcMar><w:top w:w="220" w:type="dxa"/><w:left w:w="240" w:type="dxa"/><w:bottom w:w="220" w:type="dxa"/><w:right w:w="240" w:type="dxa"/></w:tcMar>'
        "</w:tcPr>"
        + _docx_paragraph(_docx_run("EndpointGalaxy Security Reconnaissance Report", bold=True, color="38BDF8", size_half_pt=36), space_before=0, space_after=60)
        + _docx_paragraph(
            _docx_run(
                f"Target: {target}   |   Mode: {mode}   |   Version: v{__version__}   |   Generated: {generated_at}"
                + (f"   |   Company: {company}" if company else ""),
                color="E2E8F0",
                size_half_pt=19,
            ),
            space_before=20,
            space_after=20,
        )
        + "</w:tc></w:tr></w:tbl>"
    )
    parts.append(banner_tbl)
    parts.append(_docx_paragraph(_docx_run(""), space_before=40, space_after=40))

    # Executive Summary KPI table
    parts.append(_docx_section_header("Executive Summary", "#0891B2"))
    parts.append(
        _docx_table(
            ["Metric", "Status / Value", "Metric", "Status / Value"],
            [
                ("Valid & DNS-Resolved Subdomains", summary.get("valid_resolved", 0), "In-Scope Endpoints", summary.get("in_scope_endpoints", 0)),
                ("Unresolved Valid Subdomains", summary.get("valid_unresolved", 0), "Company Endpoints", len(company_eps)),
                ("Potential Wildcards", summary.get("potential_wildcard", 0), "Out-of-Scope Excluded", len(excluded_eps)),
                ("Rejected Candidates", summary.get("rejected_candidates", 0), "Takeover Indicators", len(takeover)),
                ("Probed Hosts", len(domain_hosts), "Sensitive URL Findings", len(sens_findings)),
                ("Available External Tools", len(avail_tools), "JS Secrets / Keys Found", len(js_secrets)),
                ("Missing External Tools", len(missing_tools), "Mode", mode),
                ("Potentially Vulnerable / Interesting", len(highlights), "Critical / High", sum(1 for h in highlights if h.get("priority") in ("Critical", "High"))),
            ],
            col_widths_dxa=(4600, 3080, 4600, 3080),
            tone_cols=(1, 3),
        )
    )

    # Segment 0: Potentially Vulnerable or Interesting (prioritized top findings)
    sev_c = _highlight_severity_counts(highlights)
    parts.append(_docx_section_header(f"0. Potentially Vulnerable or Interesting ({len(highlights)})", "#DC2626"))
    parts.append(
        _docx_table(
            ["Critical", "High", "Medium", "Low", "Info"],
            [(
                f"Critical: {sev_c['Critical']}",
                f"High: {sev_c['High']}",
                f"Medium: {sev_c['Medium']}",
                f"Low: {sev_c['Low']}",
                f"Info: {sev_c['Info']}",
            )],
            col_widths_dxa=(3072, 3072, 3072, 3072, 3072),
            tone_cols=(0, 1, 2, 3, 4),
        )
    )
    parts.append(_docx_paragraph(_docx_run(""), space_before=10, space_after=20))
    parts.append(
        _docx_table(
            ["Priority", "Category", "Asset / Target", "Finding / Reason", "Section"],
            [
                (h.get("priority", ""), h.get("category", ""), h.get("target", ""), h.get("finding", ""), h.get("section", ""))
                for h in highlights[:250]
            ],
            col_widths_dxa=(1200, 2400, 3600, 5860, 2300),
            tone_cols=(0, 1),
            mono_cols=(2,),
            empty_msg="No high-signal vulnerable or interesting findings flagged.",
        )
    )
    if len(highlights) > 250:
        parts.append(_docx_paragraph(_docx_run(f"Showing top 250 of {len(highlights)} priority findings. Full list is available in report.html and report.json.", color="92400E", size_half_pt=16), space_before=20, space_after=60))

    # Segment 1: Preflight & Sources
    parts.append(_docx_section_header("1. Preflight, Discovery Sources & Diagnostics", "#2563EB"))
    parts.append(_docx_sub_header(f"1.0 External Tool Inventory (Available: {len(avail_tools)}, Missing: {len(missing_tools)})"))
    parts.append(
        _docx_table(
            ["External Tool", "Status"],
            [(t, "Available") for t in avail_tools] + [(t, "Missing") for t in missing_tools],
            col_widths_dxa=(7680, 7680),
            tone_cols=(1,),
            mono_cols=(0,),
            empty_msg="Tool inventory not recorded.",
        )
    )
    parts.append(_docx_sub_header("1.1 API Credential Preflight"))
    parts.append(
        _docx_table(
            ["Service", "Env Var", "Masked Key", "Status", "Enabled", "Detail"],
            [
                (
                    p.get("service", ""),
                    p.get("env_var", ""),
                    p.get("masked_key") or "--",
                    p.get("status", ""),
                    "Yes" if p.get("enabled_for_scan") else "No",
                    p.get("detail", ""),
                )
                for p in preflight
            ],
            col_widths_dxa=(2400, 2500, 1800, 2100, 1000, 5560),
            tone_cols=(3, 4),
            mono_cols=(1, 2),
            empty_msg="No API keys configured.",
        )
    )
    parts.append(_docx_sub_header("1.2 Discovery Source Counts & Warnings"))
    src_rows = [(k, "Subdomain", v) for k, v in sorted(src_counts.items())] + [
        (k, "Endpoint", v) for k, v in sorted(tool_counts.items())
    ]
    parts.append(_docx_table(["Source", "Phase", "Count"], src_rows, col_widths_dxa=(6000, 4680, 4680)))
    if src_errors:
        parts.append(
            _docx_table(
                ["Source", "Warning / Error"],
                [(k, v) for k, v in sorted(src_errors.items())],
                col_widths_dxa=(3200, 12160),
                tone_cols=(0,),
            )
        )

    # Segment 2: Domains & Subdomains
    parts.append(_docx_section_header("2. Domains & Subdomains (Segmented)", "#059669"))
    parts.append(_docx_sub_header(f"2.1 Valid & DNS-Resolved Subdomains ({len(resolved)})"))
    parts.append(
        _docx_table(
            ["Domain", "Scope", "HTTP", "Confidence", "IPs", "CNAMEs", "Sources"],
            [
                (
                    r.get("domain", ""),
                    r.get("scope", ""),
                    r.get("http_status") if r.get("http_status") is not None else "-",
                    r.get("confidence", ""),
                    ", ".join(r.get("resolved_ips") or []) or "-",
                    ", ".join(r.get("cname_targets") or []) or "-",
                    ", ".join(r.get("sources") or []),
                )
                for r in resolved
            ],
            col_widths_dxa=(3400, 1700, 900, 1300, 2500, 2360, 3200),
            tone_cols=(1, 2, 3),
            mono_cols=(0, 4, 5),
        )
    )

    parts.append(_docx_sub_header(f"2.2 Live Host HTTP Probe Results ({len(domain_hosts)})"))
    parts.append(
        _docx_table(
            ["Host", "Status", "Probe Result"],
            [(d.get("host", ""), d.get("status_label", ""), d.get("probe_status", "")) for d in domain_hosts],
            col_widths_dxa=(7680, 3840, 3840),
            tone_cols=(1, 2),
            mono_cols=(0,),
        )
    )

    parts.append(_docx_sub_header(f"2.3 Company-Associated Domains ({len(company_domains)})"))
    parts.append(
        _docx_table(
            ["Company Domain", "DNS", "HTTP", "IPs", "Sources"],
            [
                (
                    r.get("domain", ""),
                    r.get("dns_status", ""),
                    r.get("http_status") if r.get("http_status") is not None else "-",
                    ", ".join(r.get("resolved_ips") or []) or "-",
                    ", ".join(r.get("sources") or []),
                )
                for r in company_domains
            ],
            col_widths_dxa=(4200, 2000, 1200, 3200, 4760),
            tone_cols=(1, 2),
            mono_cols=(0, 3),
        )
    )

    parts.append(_docx_sub_header(f"2.4 Syntactically Valid — Unresolved ({len(unresolved)})"))
    parts.append(
        _docx_table(
            ["Domain", "DNS Status", "Sources"],
            [(r.get("domain", ""), r.get("dns_status", ""), ", ".join(r.get("sources") or [])) for r in unresolved],
            col_widths_dxa=(6400, 2600, 6360),
            tone_cols=(1,),
            mono_cols=(0,),
        )
    )

    parts.append(_docx_sub_header(f"2.5 Potential Wildcard Subdomains ({len(wildcards)})"))
    parts.append(
        _docx_table(
            ["Domain", "Wildcard Reason", "IPs", "Sources"],
            [
                (
                    r.get("domain", ""),
                    r.get("wildcard_reason", "") or "wildcard_dns",
                    ", ".join(r.get("resolved_ips") or []) or "-",
                    ", ".join(r.get("sources") or []),
                )
                for r in wildcards
            ],
            col_widths_dxa=(4000, 4400, 3200, 3760),
            tone_cols=(1,),
            mono_cols=(0, 2),
        )
    )

    parts.append(_docx_sub_header(f"2.6 Rejected / Invalid Candidates ({len(rejected)})"))
    parts.append(
        _docx_table(
            ["Raw Candidate", "Source", "Rejection Reason"],
            [(r.get("raw", ""), r.get("source", ""), r.get("reason", "")) for r in rejected],
            col_widths_dxa=(5200, 2400, 7760),
            tone_cols=(2,),
            mono_cols=(0,),
        )
    )

    # Segment 3: Takeover
    parts.append(_docx_section_header(f"3. Subdomain Takeover Indicators ({len(takeover)})", "#DC2626"))
    parts.append(
        _docx_table(
            ["Subdomain", "Confidence", "Provider", "CNAME Target", "HTTP", "Reason", "Remediation"],
            [
                (
                    t.get("subdomain", ""),
                    t.get("confidence", ""),
                    t.get("provider", ""),
                    t.get("cname_target", "") or "-",
                    t.get("http_status") if t.get("http_status") is not None else "-",
                    t.get("reason", ""),
                    t.get("remediation", ""),
                )
                for t in takeover
            ],
            col_widths_dxa=(2600, 1400, 1900, 2400, 800, 3200, 3060),
            tone_cols=(1, 4),
            mono_cols=(0, 3),
            empty_msg="No subdomain takeover indicators detected.",
        )
    )

    # Segment 4: Sensitive URLs
    parts.append(_docx_section_header(f"4. Context-Aware Sensitive URL Findings ({len(sens_findings)})", "#D97706"))
    parts.append(
        _docx_table(
            ["Category", "Confidence", "Score", "HTTP", "URL", "Reason"],
            [
                (
                    s.get("category", ""),
                    s.get("confidence", ""),
                    s.get("score", ""),
                    s.get("http_status") if s.get("http_status") is not None else "-",
                    s.get("url", ""),
                    s.get("reason", ""),
                )
                for s in sens_findings
            ],
            col_widths_dxa=(2800, 1300, 800, 800, 5600, 4060),
            tone_cols=(1, 3),
            mono_cols=(4,),
            empty_msg="No sensitive URLs identified.",
        )
    )

    # Segment 5: Multi-File Secrets, Keys & Extracted File Paths
    parts.append(_docx_section_header(f"5. File & JavaScript Secrets, Keys & Extracted File Paths ({len(js_secrets)} / {len(file_paths)})", "#BE123C"))
    parts.append(
        _docx_table(
            ["Severity", "Type", "Secret Type", "Masked Value", "Line", "File URL", "Context Snippet"],
            [
                (
                    j.get("severity", ""),
                    j.get("file_type", "js"),
                    j.get("secret_type", ""),
                    j.get("masked_value", ""),
                    j.get("line_number", ""),
                    j.get("url", ""),
                    j.get("context_snippet", ""),
                )
                for j in js_secrets
            ],
            col_widths_dxa=(1100, 900, 2500, 2100, 800, 3960, 4000),
            tone_cols=(0, 1),
            mono_cols=(3, 5, 6),
            empty_msg="No exposed API keys or secrets detected across scanned files.",
        )
    )
    parts.append(_docx_sub_header(f"5.2 Extracted File Paths & Internal Routes ({len(file_paths)})"))
    parts.append(
        _docx_table(
            ["Category", "Type", "Extracted File Path", "Line", "Source URL"],
            [
                (p.get("category", ""), p.get("file_type", ""), p.get("file_path", ""), p.get("line_number", ""), p.get("source_url", ""))
                for p in file_paths[:500]
            ],
            col_widths_dxa=(2400, 900, 5660, 800, 5600),
            tone_cols=(0, 1),
            mono_cols=(2, 4),
            empty_msg="No leaked OS/source/config file paths extracted.",
        )
    )

    # Segment 6: Endpoints
    parts.append(_docx_section_header("6. Endpoint Discovery & Classification", "#7C3AED"))
    parts.append(_docx_sub_header("6.1 Aggregation Summary"))
    parts.append(
        _docx_table(
            ["Aggregation Metric", "Count"],
            [(k.replace("_", " ").title(), v) for k, v in ep_stats.items()],
            col_widths_dxa=(8000, 7360),
        )
    )
    parts.append(_docx_sub_header(f"6.2 Live / Probed Endpoint Statuses (--alive) ({len(alive_rows)})"))
    parts.append(
        _docx_table(
            ["Status", "Probe State", "URL", "Error"],
            [(r.get("status_label", ""), r.get("probe_status", ""), r.get("url", ""), r.get("error", "")) for r in alive_rows],
            col_widths_dxa=(1600, 2200, 8560, 3000),
            tone_cols=(0, 1),
            mono_cols=(2,),
        )
    )
    parts.append(_docx_sub_header(f"6.3 JavaScript Assets ({len(js_rows)})"))
    parts.append(
        _docx_table(
            ["HTTP", "JavaScript URL", "Sources"],
            [
                (r.get("http_status") if r.get("http_status") is not None else "-", r.get("url", ""), ", ".join(r.get("sources") or []))
                for r in js_rows
            ],
            col_widths_dxa=(1200, 10200, 3960),
            tone_cols=(0,),
            mono_cols=(1,),
        )
    )
    parts.append(_docx_sub_header(f"6.4 Company-Candidate Endpoints ({len(company_eps)})"))
    parts.append(_docx_table(["Company-Candidate Endpoint URL"], [(u,) for u in company_eps], col_widths_dxa=(15360,), mono_cols=(0,)))

    parts.append(_docx_sub_header(f"6.5 Out-of-Scope Excluded URLs ({len(excluded_eps)})"))
    parts.append(_docx_table(["Excluded URL"], [(u,) for u in excluded_eps[:2500]], col_widths_dxa=(15360,), mono_cols=(0,)))

    ep_table_cap = 3000
    ep_rows = [
        (
            r.get("url", ""),
            r.get("scope_class", ""),
            r.get("http_status") if r.get("http_status") is not None else "-",
            r.get("first_seen") or "-",
            ", ".join(r.get("sources") or []),
        )
        for r in detailed_eps[:ep_table_cap]
    ]
    if not ep_rows and in_scope_eps:
        ep_rows = [(u, "in_scope", "-", "-", "-") for u in in_scope_eps[:ep_table_cap]]
    parts.append(_docx_sub_header(f"6.6 Endpoint Details ({len(detailed_eps or in_scope_eps)} total; full in-scope list also in all_endpoints.txt)"))
    parts.append(
        _docx_table(
            ["Endpoint URL", "Scope", "HTTP", "First Seen", "Sources"],
            ep_rows,
            col_widths_dxa=(8200, 1800, 900, 1800, 2660),
            tone_cols=(1, 2),
            mono_cols=(0,),
        )
    )

    # Segment 7 & 8: Extended Passive OSINT Recon & Active Nmap Port Scanning
    parts.append(_docx_section_header("7. Extended Passive OSINT & Attribution Recon", "#7C3AED"))
    parts.append(_docx_sub_header("7.1 WHOIS Lookup & Vulnerability Highlights"))
    parts.append(_docx_table(["WHOIS Field", "Value"], r_ctx["whois_meta"], col_widths_dxa=(3800, 11560), tone_cols=(0,), mono_cols=(1,), empty_msg="WHOIS lookup not run."))
    parts.append(_docx_table(["Severity", "WHOIS Check", "Detail"], r_ctx["whois_vulns"], col_widths_dxa=(1400, 3600, 10360), tone_cols=(0,), empty_msg="No WHOIS vulnerabilities highlighted."))

    parts.append(_docx_sub_header("7.2 DNS & MX Record Audit"))
    parts.append(_docx_table(["Type", "Records"], r_ctx["dns_rows"], col_widths_dxa=(1800, 13560), tone_cols=(0,), mono_cols=(1,), empty_msg="DNS/MX audit not run."))
    parts.append(_docx_table(["Severity", "DNS/MX Risk", "Detail"], r_ctx["dns_vulns"], col_widths_dxa=(1400, 3600, 10360), tone_cols=(0,), empty_msg="No DNS/MX configuration issues flagged."))

    parts.append(_docx_sub_header(f"7.3 Surface-Web Scraped Emails ({len(r_ctx['email_rows'])})"))
    parts.append(_docx_table(["Email Address", "Discovered At (Source / URL)", "Context"], r_ctx["email_rows"], col_widths_dxa=(4200, 6400, 4760), mono_cols=(0, 1), empty_msg="No emails discovered."))

    parts.append(_docx_sub_header(f"7.4 GitHub Recon — Repositories ({len(r_ctx['gh_repos'])}) & Secrets ({len(r_ctx['gh_secrets'])})"))
    parts.append(_docx_table(["Repository", "Lang", "Stars", "Discovery Source", "URL"], r_ctx["gh_repos"], col_widths_dxa=(3400, 1600, 1000, 2600, 6760), mono_cols=(0, 4), empty_msg="No GitHub repos discovered."))
    parts.append(_docx_table(["Tool", "Repository", "Secret Type", "Status", "Masked Value", "File"], [(g[0], g[1], g[2], g[3], g[4], g[5]) for g in r_ctx["gh_secrets"]], col_widths_dxa=(2000, 3000, 3200, 1500, 2860, 2800), tone_cols=(0, 3), mono_cols=(1, 4, 5), empty_msg="No secrets discovered in GitHub repositories."))

    parts.append(_docx_sub_header(f"7.5 Digital Media & Senior Management Disclosures ({len(r_ctx['mgmt_rows'])})"))
    parts.append(_docx_table(["Name", "Title", "Organization", "Source URL"], r_ctx["mgmt_rows"], col_widths_dxa=(3200, 4000, 2800, 5360), mono_cols=(3,), empty_msg="No senior management entries matched."))

    parts.append(_docx_section_header("8. Reverse IP, Shodan/Censys & Nmap Port Scanning", "#2563EB"))
    parts.append(_docx_sub_header(f"8.1 Reverse IP Enumeration ({len(r_ctx['rev_rows'])})"))
    parts.append(_docx_table(["IP", "PTR", "Known Hosts", "Co-Hosted (Ext.)", "Ports", "CVEs"], [(r[0], r[1], r[2], r[4], r[5], r[6]) for r in r_ctx["rev_rows"]], col_widths_dxa=(2100, 2800, 3200, 2800, 2200, 2260), mono_cols=(0, 1, 2, 4, 5), empty_msg="No Reverse IP records."))
    parts.append(_docx_sub_header(f"8.2 Shodan & Censys Services ({len(r_ctx['cloud_rows'])})"))
    parts.append(_docx_table(["Provider", "IP", "Hosts", "Ports", "CVEs", "Banner Info"], r_ctx["cloud_rows"], col_widths_dxa=(2200, 2000, 3000, 2200, 2500, 3460), tone_cols=(0,), mono_cols=(1, 3, 4), empty_msg="No Shodan/Censys services reported."))
    parts.append(_docx_sub_header(f"8.3 Nmap Port Scan (-p- -sS -Pn -n --min-rate 140 --open -sVC) ({len(r_ctx['port_rows'])})"))
    parts.append(_docx_table(["IP", "Host(s)", "Scan", "Port", "State", "Service", "Version", "Scripts"], r_ctx["port_rows"], col_widths_dxa=(1900, 2600, 1500, 1200, 900, 1700, 2760, 2800), tone_cols=(4,), mono_cols=(0, 1, 3, 6, 7), empty_msg=f"Nmap status: {r_ctx['port_status']} ({r_ctx['port_detail'] or 'no open ports'})"))

    # Segment 9: Extended Passive Red-Team Attack-Surface Analysis
    parts.append(_docx_section_header("9. Extended Passive Red-Team Attack-Surface Analysis", "#059669"))
    parts.append(_docx_sub_header(f"9.1 TLS / SSL Certificates ({len(r_ctx['tls_rows'])}) & Issues ({len(r_ctx['tls_issues'])})"))
    parts.append(_docx_table(["Host", "TLS", "Trust", "Issuer", "Expiry", "Days", "SANs"], r_ctx["tls_rows"], col_widths_dxa=(2600, 1200, 1200, 2400, 2200, 1000, 4760), tone_cols=(2,), mono_cols=(0, 6), empty_msg="No TLS handshakes recorded."))
    parts.append(_docx_table(["Severity", "Host", "Issue", "Detail"], r_ctx["tls_issues"], col_widths_dxa=(1400, 2600, 3400, 7960), tone_cols=(0,), mono_cols=(1,), empty_msg="No TLS issues flagged."))
    parts.append(_docx_sub_header(f"9.2 HTTP Security Headers, WAF & Tech Stack ({len(r_ctx['http_hosts'])})"))
    parts.append(_docx_table(["Host", "HTTP", "WAF / CDN", "Technologies", "Missing Headers"], r_ctx["http_hosts"], col_widths_dxa=(2600, 900, 2400, 4200, 5260), tone_cols=(1,), mono_cols=(0,), empty_msg="No HTTP header audits recorded."))
    parts.append(_docx_table(["Severity", "Host", "Issue", "Detail"], r_ctx["http_issues"], col_widths_dxa=(1400, 2600, 3400, 7960), tone_cols=(0,), mono_cols=(1,), empty_msg="No HTTP security header/cookie/CORS issues flagged."))
    parts.append(_docx_sub_header("9.3 Extended Email Auth (MTA-STS, TLS-RPT, BIMI, DKIM, SPF Depth)"))
    parts.append(_docx_table(["Control", "Result"], r_ctx["email_ext_meta"], col_widths_dxa=(3800, 11560), tone_cols=(1,), empty_msg="Extended email auth audit not run."))
    parts.append(_docx_table(["Severity", "Check", "Detail"], r_ctx["email_ext_issues"], col_widths_dxa=(1400, 3800, 10160), tone_cols=(0,), empty_msg="No extended email auth issues flagged."))
    parts.append(_docx_sub_header("9.4 SaaS, IdP / Entra ID Tenant & SRV Fingerprinting"))
    parts.append(_docx_table(["IdP Field", "Value"], r_ctx["idp_rows"], col_widths_dxa=(4000, 11360), mono_cols=(1,), empty_msg="No Entra ID / OIDC metadata found."))
    parts.append(_docx_table(["SaaS / Provider", "Evidence"], r_ctx["saas_rows"], col_widths_dxa=(4800, 10560), empty_msg="No SaaS TXT/MX fingerprints detected."))
    parts.append(_docx_table(["SRV Record", "Target"], r_ctx["srv_rows"], col_widths_dxa=(5200, 10160), mono_cols=(0, 1), empty_msg="No SRV records found."))
    parts.append(_docx_sub_header(f"9.5 BGP / ASN & Netblocks ({len(r_ctx['asn_rows'])})"))
    parts.append(_docx_table(["IP", "ASN", "Organization", "Prefix", "CC", "Hosts"], r_ctx["asn_rows"], col_widths_dxa=(2000, 1400, 4200, 2400, 900, 4460), mono_cols=(0, 1, 3, 5), empty_msg="No BGP/ASN summary records."))
    parts.append(_docx_sub_header(f"9.6 Passive Cloud Buckets ({len(r_ctx['bucket_rows'])}) & Workspace Links ({len(r_ctx['ws_rows'])})"))
    parts.append(_docx_table(["Provider", "Reference", "Source"], r_ctx["bucket_rows"], col_widths_dxa=(2400, 6600, 6360), tone_cols=(0,), mono_cols=(1,), empty_msg="No cloud bucket references found."))
    parts.append(_docx_table(["Service", "External URL", "Source"], r_ctx["ws_rows"], col_widths_dxa=(2400, 6800, 6160), tone_cols=(0,), mono_cols=(1,), empty_msg="No external workspace links found."))
    parts.append(_docx_sub_header(f"9.7 External Dev Footprint ({len(r_ctx['dev_rows'])}) & Well-Known Files ({len(r_ctx['wk_files'])})"))
    parts.append(_docx_table(["Platform", "Artifact", "URL", "Detail"], r_ctx["dev_rows"], col_widths_dxa=(1800, 3200, 6400, 3960), tone_cols=(0,), mono_cols=(1, 2), empty_msg="No external registry/GitLab/SwaggerHub artifacts found."))
    parts.append(_docx_table(["File / Item", "Status", "Detail"], r_ctx["wk_files"], col_widths_dxa=(3800, 1600, 9960), tone_cols=(1,), mono_cols=(0, 2), empty_msg="No well-known metadata files captured."))
    parts.append(_docx_sub_header("9.8 Social Profiles, High-Value Subdomains & OSINT Dorks"))
    parts.append(_docx_table(["Platform", "Profile URL", "Found On"], r_ctx["social_rows"], col_widths_dxa=(2200, 7000, 6160), tone_cols=(0,), mono_cols=(1,), empty_msg="No official social links extracted."))
    parts.append(_docx_table(["High-Value Subdomain", "Keywords"], r_ctx["hv_subs"], col_widths_dxa=(7680, 7680), mono_cols=(0,), empty_msg="No high-value naming patterns flagged."))
    parts.append(_docx_table(["Engine", "OSINT Pivot Query"], r_ctx["dork_rows"], col_widths_dxa=(3200, 12160), mono_cols=(1,), empty_msg="No OSINT pivots generated."))

    if dir_scan.get("enabled") or ds_findings:
        ds_tool = dir_scan.get("tool_used") or dir_scan.get("tool_requested") or "dir-scan"
        parts.append(_docx_section_header(f"10. Optional Directory Scanning ({ds_tool})", "#06B6D4"))
        parts.append(_docx_table(
            ["Directory Scan Field", "Value"],
            [
                ("Tool Requested / Used", f"{dir_scan.get('tool_requested') or '-'} / {dir_scan.get('tool_used') or '-'}"),
                ("Status", dir_scan.get("status") or "-"),
                ("Targets Scanned", len(dir_scan.get("targets_scanned") or [])),
                ("Findings", len(ds_findings)),
                ("Detail", dir_scan.get("detail") or "-"),
            ],
            col_widths_dxa=(4200, 11160),
            tone_cols=(1,),
        ))
        parts.append(_docx_sub_header(f"10.1 Discovered Paths ({len(ds_findings)})"))
        parts.append(_docx_table(
            ["Tool", "Status", "Size", "Content-Type", "Note", "URL"],
            [
                (
                    f.get("tool", ""),
                    f.get("status", 0),
                    f.get("size", 0),
                    f.get("content_type", "") or "-",
                    f.get("note", "") or "-",
                    f.get("url", ""),
                )
                for f in ds_findings
            ],
            col_widths_dxa=(1800, 900, 1000, 2100, 2200, 7360),
            tone_cols=(0, 1),
            mono_cols=(5,),
            empty_msg="No directory-scan paths discovered.",
        ))
        if ds_secrets:
            parts.append(_docx_sub_header(f"10.2 Masked Secrets ({len(ds_secrets)})"))
            parts.append(_docx_table(
                ["Secret Type", "Masked Value", "URL"],
                [(s.get("type", ""), s.get("masked_value", ""), s.get("url", "")) for s in ds_secrets],
                col_widths_dxa=(3200, 3400, 8760),
                tone_cols=(0,),
                mono_cols=(1, 2),
            ))
        if ds_errors:
            parts.append(_docx_sub_header("10.3 Warnings / Errors"))
            parts.append(_docx_table(["Error"], [(e,) for e in ds_errors], col_widths_dxa=(15360,)))

    body_xml = "".join(parts)
    document_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        f"<w:body>{body_xml}"
        '<w:sectPr><w:pgSz w:w="16838" w:h="11906" w:orient="landscape"/>'
        '<w:pgMar w:top="720" w:right="720" w:bottom="720" w:left="720" w:header="450" w:footer="450" w:gutter="0"/>'
        "</w:sectPr></w:body></w:document>"
    )

    content_types_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        '<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>'
        "</Types>"
    )

    rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
        "</Relationships>"
    )

    doc_rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
        "</Relationships>"
    )

    styles_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        '<w:docDefaults><w:rPrDefault><w:rPr>'
        '<w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:cs="Calibri"/>'
        '<w:sz w:val="20"/><w:szCs w:val="20"/>'
        "</w:rPr></w:rPrDefault></w:docDefaults>"
        '<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/></w:style>'
        "</w:styles>"
    )

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types_xml.encode("utf-8"))
        zf.writestr("_rels/.rels", rels_xml.encode("utf-8"))
        zf.writestr("word/_rels/document.xml.rels", doc_rels_xml.encode("utf-8"))
        zf.writestr("word/styles.xml", styles_xml.encode("utf-8"))
        zf.writestr("word/document.xml", document_xml.encode("utf-8"))
    return buf.getvalue()


# ── Pure-Python Multi-Page Colourful Vector PDF 1.4 Reporter ──────────────────

def _pdf_safe_text(value: Any) -> str:
    s = unicodedata.normalize("NFKD", str(value if value is not None else ""))
    out = []
    for ch in s:
        o = ord(ch)
        if 32 <= o <= 126:
            out.append(ch)
        elif ch in ("\n", "\r", "\t"):
            out.append(" ")
    return "".join(out)


def _pdf_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _wrap_pdf_text(text: Any, col_width_pt: float, font_size: float = 7.5, mono: bool = False) -> List[str]:
    clean = _pdf_safe_text(text).strip()
    if not clean:
        return ["-"]
    avg_char_w = font_size * (0.60 if mono else 0.50)
    max_chars = max(6, int((col_width_pt - 8.0) / avg_char_w))
    if len(clean) <= max_chars:
        return [clean]
    lines: List[str] = []
    cur = clean
    while len(cur) > max_chars:
        split_at = max(cur.rfind(" ", 1, max_chars), cur.rfind("/", 1, max_chars))
        if split_at <= 3:
            split_at = max_chars
        lines.append(cur[:split_at].rstrip())
        cur = cur[split_at:].lstrip()
    if cur:
        lines.append(cur)
    return lines[:8]


class _PdfReportBuilder:
    """Pure-Python multi-page Landscape A4 PDF 1.4 vector generator with RGB graphics."""

    WIDTH = 842.0
    HEIGHT = 595.0
    MARGIN_X = 32.0
    TOP_Y = 555.0
    BOTTOM_Y = 40.0

    def __init__(self, target: str):
        self.target = _pdf_safe_text(target)
        self.pages: List[List[str]] = []
        self.y = self.TOP_Y
        self._new_page(first=True)

    def _new_page(self, *, first: bool = False) -> None:
        self.pages.append([])
        self.y = self.TOP_Y
        if not first:
            # Subtle running header line on continuation pages
            self._rect(self.MARGIN_X, self.HEIGHT - 24.0, self.WIDTH - 2 * self.MARGIN_X, 1.0, (0.80, 0.85, 0.90))
            self._text(
                self.MARGIN_X,
                self.HEIGHT - 20.0,
                f"EndpointGalaxy Report :: {self.target}",
                font="F2",
                size=8.0,
                rgb=(0.25, 0.35, 0.48),
            )
            self.y = self.HEIGHT - 38.0

    def ensure_space(self, needed_h: float) -> bool:
        if self.y - needed_h < self.BOTTOM_Y:
            self._new_page(first=False)
            return True
        return False

    def _rect(self, x: float, y_top: float, w: float, h: float, rgb: Tuple[float, float, float]) -> None:
        y_bot = y_top - h
        self.pages[-1].append(f"{rgb[0]:.3f} {rgb[1]:.3f} {rgb[2]:.3f} rg {x:.2f} {y_bot:.2f} {w:.2f} {h:.2f} re f")

    def _stroke_rect(self, x: float, y_top: float, w: float, h: float, rgb: Tuple[float, float, float], lw: float = 0.6) -> None:
        y_bot = y_top - h
        self.pages[-1].append(f"{lw:.2f} w {rgb[0]:.3f} {rgb[1]:.3f} {rgb[2]:.3f} RG {x:.2f} {y_bot:.2f} {w:.2f} {h:.2f} re S")

    def _text(self, x: float, y_base: float, text: str, *, font: str = "F1", size: float = 8.5, rgb: Tuple[float, float, float] = (0.06, 0.09, 0.16)) -> None:
        safe = _pdf_escape(_pdf_safe_text(text))
        self.pages[-1].append(f"BT /{font} {size:.1f} Tf {rgb[0]:.3f} {rgb[1]:.3f} {rgb[2]:.3f} rg {x:.2f} {y_base:.2f} Td ({safe}) Tj ET")

    def draw_hero(self, title: str, subtitle: str) -> None:
        w = self.WIDTH - 2 * self.MARGIN_X
        self._rect(self.MARGIN_X, self.y, w, 58.0, (0.06, 0.09, 0.16))
        self._rect(self.MARGIN_X, self.y - 54.0, w, 4.0, (0.02, 0.71, 0.83))
        self._text(self.MARGIN_X + 16.0, self.y - 24.0, title, font="F2", size=17.0, rgb=(0.22, 0.74, 0.97))
        self._text(self.MARGIN_X + 16.0, self.y - 42.0, subtitle, font="F1", size=9.0, rgb=(0.88, 0.92, 0.96))
        self.y -= 70.0

    def draw_kpi_row(self, items: Sequence[Tuple[str, Any, Tuple[float, float, float]]]) -> None:
        self.ensure_space(52.0)
        usable_w = self.WIDTH - 2 * self.MARGIN_X
        gap = 8.0
        card_w = (usable_w - gap * (len(items) - 1)) / max(1, len(items))
        x = self.MARGIN_X
        for label, val, accent in items:
            self._rect(x, self.y, card_w, 42.0, (0.97, 0.98, 0.99))
            self._rect(x, self.y, card_w, 3.5, accent)
            self._stroke_rect(x, self.y, card_w, 42.0, (0.82, 0.86, 0.90), lw=0.5)
            self._text(x + 8.0, self.y - 21.0, str(val), font="F2", size=13.0, rgb=accent)
            self._text(x + 8.0, self.y - 34.0, label, font="F1", size=7.0, rgb=(0.35, 0.42, 0.50))
            x += card_w + gap
        self.y -= 54.0

    def draw_section_banner(self, title: str, accent: Tuple[float, float, float]) -> None:
        self.ensure_space(32.0)
        w = self.WIDTH - 2 * self.MARGIN_X
        self._rect(self.MARGIN_X, self.y, w, 22.0, (0.94, 0.96, 0.98))
        self._rect(self.MARGIN_X, self.y, 4.5, 22.0, accent)
        self._text(self.MARGIN_X + 12.0, self.y - 14.5, title, font="F2", size=11.0, rgb=accent)
        self.y -= 28.0

    def draw_sub_heading(self, title: str) -> None:
        self.ensure_space(20.0)
        self._text(self.MARGIN_X, self.y - 11.0, title, font="F2", size=9.2, rgb=(0.12, 0.16, 0.24))
        self.y -= 16.0

    def draw_table(
        self,
        headers: Sequence[str],
        rows: Sequence[Sequence[Any]],
        *,
        col_widths: Sequence[float],
        tone_cols: Sequence[int] = (),
        mono_cols: Sequence[int] = (),
        empty_msg: str = "No records in this segment.",
    ) -> None:
        if not rows:
            self.ensure_space(16.0)
            self._text(self.MARGIN_X + 6.0, self.y - 10.0, empty_msg, font="F1", size=8.0, rgb=(0.45, 0.52, 0.60))
            self.y -= 16.0
            return

        usable_w = sum(col_widths)
        hdr_h = 18.0
        line_h = 9.5

        def _draw_header() -> None:
            self._rect(self.MARGIN_X, self.y, usable_w, hdr_h, (0.12, 0.16, 0.24))
            cx = self.MARGIN_X
            for h_txt, cw in zip(headers, col_widths):
                self._text(cx + 4.0, self.y - 12.5, _wrap_pdf_text(h_txt, cw, 7.5)[0], font="F2", size=7.8, rgb=(1.0, 1.0, 1.0))
                cx += cw
            self.y -= hdr_h

        self.ensure_space(hdr_h + 18.0)
        _draw_header()

        for r_idx, row in enumerate(rows):
            wrapped_cols = [
                _wrap_pdf_text(val, cw, 7.3, mono=(c_idx in mono_cols))
                for c_idx, (val, cw) in enumerate(zip(row, col_widths))
            ]
            max_lines = max(len(c) for c in wrapped_cols)
            row_h = max(14.5, max_lines * line_h + 6.0)
            if self.ensure_space(row_h):
                _draw_header()

            if r_idx % 2 == 1:
                self._rect(self.MARGIN_X, self.y, usable_w, row_h, (0.97, 0.98, 0.99))
            self._stroke_rect(self.MARGIN_X, self.y, usable_w, row_h, (0.88, 0.90, 0.93), lw=0.35)

            cx = self.MARGIN_X
            for c_idx, (lines, cw) in enumerate(zip(wrapped_cols, col_widths)):
                if c_idx in tone_cols:
                    tone = _tone_for_value(row[c_idx])
                    rgb = _TONE_PALETTE[tone][3]
                    font_name = "F2"
                else:
                    rgb = (0.08, 0.11, 0.18)
                    font_name = "F3" if c_idx in mono_cols else "F1"
                ly = self.y - 10.5
                for line in lines:
                    self._text(cx + 4.0, ly, line, font=font_name, size=7.2, rgb=rgb)
                    ly -= line_h
                cx += cw
            self.y -= row_h
        self.y -= 8.0

    def to_bytes(self) -> bytes:
        total_pages = len(self.pages)
        page_streams: List[bytes] = []
        for idx, ops in enumerate(self.pages, start=1):
            footer = list(ops)
            footer.append(
                f"0.80 0.85 0.90 RG 0.6 w {self.MARGIN_X:.2f} 28.00 m {self.WIDTH - self.MARGIN_X:.2f} 28.00 l S"
            )
            footer.append(
                f"BT /F1 7.5 Tf 0.40 0.47 0.55 rg {self.MARGIN_X:.2f} 17.00 Td "
                f"({_pdf_escape(f'EndpointGalaxy v{__version__} - Authorized Reconnaissance Report')}) Tj ET"
            )
            footer.append(
                f"BT /F2 7.5 Tf 0.30 0.37 0.45 rg {self.WIDTH - 96.0:.2f} 17.00 Td "
                f"(Page {idx} of {total_pages}) Tj ET"
            )
            raw_stream = "\n".join(footer).encode("latin-1", errors="replace")
            page_streams.append(zlib.compress(raw_stream))

        objects: List[bytes] = []
        page_obj_nums = [6 + i * 2 for i in range(total_pages)]
        kids_str = " ".join(f"{n} 0 R" for n in page_obj_nums)

        objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
        objects.append(f"<< /Type /Pages /Kids [{kids_str}] /Count {total_pages} >>".encode("ascii"))
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")

        for i, comp in enumerate(page_streams):
            page_id = 6 + i * 2
            content_id = page_id + 1
            objects.append(
                (
                    f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {self.WIDTH:.0f} {self.HEIGHT:.0f}] "
                    f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> "
                    f"/Contents {content_id} 0 R >>"
                ).encode("ascii")
            )
            objects.append(
                f"<< /Length {len(comp)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
                + comp
                + b"\nendstream"
            )

        out = io.BytesIO()
        out.write(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets: List[int] = [0]
        for idx, obj_body in enumerate(objects, start=1):
            offsets.append(out.tell())
            out.write(f"{idx} 0 obj\n".encode("ascii"))
            out.write(obj_body)
            out.write(b"\nendobj\n")

        xref_pos = out.tell()
        out.write(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
        out.write(b"0000000000 65535 f \n")
        for off in offsets[1:]:
            out.write(f"{off:010d} 00000 n \n".encode("ascii"))
        out.write(
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
        )
        return out.getvalue()


def build_pdf_bytes(report_data: Dict[str, Any]) -> bytes:
    """Build a colourful, multi-page segmented PDF 1.4 reconnaissance report."""
    ctx = _unpack_report(report_data)
    target = ctx["target"]
    company = ctx["company"]
    mode = ctx["mode"]
    generated_at = ctx["generated_at"]
    summary = ctx["summary"]
    resolved = ctx["resolved"]
    unresolved = ctx["unresolved"]
    wildcards = ctx["wildcards"]
    rejected = ctx["rejected"]
    company_domains = ctx["company_domains"]
    domain_hosts = ctx["domain_hosts"]
    takeover = ctx["takeover"]
    preflight = ctx["preflight"]
    tool_inv = ctx["tool_inventory"]
    avail_tools = tool_inv.get("available") or []
    missing_tools = tool_inv.get("missing") or []
    sens_findings = ctx["sens_findings"]
    js_secrets = ctx["js_secrets"]
    file_paths = ctx["file_paths"]
    recon = ctx["recon"]
    r_ctx = _extract_recon_rows(recon)
    alive_rows = ctx["alive_rows"]
    js_rows = ctx["js_rows"]
    company_eps = ctx["company_eps"]
    excluded_eps = ctx["excluded_eps"]
    detailed_eps = ctx["detailed_eps"]
    in_scope_eps = ctx["in_scope_eps"]
    ep_stats = ctx["ep_stats"]
    tool_counts = ctx["tool_counts"]
    src_counts = ctx["src_counts"]
    src_errors = ctx["src_errors"]
    dir_scan = ctx["dir_scan"]
    ds_findings = dir_scan.get("findings") or []
    ds_secrets = dir_scan.get("secrets_masked") or []
    ds_errors = dir_scan.get("errors") or []
    highlights = report_data.get("potentially_vulnerable_or_interesting")
    if highlights is None:
        highlights = build_juicy_highlights(report_data)

    pdf = _PdfReportBuilder(target)
    sub_meta = f"Target: {target}  |  Mode: {mode}  |  Version: v{__version__}  |  Generated: {generated_at}" + (
        f"  |  Company: {company}" if company else ""
    )
    pdf.draw_hero("EndpointGalaxy Security Reconnaissance Report", sub_meta)

    pdf.draw_kpi_row([
        ("Resolved Subs", summary.get("valid_resolved", 0), _SECTION_COLORS["emerald"][1]),
        ("Unresolved", summary.get("valid_unresolved", 0), _SECTION_COLORS["amber"][1]),
        ("Wildcards", summary.get("potential_wildcard", 0), _SECTION_COLORS["violet"][1]),
        ("Rejected", summary.get("rejected_candidates", 0), _SECTION_COLORS["rose"][1]),
        ("Probed Hosts", len(domain_hosts), _SECTION_COLORS["blue"][1]),
        ("Takeovers", len(takeover), _SECTION_COLORS["rose"][1] if takeover else _SECTION_COLORS["emerald"][1]),
        ("Sensitive", len(sens_findings), _SECTION_COLORS["amber"][1]),
        ("JS Secrets", len(js_secrets), _SECTION_COLORS["rose"][1] if js_secrets else _SECTION_COLORS["emerald"][1]),
        ("Endpoints", summary.get("in_scope_endpoints", 0), _SECTION_COLORS["cyan"][1]),
    ])

    # Segment 0: Potentially Vulnerable or Interesting (prioritized top findings)
    sev_c = _highlight_severity_counts(highlights)
    pdf.draw_section_banner(f"0. Potentially Vulnerable or Interesting ({len(highlights)})", _SECTION_COLORS["rose"][1])
    pdf.draw_kpi_row([
        ("Critical", sev_c["Critical"], _TONE_PALETTE["danger"][3]),
        ("High", sev_c["High"], _SECTION_COLORS["rose"][1]),
        ("Medium", sev_c["Medium"], _SECTION_COLORS["amber"][1]),
        ("Low", sev_c["Low"], _SECTION_COLORS["cyan"][1]),
        ("Info", sev_c["Info"], _SECTION_COLORS["violet"][1]),
    ])
    pdf.draw_table(
        ["Priority", "Category", "Asset / Target", "Finding / Reason", "Section"],
        [
            (h.get("priority", ""), h.get("category", ""), h.get("target", ""), h.get("finding", ""), h.get("section", ""))
            for h in highlights[:200]
        ],
        col_widths=(60.0, 118.0, 185.0, 297.0, 118.0),
        tone_cols=(0, 1),
        mono_cols=(2,),
        empty_msg="No high-signal vulnerable or interesting findings flagged.",
    )
    if len(highlights) > 200:
        pdf.draw_sub_heading(f"Showing top 200 of {len(highlights)} priority findings (full list in report.html / report.json).")

    # Segment 1: Preflight & Sources
    pdf.draw_section_banner("1. Preflight, Discovery Sources & Diagnostics", _SECTION_COLORS["blue"][1])
    pdf.draw_sub_heading(f"1.0 External Tool Inventory (Available: {len(avail_tools)}, Missing: {len(missing_tools)})")
    pdf.draw_table(
        ["External Tool", "Status"],
        [(t, "Available") for t in avail_tools] + [(t, "Missing") for t in missing_tools],
        col_widths=(389.0, 389.0),
        tone_cols=(1,),
        mono_cols=(0,),
        empty_msg="Tool inventory not recorded.",
    )
    pdf.draw_sub_heading("1.1 API Credential Preflight")
    pdf.draw_table(
        ["Service", "Env Var", "Masked Key", "Status", "Enabled", "Detail"],
        [
            (
                p.get("service", ""),
                p.get("env_var", ""),
                p.get("masked_key") or "--",
                p.get("status", ""),
                "Yes" if p.get("enabled_for_scan") else "No",
                p.get("detail", ""),
            )
            for p in preflight
        ],
        col_widths=(125.0, 125.0, 85.0, 105.0, 50.0, 288.0),
        tone_cols=(3, 4),
        mono_cols=(1, 2),
        empty_msg="No API keys configured.",
    )
    pdf.draw_sub_heading("1.2 Source Counts & Errors")
    src_rows = [(k, "Subdomain", v) for k, v in sorted(src_counts.items())] + [
        (k, "Endpoint", v) for k, v in sorted(tool_counts.items())
    ]
    pdf.draw_table(["Source", "Phase", "Count"], src_rows, col_widths=(320.0, 220.0, 238.0))
    if src_errors:
        pdf.draw_table(
            ["Source", "Warning / Error"],
            [(k, v) for k, v in sorted(src_errors.items())],
            col_widths=(160.0, 618.0),
            tone_cols=(0,),
        )

    # Segment 2: Domains & Subdomains
    pdf.draw_section_banner("2. Domains & Subdomains (Segmented)", _SECTION_COLORS["emerald"][1])
    pdf.draw_sub_heading(f"2.1 Valid & DNS-Resolved Subdomains ({len(resolved)})")
    pdf.draw_table(
        ["Domain", "Scope", "HTTP", "Confidence", "IPs", "CNAMEs", "Sources"],
        [
            (
                r.get("domain", ""),
                r.get("scope", ""),
                r.get("http_status") if r.get("http_status") is not None else "-",
                r.get("confidence", ""),
                ", ".join(r.get("resolved_ips") or []) or "-",
                ", ".join(r.get("cname_targets") or []) or "-",
                ", ".join(r.get("sources") or []),
            )
            for r in resolved
        ],
        col_widths=(175.0, 85.0, 42.0, 66.0, 125.0, 120.0, 165.0),
        tone_cols=(1, 2, 3),
        mono_cols=(0, 4, 5),
    )

    pdf.draw_sub_heading(f"2.2 Live Host HTTP Probe Results ({len(domain_hosts)})")
    pdf.draw_table(
        ["Host", "Status Label", "Probe Detail"],
        [(d.get("host", ""), d.get("status_label", ""), d.get("probe_status", "")) for d in domain_hosts],
        col_widths=(390.0, 180.0, 208.0),
        tone_cols=(1, 2),
        mono_cols=(0,),
    )

    pdf.draw_sub_heading(f"2.3 Company-Associated Domains ({len(company_domains)})")
    pdf.draw_table(
        ["Company Domain", "DNS", "HTTP", "IPs", "Sources"],
        [
            (
                r.get("domain", ""),
                r.get("dns_status", ""),
                r.get("http_status") if r.get("http_status") is not None else "-",
                ", ".join(r.get("resolved_ips") or []) or "-",
                ", ".join(r.get("sources") or []),
            )
            for r in company_domains
        ],
        col_widths=(210.0, 90.0, 50.0, 178.0, 250.0),
        tone_cols=(1, 2),
        mono_cols=(0, 3),
    )

    pdf.draw_sub_heading(f"2.4 Syntactically Valid - Unresolved ({len(unresolved)})")
    pdf.draw_table(
        ["Domain", "DNS Status", "Sources"],
        [(r.get("domain", ""), r.get("dns_status", ""), ", ".join(r.get("sources") or [])) for r in unresolved],
        col_widths=(320.0, 130.0, 328.0),
        tone_cols=(1,),
        mono_cols=(0,),
    )

    pdf.draw_sub_heading(f"2.5 Potential Wildcard Subdomains ({len(wildcards)})")
    pdf.draw_table(
        ["Domain", "Reason", "IPs", "Sources"],
        [
            (
                r.get("domain", ""),
                r.get("wildcard_reason", "") or "wildcard_dns",
                ", ".join(r.get("resolved_ips") or []) or "-",
                ", ".join(r.get("sources") or []),
            )
            for r in wildcards
        ],
        col_widths=(200.0, 220.0, 158.0, 200.0),
        tone_cols=(1,),
        mono_cols=(0, 2),
    )

    pdf.draw_sub_heading(f"2.6 Rejected / Invalid Candidates ({len(rejected)})")
    pdf.draw_table(
        ["Raw Candidate", "Source", "Rejection Reason"],
        [(r.get("raw", ""), r.get("source", ""), r.get("reason", "")) for r in rejected],
        col_widths=(260.0, 120.0, 398.0),
        tone_cols=(2,),
        mono_cols=(0,),
    )

    # Segment 3: Takeover
    pdf.draw_section_banner(f"3. Subdomain Takeover Indicators ({len(takeover)})", _SECTION_COLORS["rose"][1])
    pdf.draw_table(
        ["Subdomain", "Confidence", "Provider", "CNAME Target", "HTTP", "Reason", "Remediation"],
        [
            (
                t.get("subdomain", ""),
                t.get("confidence", ""),
                t.get("provider", ""),
                t.get("cname_target", "") or "-",
                t.get("http_status") if t.get("http_status") is not None else "-",
                t.get("reason", ""),
                t.get("remediation", ""),
            )
            for t in takeover
        ],
        col_widths=(135.0, 70.0, 95.0, 125.0, 42.0, 165.0, 146.0),
        tone_cols=(1, 4),
        mono_cols=(0, 3),
        empty_msg="No subdomain takeover indicators detected.",
    )

    # Segment 4: Sensitive URLs
    pdf.draw_section_banner(f"4. Context-Aware Sensitive URL Findings ({len(sens_findings)})", _SECTION_COLORS["amber"][1])
    pdf.draw_table(
        ["Category", "Confidence", "Score", "HTTP", "URL", "Reason"],
        [
            (
                s.get("category", ""),
                s.get("confidence", ""),
                s.get("score", ""),
                s.get("http_status") if s.get("http_status") is not None else "-",
                s.get("url", ""),
                s.get("reason", ""),
            )
            for s in sens_findings
        ],
        col_widths=(130.0, 68.0, 42.0, 42.0, 290.0, 206.0),
        tone_cols=(1, 3),
        mono_cols=(4,),
        empty_msg="No sensitive URLs identified.",
    )

    # Segment 5: File & JavaScript Secrets, Keys & Extracted File Paths
    pdf.draw_section_banner(f"5. Secrets, Keys & Extracted File Paths ({len(js_secrets)} / {len(file_paths)})", _SECTION_COLORS["rose"][1])
    pdf.draw_table(
        ["Severity", "Type", "Secret Type", "Masked Value", "Line", "File URL", "Context Snippet"],
        [
            (
                j.get("severity", ""),
                j.get("file_type", "js"),
                j.get("secret_type", ""),
                j.get("masked_value", ""),
                j.get("line_number", ""),
                j.get("url", ""),
                j.get("context_snippet", ""),
            )
            for j in js_secrets
        ],
        col_widths=(54.0, 42.0, 122.0, 102.0, 34.0, 214.0, 210.0),
        tone_cols=(0, 1),
        mono_cols=(3, 5, 6),
        empty_msg="No exposed API keys or secrets detected across scanned files.",
    )
    pdf.draw_sub_heading(f"5.2 Extracted Internal File Paths & Routes ({len(file_paths)})")
    pdf.draw_table(
        ["Category", "Type", "Extracted File Path", "Line", "Source URL"],
        [
            (p.get("category", ""), p.get("file_type", ""), p.get("file_path", ""), p.get("line_number", ""), p.get("source_url", ""))
            for p in file_paths[:400]
        ],
        col_widths=(125.0, 48.0, 275.0, 40.0, 290.0),
        tone_cols=(0, 1),
        mono_cols=(2, 4),
        empty_msg="No internal/OS/config file paths extracted.",
    )

    # Segment 6: Endpoints
    pdf.draw_section_banner("6. Endpoint Discovery & Classification", _SECTION_COLORS["violet"][1])
    pdf.draw_sub_heading("6.1 Aggregation Summary")
    pdf.draw_table(
        ["Aggregation Metric", "Count"],
        [(k.replace("_", " ").title(), v) for k, v in ep_stats.items()],
        col_widths=(400.0, 378.0),
    )
    pdf.draw_sub_heading(f"6.2 Live / Probed Endpoint Statuses (--alive) ({len(alive_rows)})")
    pdf.draw_table(
        ["Status", "Probe State", "URL", "Error"],
        [(r.get("status_label", ""), r.get("probe_status", ""), r.get("url", ""), r.get("error", "")) for r in alive_rows],
        col_widths=(78.0, 110.0, 440.0, 150.0),
        tone_cols=(0, 1),
        mono_cols=(2,),
    )
    pdf.draw_sub_heading(f"6.3 JavaScript Assets ({len(js_rows)})")
    pdf.draw_table(
        ["HTTP", "JavaScript URL", "Sources"],
        [
            (r.get("http_status") if r.get("http_status") is not None else "-", r.get("url", ""), ", ".join(r.get("sources") or []))
            for r in js_rows
        ],
        col_widths=(55.0, 520.0, 203.0),
        tone_cols=(0,),
        mono_cols=(1,),
    )
    pdf.draw_sub_heading(f"6.4 Company-Candidate Endpoints ({len(company_eps)})")
    pdf.draw_table(["Company-Candidate Endpoint URL"], [(u,) for u in company_eps], col_widths=(778.0,), mono_cols=(0,))
    pdf.draw_sub_heading(f"6.5 Out-of-Scope Excluded URLs ({len(excluded_eps)})")
    pdf.draw_table(["Excluded URL"], [(u,) for u in excluded_eps[:2500]], col_widths=(778.0,), mono_cols=(0,))

    pdf_ep_cap = 2500
    ep_rows = [
        (
            r.get("url", ""),
            r.get("scope_class", ""),
            r.get("http_status") if r.get("http_status") is not None else "-",
            r.get("first_seen") or "-",
            ", ".join(r.get("sources") or []),
        )
        for r in detailed_eps[:pdf_ep_cap]
    ]
    if not ep_rows and in_scope_eps:
        ep_rows = [(u, "in_scope", "-", "-", "-") for u in in_scope_eps[:pdf_ep_cap]]
    pdf.draw_sub_heading(f"6.6 Endpoint Details ({len(detailed_eps or in_scope_eps)} total; full in-scope URLs also in all_endpoints.txt)")
    pdf.draw_table(
        ["Endpoint URL", "Scope", "HTTP", "First Seen", "Sources"],
        ep_rows,
        col_widths=(415.0, 95.0, 48.0, 88.0, 132.0),
        tone_cols=(1, 2),
        mono_cols=(0,),
    )

    # Segments 7 & 8: Passive OSINT & Nmap Port Scanning
    pdf.draw_section_banner("7. Extended Passive OSINT & Attribution Recon", _SECTION_COLORS["violet"][1])
    pdf.draw_sub_heading("7.1 WHOIS Lookup & Highlighted Risks")
    pdf.draw_table(["WHOIS Field", "Value"], r_ctx["whois_meta"], col_widths=(180.0, 598.0), tone_cols=(0,), mono_cols=(1,), empty_msg="WHOIS check not executed.")
    pdf.draw_table(["Severity", "WHOIS Check", "Detail"], r_ctx["whois_vulns"], col_widths=(72.0, 190.0, 516.0), tone_cols=(0,), empty_msg="No WHOIS vulnerabilities highlighted.")

    pdf.draw_sub_heading("7.2 DNS & MX Record Audit")
    pdf.draw_table(["Type", "Records"], r_ctx["dns_rows"], col_widths=(88.0, 690.0), tone_cols=(0,), mono_cols=(1,), empty_msg="DNS/MX audit not executed.")
    pdf.draw_table(["Severity", "DNS/MX Risk", "Detail"], r_ctx["dns_vulns"], col_widths=(72.0, 190.0, 516.0), tone_cols=(0,), empty_msg="No DNS/MX configuration risks flagged.")

    pdf.draw_sub_heading(f"7.3 Surface-Web Scraped Emails ({len(r_ctx['email_rows'])})")
    pdf.draw_table(["Email Address", "Discovered At (Source / URL)", "Context"], r_ctx["email_rows"], col_widths=(210.0, 320.0, 248.0), mono_cols=(0, 1), empty_msg="No surface-web emails scraped.")

    pdf.draw_sub_heading(f"7.4 GitHub Recon — Repos ({len(r_ctx['gh_repos'])}) & Secrets ({len(r_ctx['gh_secrets'])})")
    pdf.draw_table(["Repository", "Lang", "Stars", "Discovery Source", "URL"], r_ctx["gh_repos"], col_widths=(170.0, 80.0, 48.0, 130.0, 350.0), mono_cols=(0, 4), empty_msg="No company GitHub repositories found.")
    pdf.draw_table(["Tool", "Repository", "Secret Type", "Status", "Masked Value", "File"], [(g[0], g[1], g[2], g[3], g[4], g[5]) for g in r_ctx["gh_secrets"]], col_widths=(95.0, 155.0, 165.0, 80.0, 145.0, 138.0), tone_cols=(0, 3), mono_cols=(1, 4, 5), empty_msg="No GitHub repository secrets discovered.")

    pdf.draw_sub_heading(f"7.5 Senior Management Disclosures ({len(r_ctx['mgmt_rows'])})")
    pdf.draw_table(["Name", "Role / Title", "Organization", "Source URL"], r_ctx["mgmt_rows"], col_widths=(160.0, 210.0, 130.0, 278.0), mono_cols=(3,), empty_msg="No public senior management entries matched.")

    pdf.draw_section_banner("8. Reverse IP, Shodan/Censys & Nmap Port Scanning", _SECTION_COLORS["blue"][1])
    pdf.draw_sub_heading(f"8.1 Reverse IP & Shodan/Censys Services ({len(r_ctx['rev_rows'])} / {len(r_ctx['cloud_rows'])})")
    pdf.draw_table(["IP", "PTR", "Known Hosts", "Co-Hosted", "Passive Ports", "CVEs"], [(r[0], r[1], r[2], r[4], r[5], r[6]) for r in r_ctx["rev_rows"]], col_widths=(105.0, 140.0, 165.0, 140.0, 110.0, 118.0), mono_cols=(0, 1, 2, 4, 5), empty_msg="No Reverse IP records.")
    pdf.draw_table(["Provider", "IP", "Hosts", "Ports", "CVEs", "Banner Info"], r_ctx["cloud_rows"], col_widths=(110.0, 100.0, 150.0, 110.0, 128.0, 180.0), tone_cols=(0,), mono_cols=(1, 3, 4), empty_msg="No Shodan / Censys service entries.")

    pdf.draw_sub_heading(f"8.2 Nmap Port Scan (-p- -sS -Pn -n --min-rate 140 --open -sVC) ({len(r_ctx['port_rows'])})")
    pdf.draw_table(["IP", "Host(s)", "Scan", "Port", "State", "Service", "Version", "Scripts"], r_ctx["port_rows"], col_widths=(98.0, 132.0, 75.0, 62.0, 46.0, 86.0, 138.0, 141.0), tone_cols=(4,), mono_cols=(0, 1, 3, 6, 7), empty_msg=f"Nmap status: {r_ctx['port_status']} ({r_ctx['port_detail'] or 'no open ports'})")

    # Segment 9: Extended Passive Red-Team Attack-Surface Analysis
    pdf.draw_section_banner("9. Extended Passive Red-Team Attack-Surface Analysis", _SECTION_COLORS["emerald"][1])
    pdf.draw_sub_heading(f"9.1 TLS / SSL Certificates ({len(r_ctx['tls_rows'])}) & Issues ({len(r_ctx['tls_issues'])})")
    pdf.draw_table(["Host", "TLS", "Trust", "Issuer", "Expiry", "Days", "SANs"], r_ctx["tls_rows"], col_widths=(140.0, 70.0, 65.0, 140.0, 90.0, 60.0, 213.0), tone_cols=(2,), mono_cols=(0, 6), empty_msg="No TLS handshakes recorded.")
    pdf.draw_table(["Severity", "Host", "Issue", "Detail"], r_ctx["tls_issues"], col_widths=(70.0, 110.0, 180.0, 418.0), tone_cols=(0,), mono_cols=(1,), empty_msg="No TLS issues flagged.")
    pdf.draw_sub_heading(f"9.2 HTTP Security Headers, WAF & Tech Stack ({len(r_ctx['http_hosts'])})")
    pdf.draw_table(["Host", "HTTP", "WAF / CDN", "Technologies", "Missing Headers"], r_ctx["http_hosts"], col_widths=(135.0, 48.0, 180.0, 180.0, 235.0), tone_cols=(1,), mono_cols=(0,), empty_msg="No HTTP header audits recorded.")
    pdf.draw_table(["Severity", "Host", "Issue", "Detail"], r_ctx["http_issues"], col_widths=(70.0, 110.0, 190.0, 408.0), tone_cols=(0,), mono_cols=(1,), empty_msg="No HTTP security header/cookie/CORS issues flagged.")
    pdf.draw_sub_heading("9.3 Extended Email Auth (MTA-STS, TLS-RPT, BIMI, DKIM, SPF Depth)")
    pdf.draw_table(["Control", "Result"], r_ctx["email_ext_meta"], col_widths=(180.0, 598.0), tone_cols=(1,), empty_msg="Extended email auth audit not run.")
    pdf.draw_table(["Severity", "Check", "Detail"], r_ctx["email_ext_issues"], col_widths=(70.0, 190.0, 518.0), tone_cols=(0,), empty_msg="No extended email auth issues flagged.")
    pdf.draw_sub_heading("9.4 SaaS, IdP / Entra ID Tenant & SRV Fingerprinting")
    pdf.draw_table(["IdP Field", "Value"], r_ctx["idp_rows"], col_widths=(180.0, 598.0), mono_cols=(1,), empty_msg="No Entra ID / OIDC metadata found.")
    pdf.draw_table(["SaaS / Provider", "Evidence"], r_ctx["saas_rows"], col_widths=(240.0, 538.0), empty_msg="No SaaS TXT/MX fingerprints detected.")
    pdf.draw_table(["SRV Record", "Target"], r_ctx["srv_rows"], col_widths=(260.0, 518.0), mono_cols=(0, 1), empty_msg="No SRV records found.")
    pdf.draw_sub_heading(f"9.5 BGP / ASN & Netblocks ({len(r_ctx['asn_rows'])})")
    pdf.draw_table(["IP", "ASN", "Organization", "Prefix", "CC", "Hosts"], r_ctx["asn_rows"], col_widths=(95.0, 70.0, 210.0, 115.0, 50.0, 238.0), mono_cols=(0, 1, 3, 5), empty_msg="No BGP/ASN summary records.")
    pdf.draw_sub_heading(f"9.6 Passive Cloud Buckets ({len(r_ctx['bucket_rows'])}) & Workspace Links ({len(r_ctx['ws_rows'])})")
    pdf.draw_table(["Provider", "Reference", "Source"], r_ctx["bucket_rows"], col_widths=(130.0, 280.0, 368.0), tone_cols=(0,), mono_cols=(1,), empty_msg="No cloud bucket references found.")
    pdf.draw_table(["Service", "External URL", "Source"], r_ctx["ws_rows"], col_widths=(130.0, 280.0, 368.0), tone_cols=(0,), mono_cols=(1,), empty_msg="No external workspace links found.")
    pdf.draw_sub_heading(f"9.7 External Dev Footprint ({len(r_ctx['dev_rows'])}) & Well-Known Files ({len(r_ctx['wk_files'])})")
    pdf.draw_table(["Platform", "Artifact", "URL", "Detail"], r_ctx["dev_rows"], col_widths=(100.0, 190.0, 310.0, 178.0), tone_cols=(0,), mono_cols=(1, 2), empty_msg="No external registry/GitLab/SwaggerHub artifacts found.")
    pdf.draw_table(["File / Item", "Status", "Detail"], r_ctx["wk_files"], col_widths=(190.0, 80.0, 508.0), tone_cols=(1,), mono_cols=(0, 2), empty_msg="No well-known metadata files captured.")
    pdf.draw_sub_heading("9.8 Social Profiles, High-Value Subdomains & OSINT Dorks")
    pdf.draw_table(["Platform", "Profile URL", "Found On"], r_ctx["social_rows"], col_widths=(120.0, 330.0, 328.0), tone_cols=(0,), mono_cols=(1,), empty_msg="No official social links extracted.")
    pdf.draw_table(["High-Value Subdomain", "Keywords"], r_ctx["hv_subs"], col_widths=(360.0, 418.0), mono_cols=(0,), empty_msg="No high-value naming patterns flagged.")
    pdf.draw_table(["Engine", "OSINT Pivot Query"], r_ctx["dork_rows"], col_widths=(150.0, 628.0), mono_cols=(1,), empty_msg="No OSINT pivots generated.")

    if dir_scan.get("enabled") or ds_findings:
        ds_tool = dir_scan.get("tool_used") or dir_scan.get("tool_requested") or "dir-scan"
        pdf.draw_section_banner(f"10. Optional Directory Scanning ({ds_tool})", _SECTION_COLORS["cyan"][1])
        pdf.draw_table(
            ["Directory Scan Field", "Value"],
            [
                ("Tool Requested / Used", f"{dir_scan.get('tool_requested') or '-'} / {dir_scan.get('tool_used') or '-'}"),
                ("Status", dir_scan.get("status") or "-"),
                ("Targets Scanned", len(dir_scan.get("targets_scanned") or [])),
                ("Findings", len(ds_findings)),
                ("Detail", dir_scan.get("detail") or "-"),
            ],
            col_widths=(200.0, 578.0),
            tone_cols=(1,),
        )
        pdf.draw_sub_heading(f"10.1 Discovered Paths ({len(ds_findings)})")
        pdf.draw_table(
            ["Tool", "Status", "Size", "Content-Type", "Note", "URL"],
            [
                (
                    f.get("tool", ""),
                    f.get("status", 0),
                    f.get("size", 0),
                    f.get("content_type", "") or "-",
                    f.get("note", "") or "-",
                    f.get("url", ""),
                )
                for f in ds_findings
            ],
            col_widths=(85.0, 48.0, 56.0, 105.0, 104.0, 380.0),
            tone_cols=(0, 1),
            mono_cols=(5,),
            empty_msg="No directory-scan paths discovered.",
        )
        if ds_secrets:
            pdf.draw_sub_heading(f"10.2 Masked Secrets ({len(ds_secrets)})")
            pdf.draw_table(
                ["Secret Type", "Masked Value", "URL"],
                [(s.get("type", ""), s.get("masked_value", ""), s.get("url", "")) for s in ds_secrets],
                col_widths=(160.0, 180.0, 438.0),
                tone_cols=(0,),
                mono_cols=(1, 2),
            )
        if ds_errors:
            pdf.draw_sub_heading("10.3 Warnings / Errors")
            pdf.draw_table(["Error"], [(e,) for e in ds_errors], col_widths=(778.0,))
    return pdf.to_bytes()


def write_all_reports(base_out: Path, report_data: Dict[str, Any]) -> Dict[str, Path]:
    """Atomically write segmented colourful HTML, DOCX, and PDF reports to `base_out`."""
    base_out.mkdir(parents=True, exist_ok=True)
    html_path = atomic_write_text(base_out / "report.html", render_html_report(report_data))
    docx_path = atomic_write_bytes(base_out / "report.docx", build_docx_bytes(report_data))
    pdf_path = atomic_write_bytes(base_out / "report.pdf", build_pdf_bytes(report_data))
    return {
        "HTML Report": html_path,
        "DOCX Report": docx_path,
        "PDF Report": pdf_path,
    }
