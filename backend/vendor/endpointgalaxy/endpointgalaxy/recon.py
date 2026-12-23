"""Comprehensive OSINT passive/active recon & Nmap port-scanning engine."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import tempfile
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import quote as url_quote
from urllib.parse import urlparse

from .config import get_managed_tools_dir
from .dns_engine import MultiResolver, _DNSPYTHON_AVAILABLE
from .js_secrets import _mask_found_secret, scan_file_content
from .models import DnsStatus
from .passive_redteam import run_extended_passive_redteam_checks
from .utils import (
    COLORS,
    DiagnosticLogger,
    SubprocessOutcome,
    find_executable,
    http_request_with_retry,
    run_subprocess_detailed,
)
from .validation import is_in_scope, looks_like_filename_noise, validate_and_normalize_domain

_EMAIL_RE = re.compile(r"\b([A-Za-z0-9][A-Za-z0-9._%+\-]{0,63}@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24})\b")
_IGNORE_EMAIL_EXTS = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".css", ".js", ".woff", ".woff2", ".ttf", ".map", ".mp4")
_PLACEHOLDER_EMAIL_DOMAINS = {"example.com", "example.org", "example.net", "test.com", "localhost", "domain.com", "email.com", "yourcompany.com", "sentry.io", "wixpress.com"}

_MGMT_TITLE_RE = re.compile(
    r"\b(?:Chief Executive Officer|Chief Technology Officer|Chief Information Security Officer|"
    r"Chief Financial Officer|Chief Operating Officer|Chief Information Officer|Chief Security Officer|"
    r"Chief Product Officer|Chief Revenue Officer|Chief Marketing Officer|"
    r"CEO|CTO|CISO|CFO|COO|CIO|CSO|CMO|CRO|Co-Founder|Founder|Managing Director|"
    r"President|Vice President|Senior Vice President|SVP|EVP|VP of [A-Za-z &/-]{2,35}|"
    r"Head of [A-Za-z &/-]{2,35}|Chairman|Board Member|Executive Director)\b",
    re.I,
)
_NAME_CLEAN_RE = re.compile(r"^[A-Z][A-Za-z'.\-]{1,24}(?:\s+[A-Z][A-Za-z'.\-]{1,24}){1,3}$")


# ── WHOIS Lookup & Vulnerability Audit ────────────────────────────────────────

def _parse_iso_datetime(raw: str) -> Optional[datetime]:
    txt = (raw or "").strip()
    if not txt:
        return None
    # Strip trailing timezone names or normalize Z
    txt = re.sub(r"\s+UTC$", "Z", txt, flags=re.I)
    for fmt in (
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S.%fZ",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d",
        "%d-%b-%Y",
        "%Y.%m.%d",
        "%Y/%m/%d",
    ):
        try:
            dt = datetime.strptime(txt[:26].rstrip("Z") + ("Z" if fmt.endswith("Z") else ""), fmt)
            return dt.replace(tzinfo=timezone.utc)
        except Exception:
            continue
    try:
        iso = txt.replace("Z", "+00:00")
        dt = datetime.fromisoformat(iso)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return None


def _socket_whois_query(server: str, query: str, timeout: float = 8.0) -> str:
    """Query a TCP port 43 WHOIS server cleanly with bounded response size."""
    chunks: List[bytes] = []
    total = 0
    with socket.create_connection((server, 43), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall((query + "\r\n").encode("utf-8", errors="ignore"))
        while total < 128 * 1024:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
            total += len(data)
    return b"".join(chunks).decode("utf-8", errors="replace")


def _default_whois_port43(domain: str, timeout: float = 8.0) -> str:
    try:
        iana_txt = _socket_whois_query("whois.iana.org", domain, timeout=timeout)
        m_refer = re.search(r"^(?:refer|whois)\s*:\s*([A-Za-z0-9.\-]+)", iana_txt, re.I | re.M)
        tld_srv = m_refer.group(1).strip() if m_refer else ""
        if not tld_srv:
            return iana_txt
        tld_txt = _socket_whois_query(tld_srv, domain, timeout=timeout)
        # Follow thin->thick registrar WHOIS referral when advertised
        m_reg_srv = re.search(r"Registrar WHOIS Server\s*:\s*([A-Za-z0-9.\-]+)", tld_txt, re.I)
        if m_reg_srv:
            reg_srv = m_reg_srv.group(1).strip()
            if reg_srv and reg_srv.lower() != tld_srv.lower() and validate_and_normalize_domain(reg_srv).is_valid:
                try:
                    thick = _socket_whois_query(reg_srv, domain, timeout=timeout)
                    if thick and len(thick) > 80:
                        return thick + "\n" + tld_txt
                except Exception:
                    pass
        return tld_txt
    except Exception:
        return ""


def _parse_rdap_vcard_org_and_emails(entities: Sequence[Dict[str, Any]]) -> Tuple[str, str, List[str]]:
    org = ""
    country = ""
    emails: List[str] = []
    for ent in entities or ():
        if not isinstance(ent, dict):
            continue
        vcard = ent.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
            for prop in vcard[1]:
                if not isinstance(prop, list) or len(prop) < 4:
                    continue
                pname = str(prop[0]).lower()
                pval = prop[3]
                if pname == "fn" and isinstance(pval, str) and not org:
                    roles = [str(r).lower() for r in (ent.get("roles") or ())]
                    if any(r in ("registrant", "registrar", "administrative") for r in roles) and "redacted" not in pval.lower():
                        org = pval.strip()
                elif pname == "email" and isinstance(pval, str) and "@" in pval:
                    em = pval.strip().lower()
                    if em not in emails:
                        emails.append(em)
                elif pname == "adr" and isinstance(pval, list) and pval and not country:
                    last = str(pval[-1] or "").strip()
                    if last and len(last) <= 40:
                        country = last
        sub_org, sub_country, sub_em = _parse_rdap_vcard_org_and_emails(ent.get("entities") or ())
        if not org and sub_org:
            org = sub_org
        if not country and sub_country:
            country = sub_country
        for em in sub_em:
            if em not in emails:
                emails.append(em)
    return org, country, emails


def _audit_whois_vulnerabilities(
    record: Dict[str, Any],
    *,
    resolver: Optional[MultiResolver] = None,
) -> List[Dict[str, str]]:
    """Evaluate WHOIS / RDAP fields and highlight potential security vulnerabilities."""
    vulns: List[Dict[str, str]] = []
    days_left = record.get("days_until_expiry")
    if isinstance(days_left, int):
        if days_left < 0:
            vulns.append({
                "severity": "critical",
                "check": "Expired Domain",
                "detail": f"Domain expired {abs(days_left)} day(s) ago — urgent domain hijacking / drop-catch risk.",
            })
        elif days_left <= 30:
            vulns.append({
                "severity": "high",
                "check": "Imminent Domain Expiration",
                "detail": f"Domain expires in {days_left} day(s) — verify auto-renew to prevent lapse/hijack.",
            })
        elif days_left <= 90:
            vulns.append({
                "severity": "medium",
                "check": "Upcoming Domain Expiration",
                "detail": f"Domain expires within {days_left} day(s) ({record.get('expiration_date', '')}).",
            })

    statuses = [str(s) for s in (record.get("statuses") or []) if s]
    low_statuses = [s.lower().replace(" ", "") for s in statuses]
    if statuses:
        has_transfer_lock = any("transferprohibited" in s for s in low_statuses)
        if not has_transfer_lock:
            vulns.append({
                "severity": "high",
                "check": "Missing Registrar Transfer Lock",
                "detail": "EPP status lacks clientTransferProhibited/serverTransferProhibited — unauthorized transfer risk.",
            })
        for risky, desc in (
            ("pendingdelete", "Domain is in pendingDelete state — about to drop for re-registration."),
            ("redemptionperiod", "Domain entered redemptionPeriod — lapsed registration risk."),
            ("clienthold", "clientHold status active — DNS resolution may be suspended by registrar."),
            ("serverhold", "serverHold status active — registry suspension or compliance hold."),
        ):
            if any(risky in s for s in low_statuses):
                vulns.append({"severity": "high", "check": f"Status Flag: {risky}", "detail": desc})

    dnssec = str(record.get("dnssec") or "").strip().lower()
    if dnssec in ("unsigned", "false", "disabled", "no", "inactive"):
        vulns.append({
            "severity": "medium",
            "check": "DNSSEC Disabled / Unsigned",
            "detail": "WHOIS indicates DNSSEC is unsigned — DNS responses are not cryptographically signed.",
        })

    emails = [e for e in (record.get("emails") or []) if e and "abuse" not in e.lower()]
    if emails:
        vulns.append({
            "severity": "low",
            "check": "Unredacted WHOIS Contact Email(s)",
            "detail": f"Exposed non-abuse WHOIS contact email(s): {', '.join(emails[:4])} (social-engineering / account-recovery surface).",
        })

    nameservers = [str(n).lower().rstrip(".") for n in (record.get("name_servers") or []) if n]
    if resolver is not None and nameservers:
        for ns in nameservers[:8]:
            try:
                res = resolver.resolve(ns)
                if res.status == DnsStatus.NXDOMAIN:
                    vulns.append({
                        "severity": "high",
                        "check": "Unresolvable / Dangling Nameserver",
                        "detail": f"Delegated NS hostname '{ns}' returned NXDOMAIN — verify NS domain ownership.",
                    })
            except Exception:
                pass
    return vulns


def lookup_whois_and_audit(
    domain: str,
    *,
    timeout: float = 12.0,
    resolver: Optional[MultiResolver] = None,
    http_fn: Optional[Callable[..., Any]] = None,
    whois_port43_fn: Optional[Callable[[str, float], str]] = None,
    subproc_fn: Optional[Callable[..., SubprocessOutcome]] = None,
    logger: Optional[DiagnosticLogger] = None,
) -> Dict[str, Any]:
    """Perform RDAP + WHOIS lookup for `domain` and highlight potential security vulnerabilities."""
    fetcher = http_fn or http_request_with_retry
    p43_fn = whois_port43_fn or _default_whois_port43
    run_cmd = subproc_fn or run_subprocess_detailed

    result: Dict[str, Any] = {
        "domain": domain,
        "source": "unavailable",
        "registrar": "",
        "registrant_org": "",
        "registrant_country": "",
        "creation_date": "",
        "updated_date": "",
        "expiration_date": "",
        "days_until_expiry": None,
        "statuses": [],
        "name_servers": [],
        "dnssec": "",
        "emails": [],
        "vulnerabilities": [],
        "error": "",
    }

    # 1. Try IANA RDAP JSON first (clean, structured, HTTPS)
    try:
        resp = fetcher(
            "GET",
            f"https://rdap.org/domain/{url_quote(domain)}",
            timeout=min(timeout, 12.0),
            retries=1,
            logger=logger,
            source_name="RDAP",
        )
        if resp is not None and getattr(resp, "status_code", 0) == 200:
            data = resp.json()
            if isinstance(data, dict):
                result["source"] = "rdap"
                result["statuses"] = [str(s) for s in (data.get("status") or []) if s]
                for ns in data.get("nameservers") or []:
                    if isinstance(ns, dict) and ns.get("ldhName"):
                        result["name_servers"].append(str(ns["ldhName"]).lower().rstrip("."))
                sec_dns = data.get("secureDNS") or {}
                if isinstance(sec_dns, dict) and "delegationSigned" in sec_dns:
                    result["dnssec"] = "signed" if sec_dns.get("delegationSigned") else "unsigned"
                for ev in data.get("events") or []:
                    if not isinstance(ev, dict):
                        continue
                    act = str(ev.get("eventAction") or "").lower()
                    dt_str = str(ev.get("eventDate") or "").strip()
                    if act == "registration" and not result["creation_date"]:
                        result["creation_date"] = dt_str
                    elif act in ("last changed", "last update of rdap database") and not result["updated_date"]:
                        result["updated_date"] = dt_str
                    elif act == "expiration" and not result["expiration_date"]:
                        result["expiration_date"] = dt_str
                entities = data.get("entities") or []
                for ent in entities:
                    if not isinstance(ent, dict):
                        continue
                    roles = [str(r).lower() for r in (ent.get("roles") or [])]
                    if "registrar" in roles and not result["registrar"]:
                        reg_org, _, _ = _parse_rdap_vcard_org_and_emails([ent])
                        if reg_org:
                            result["registrar"] = reg_org
                org, country, emails = _parse_rdap_vcard_org_and_emails(entities)
                if org and not result["registrant_org"]:
                    result["registrant_org"] = org
                if country:
                    result["registrant_country"] = country
                result["emails"] = emails
    except Exception as exc:
        if logger:
            logger.debug(f"[WHOIS/RDAP] {domain}: {exc}")

    # 2. Enrich / fallback with Port 43 socket WHOIS (or external `whois` CLI)
    raw_whois = ""
    if result["source"] == "unavailable" or not result["registrar"] or not result["expiration_date"]:
        raw_whois = p43_fn(domain, min(timeout, 10.0))
        if not raw_whois:
            whois_bin = find_executable(["whois"])
            if whois_bin:
                out = run_cmd([whois_bin, domain], timeout=int(min(timeout, 12)))
                if out.returncode == 0 and out.stdout:
                    raw_whois = out.stdout
                    if result["source"] == "unavailable":
                        result["source"] = "whois_cli"
        elif result["source"] == "unavailable":
            result["source"] = "whois_port43"

    if raw_whois:
        if not result["registrar"]:
            m = re.search(r"^(?:Registrar|Sponsoring Registrar)\s*:\s*(.+)$", raw_whois, re.I | re.M)
            if m:
                result["registrar"] = m.group(1).strip()
        if not result["registrant_org"]:
            m = re.search(r"^Registrant Organization\s*:\s*(.+)$", raw_whois, re.I | re.M)
            if m and "redacted" not in m.group(1).lower():
                result["registrant_org"] = m.group(1).strip()
        if not result["registrant_country"]:
            m = re.search(r"^Registrant Country\s*:\s*(.+)$", raw_whois, re.I | re.M)
            if m:
                result["registrant_country"] = m.group(1).strip()
        if not result["creation_date"]:
            m = re.search(r"^(?:Creation Date|Created On|Registration Time)\s*:\s*(.+)$", raw_whois, re.I | re.M)
            if m:
                result["creation_date"] = m.group(1).strip()
        if not result["updated_date"]:
            m = re.search(r"^(?:Updated Date|Last Updated On)\s*:\s*(.+)$", raw_whois, re.I | re.M)
            if m:
                result["updated_date"] = m.group(1).strip()
        if not result["expiration_date"]:
            m = re.search(r"^(?:Registry Expiry Date|Registrar Registration Expiration Date|Expiration Date|Expires On|paid-till)\s*:\s*(.+)$", raw_whois, re.I | re.M)
            if m:
                result["expiration_date"] = m.group(1).strip()
        if not result["dnssec"]:
            m = re.search(r"^DNSSEC\s*:\s*(.+)$", raw_whois, re.I | re.M)
            if m:
                result["dnssec"] = m.group(1).strip()
        if not result["statuses"]:
            statuses = [m.group(1).strip().split()[0] for m in re.finditer(r"^(?:Domain Status|Status)\s*:\s*(.+)$", raw_whois, re.I | re.M)]
            result["statuses"] = list(dict.fromkeys(s for s in statuses if s))
        if not result["name_servers"]:
            ns_found = [m.group(1).strip().split()[0].lower().rstrip(".") for m in re.finditer(r"^(?:Name Server|Nserver)\s*:\s*(.+)$", raw_whois, re.I | re.M)]
            result["name_servers"] = list(dict.fromkeys(n for n in ns_found if n))
        for em in _EMAIL_RE.findall(raw_whois):
            em_l = em.lower()
            if em_l not in result["emails"] and "redacted" not in em_l:
                result["emails"].append(em_l)

    exp_dt = _parse_iso_datetime(result["expiration_date"])
    if exp_dt is not None:
        result["days_until_expiry"] = (exp_dt - datetime.now(timezone.utc)).days

    if result["source"] == "unavailable":
        result["error"] = "RDAP and port-43 WHOIS servers did not return data"
    else:
        result["vulnerabilities"] = _audit_whois_vulnerabilities(result, resolver=resolver)

    return result


# ── DNS & MX Security Posture Audit ───────────────────────────────────────────

def audit_dns_and_mx(
    domain: str,
    *,
    resolver: Optional[MultiResolver] = None,
    query_fn: Optional[Callable[[str, str], List[str]]] = None,
    timeout: float = 5.0,
) -> Dict[str, Any]:
    """Perform comprehensive DNS & MX lookup (A, AAAA, NS, MX, TXT, DMARC, CAA, SOA) and highlight weaknesses."""

    def _default_query(host: str, rtype: str) -> List[str]:
        if _DNSPYTHON_AVAILABLE:
            import dns.resolver
            r = dns.resolver.Resolver()
            r.timeout = min(timeout, 4.0)
            r.lifetime = min(timeout, 5.0)
            try:
                ans = r.resolve(host, rtype)
                vals: List[str] = []
                for rd in ans:
                    if rtype == "MX":
                        vals.append(f"{rd.preference} {str(rd.exchange).rstrip('.').lower()}")
                    elif rtype == "TXT":
                        parts = [s.decode("utf-8", errors="replace") if isinstance(s, bytes) else str(s) for s in getattr(rd, "strings", ())]
                        vals.append("".join(parts) if parts else rd.to_text().strip('"'))
                    else:
                        vals.append(rd.to_text().strip('"').rstrip("."))
                return vals
            except Exception:
                return []
        if resolver is not None and rtype in ("A", "AAAA", "CNAME"):
            chk = resolver.resolve(host)
            if rtype == "A":
                return list(chk.ips)
            if rtype == "AAAA":
                return list(chk.ipv6)
            return list(chk.cnames)
        return []

    q = query_fn or _default_query
    records: Dict[str, List[str]] = {}
    for rt in ("A", "AAAA", "NS", "MX", "TXT", "CAA", "SOA"):
        records[rt] = q(domain, rt)
    records["DMARC"] = q(f"_dmarc.{domain}", "TXT")

    mx_details: List[Dict[str, Any]] = []
    vulns: List[Dict[str, str]] = []

    for mx_entry in records["MX"]:
        parts = str(mx_entry).split(None, 1)
        pref = parts[0] if len(parts) == 2 and parts[0].isdigit() else "10"
        host = (parts[1] if len(parts) == 2 else parts[0]).rstrip(".").lower()
        mx_ips: List[str] = []
        if host and host != ".":
            mx_ips = q(host, "A") or ([ip for ip in resolver.resolve(host).ips] if resolver else [])
            if not mx_ips:
                vulns.append({
                    "severity": "high",
                    "check": "Dangling / Unresolvable MX Record",
                    "detail": f"MX mail exchange '{host}' (pref {pref}) failed A record resolution.",
                })
        mx_details.append({"preference": pref, "exchange": host, "ips": mx_ips})

    txts = records["TXT"]
    spf_recs = [t for t in txts if t.lower().lstrip().startswith("v=spf1")]
    if not spf_recs:
        vulns.append({
            "severity": "medium",
            "check": "Missing SPF Record",
            "detail": f"No v=spf1 TXT record found on {domain} — senders can spoof email.",
        })
    else:
        for spf in spf_recs:
            low_spf = spf.lower()
            if "+all" in low_spf:
                vulns.append({
                    "severity": "high",
                    "check": "Permissive SPF (+all)",
                    "detail": f"SPF record contains '+all': authorizes arbitrary hosts to spoof {domain}.",
                })
            elif "?all" in low_spf:
                vulns.append({
                    "severity": "low",
                    "check": "Neutral SPF (?all)",
                    "detail": "SPF uses '?all' neutral policy rather than '~all' or '-all'.",
                })

    dmarc_recs = [d for d in records["DMARC"] if "v=dmarc1" in d.lower()]
    if not dmarc_recs:
        vulns.append({
            "severity": "medium",
            "check": "Missing DMARC Record",
            "detail": f"No _dmarc.{domain} policy published — spoofing/phishing protection incomplete.",
        })
    else:
        for dm in dmarc_recs:
            if re.search(r"\bp\s*=\s*none\b", dm, re.I):
                vulns.append({
                    "severity": "medium",
                    "check": "Weak DMARC Policy (p=none)",
                    "detail": f"_dmarc.{domain} sets p=none (monitoring only, no quarantine/reject enforcement).",
                })

    if not records["CAA"]:
        vulns.append({
            "severity": "low",
            "check": "Missing CAA Record",
            "detail": f"No CAA record on {domain} — any trusted CA may issue certificates for it.",
        })

    return {
        "domain": domain,
        "records": records,
        "mx_details": mx_details,
        "vulnerabilities": vulns,
    }


# ── Reverse IP & Shodan/Censys Service Enumeration ────────────────────────────

_LOCAL_IP_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    )
)


def _is_public_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        if addr.is_loopback or addr.is_link_local or addr.is_multicast:
            return False
        for net in _LOCAL_IP_NETWORKS:
            if addr.version == net.version and addr in net:
                return False
        return True
    except ValueError:
        return False


def reverse_ip_and_shodan_censys_enum(
    domain: str,
    host_ips: Dict[str, List[str]],
    api_keys: Dict[str, str],
    *,
    max_ips: int = 10,
    timeout: float = 12.0,
    http_fn: Optional[Callable[..., Any]] = None,
    ptr_fn: Optional[Callable[[str], str]] = None,
    logger: Optional[DiagnosticLogger] = None,
) -> Dict[str, Any]:
    """Perform Reverse IP lookup, InternetDB/Shodan host enumeration, and Censys host search."""
    fetcher = http_fn or http_request_with_retry

    def _default_ptr(ip: str) -> str:
        try:
            host, _, _ = socket.gethostbyaddr(ip)
            return str(host).rstrip(".").lower()
        except Exception:
            return ""

    get_ptr = ptr_fn or _default_ptr

    ip_to_hosts: Dict[str, Set[str]] = {}
    for host, ips in host_ips.items():
        for ip in ips:
            if _is_public_ip(ip):
                ip_to_hosts.setdefault(ip, set()).add(host)

    unique_ips = sorted(ip_to_hosts.keys())[:max_ips]
    reverse_rows: List[Dict[str, Any]] = []
    cloud_services: List[Dict[str, Any]] = []

    shodan_key = (api_keys.get("shodan") or "").strip()
    censys_token = (api_keys.get("censys_token") or "").strip()
    censys_org_id = (api_keys.get("censys_org_id") or "").strip()
    censys_id = (api_keys.get("censys_id") or "").strip()
    censys_secret = (api_keys.get("censys_secret") or "").strip()

    for ip in unique_ips:
        ptr = get_ptr(ip)
        cohosted: Set[str] = set()
        sources_used: List[str] = []
        if ptr:
            sources_used.append("ptr")
            if validate_and_normalize_domain(ptr).is_valid:
                cohosted.add(ptr)

        # HackerTarget reverse IP (free)
        try:
            ht = fetcher(
                "GET",
                f"https://api.hackertarget.com/reverseiplookup/?q={url_quote(ip)}",
                timeout=min(timeout, 12.0),
                retries=1,
                logger=logger,
                source_name="HackerTarget/ReverseIP",
            )
            if ht is not None and getattr(ht, "status_code", 0) == 200 and "error" not in (ht.text or "").lower()[:60] and "api count exceeded" not in (ht.text or "").lower():
                sources_used.append("hackertarget")
                for line in (ht.text or "").splitlines():
                    out = validate_and_normalize_domain(line.strip())
                    if out.is_valid and not looks_like_filename_noise(out.normalized):
                        cohosted.add(out.normalized)
        except Exception:
            pass

        # Shodan InternetDB (free, zero API key required)
        idb_ports: List[int] = []
        idb_vulns: List[str] = []
        idb_tags: List[str] = []
        try:
            idb = fetcher(
                "GET",
                f"https://internetdb.shodan.io/{url_quote(ip)}",
                timeout=min(timeout, 10.0),
                retries=1,
                logger=logger,
                source_name="Shodan-InternetDB",
            )
            if idb is not None and getattr(idb, "status_code", 0) == 200:
                data = idb.json()
                if isinstance(data, dict):
                    sources_used.append("shodan-internetdb")
                    idb_ports = sorted(int(p) for p in (data.get("ports") or []) if str(p).isdigit())
                    idb_vulns = [str(v) for v in (data.get("vulns") or []) if v]
                    idb_tags = [str(t) for t in (data.get("tags") or []) if t]
                    for hn in data.get("hostnames") or []:
                        out = validate_and_normalize_domain(str(hn))
                        if out.is_valid:
                            cohosted.add(out.normalized)
                    if idb_ports or idb_vulns:
                        cloud_services.append({
                            "provider": "Shodan InternetDB",
                            "ip": ip,
                            "hosts": sorted(ip_to_hosts.get(ip, set())),
                            "ports": idb_ports,
                            "cves": idb_vulns[:15],
                            "banner_info": f"tags={','.join(idb_tags) or '-'} cpes={','.join((data.get('cpes') or [])[:3]) or '-'}",
                        })
        except Exception:
            pass

        # Full Shodan API when SHODAN_API_KEY is configured
        if shodan_key:
            try:
                sr = fetcher(
                    "GET",
                    f"https://api.shodan.io/shodan/host/{url_quote(ip)}",
                    params={"key": shodan_key},
                    timeout=min(timeout, 12.0),
                    retries=1,
                    logger=logger,
                    source_name="Shodan/host",
                )
                if sr is not None and getattr(sr, "status_code", 0) == 200:
                    sdata = sr.json()
                    if isinstance(sdata, dict):
                        sources_used.append("shodan-api")
                        s_ports = sorted(int(p) for p in (sdata.get("ports") or []) if str(p).isdigit())
                        s_vulns = sorted(str(v) for v in (sdata.get("vulns") or []) if v)
                        for hn in sdata.get("hostnames") or []:
                            out = validate_and_normalize_domain(str(hn))
                            if out.is_valid:
                                cohosted.add(out.normalized)
                        for dom_h in sdata.get("domains") or []:
                            out = validate_and_normalize_domain(str(dom_h))
                            if out.is_valid:
                                cohosted.add(out.normalized)
                        cloud_services.append({
                            "provider": "Shodan API",
                            "ip": ip,
                            "hosts": sorted(ip_to_hosts.get(ip, set())),
                            "ports": s_ports,
                            "cves": s_vulns[:15],
                            "banner_info": f"org={sdata.get('org', '')} isp={sdata.get('isp', '')}".strip(),
                        })
            except Exception:
                pass

        # Censys Host Lookup (Platform v3 PAT preferred; legacy v2 ID/Secret fallback)
        if censys_token:
            try:
                c_headers = {
                    "Authorization": f"Bearer {censys_token}",
                    "Accept": "application/vnd.censys.api.v3.host.v1+json",
                }
                c_params: Optional[Dict[str, str]] = None
                if censys_org_id:
                    c_headers["X-Organization-ID"] = censys_org_id
                    c_params = {"organization_id": censys_org_id}
                cr = fetcher(
                    "GET",
                    f"https://api.platform.censys.io/v3/global/asset/host/{url_quote(ip)}",
                    headers=c_headers,
                    params=c_params,
                    timeout=min(timeout, 12.0),
                    retries=1,
                    logger=logger,
                    source_name="Censys/v3-host",
                )
                if cr is not None and getattr(cr, "status_code", 0) == 200:
                    cdata = cr.json()
                    res = cdata.get("result") if isinstance(cdata, dict) else {}
                    if isinstance(res, dict):
                        res_inner = res.get("resource") if isinstance(res.get("resource"), dict) else res
                        sources_used.append("censys-api-v3")
                        services = res_inner.get("services") or []
                        c_ports = sorted({int(s.get("port")) for s in services if isinstance(s, dict) and s.get("port")})
                        c_protos = sorted({
                            str(s.get("extended_service_name") or s.get("service_name") or s.get("protocol") or "")
                            for s in services
                            if isinstance(s, dict) and (s.get("extended_service_name") or s.get("service_name") or s.get("protocol"))
                        })
                        cloud_services.append({
                            "provider": "Censys API v3",
                            "ip": ip,
                            "hosts": sorted(ip_to_hosts.get(ip, set())),
                            "ports": c_ports,
                            "cves": [],
                            "banner_info": f"services={','.join(c_protos[:6]) or '-'}",
                        })
            except Exception:
                pass
        elif censys_id and censys_secret:
            try:
                cr = fetcher(
                    "GET",
                    f"https://search.censys.io/api/v2/hosts/{url_quote(ip)}",
                    auth=(censys_id, censys_secret),
                    timeout=min(timeout, 12.0),
                    retries=1,
                    logger=logger,
                    source_name="Censys/host",
                )
                if cr is not None and getattr(cr, "status_code", 0) == 200:
                    cdata = cr.json()
                    res = cdata.get("result") if isinstance(cdata, dict) else {}
                    if isinstance(res, dict):
                        sources_used.append("censys-api")
                        services = res.get("services") or []
                        c_ports = sorted({int(s.get("port")) for s in services if isinstance(s, dict) and s.get("port")})
                        c_protos = sorted({str(s.get("extended_service_name") or s.get("service_name") or "") for s in services if isinstance(s, dict) and (s.get("extended_service_name") or s.get("service_name"))})
                        cloud_services.append({
                            "provider": "Censys API",
                            "ip": ip,
                            "hosts": sorted(ip_to_hosts.get(ip, set())),
                            "ports": c_ports,
                            "cves": [],
                            "banner_info": f"services={','.join(c_protos[:6]) or '-'}",
                        })
            except Exception:
                pass

        in_scope_co = sorted(h for h in cohosted if is_in_scope(h, domain))
        external_co = sorted(h for h in cohosted if not is_in_scope(h, domain))
        reverse_rows.append({
            "ip": ip,
            "known_hosts": sorted(ip_to_hosts.get(ip, set())),
            "ptr": ptr,
            "in_scope_domains": in_scope_co,
            "external_cohosted": external_co[:40],
            "external_count": len(external_co),
            "open_ports_passive": idb_ports,
            "cves": idb_vulns[:10],
            "sources": sources_used,
        })

    return {
        "reverse_ip": reverse_rows,
        "shodan_censys_services": cloud_services,
        "censys_configured": bool(censys_token or (censys_id and censys_secret)),
        "shodan_configured": bool(shodan_key),
    }


# ── Surface-Web Email Scraping (Multi-Tool + Exact Source Attribution) ────────

def _is_valid_scraped_email(email: str, target_domain: str = "") -> bool:
    em = (email or "").strip().lower()
    if "@" not in em or len(em) > 120:
        return False
    local, dom = em.split("@", 1)
    if not local or not dom or "." not in dom:
        return False
    if dom in ("noreply.github.com", "users.noreply.github.com"):
        return False
    tgt = (target_domain or "").strip().lower().lstrip(".")
    is_target = bool(tgt) and (dom == tgt or dom.endswith("." + tgt))
    if dom in _PLACEHOLDER_EMAIL_DOMAINS and not is_target:
        return False
    if any(em.endswith(ext) for ext in _IGNORE_EMAIL_EXTS):
        return False
    if any(bad in local for bad in ("no-reply@example", "u003e", "\\u")):
        return False
    return validate_and_normalize_domain(dom).is_valid


def harvest_surface_emails(
    domain: str,
    *,
    company: str = "",
    whois_emails: Sequence[str] = (),
    crawled_bodies: Optional[Dict[str, Tuple[int, str, str]]] = None,
    github_emails: Optional[Dict[str, List[str]]] = None,
    hunter_key: str = "",
    allow_external_tools: bool = True,
    timeout: float = 15.0,
    http_fn: Optional[Callable[..., Any]] = None,
    subproc_fn: Optional[Callable[..., SubprocessOutcome]] = None,
    logger: Optional[DiagnosticLogger] = None,
) -> Dict[str, Any]:
    """
    Aggregate surface-web email addresses from multiple independent sources while
    preserving exact provenance (tool/URL/API where each email was discovered).
    """
    fetcher = http_fn or http_request_with_retry
    run_cmd = subproc_fn or run_subprocess_detailed

    # email -> {"sources": Set[str], "context": str}
    collected: Dict[str, Dict[str, Any]] = {}
    source_stats: Dict[str, int] = {}

    def _record(raw_email: str, source_label: str, context: str = "") -> None:
        em = (raw_email or "").strip().lower().strip(".,;:\"'<>()")
        if not _is_valid_scraped_email(em, target_domain=domain):
            return
        entry = collected.setdefault(em, {"email": em, "sources": set(), "context": context or ""})
        entry["sources"].add(source_label)
        if context and not entry["context"]:
            entry["context"] = context

    # 1. WHOIS / RDAP contacts
    w_count = 0
    for em in whois_emails:
        if _is_valid_scraped_email(em, target_domain=domain):
            _record(em, f"whois:{domain}", "WHOIS/RDAP contact record")
            w_count += 1
    source_stats["whois"] = w_count

    # 2. Live crawled pages & fetched text bodies (HTML/JS/JSON/security.txt)
    web_bodies = dict(crawled_bodies or {})
    for suffix in ("/.well-known/security.txt", "/contact", "/contact-us", "/about"):
        candidate_url = f"https://{domain}{suffix}"
        if candidate_url not in web_bodies:
            try:
                r = fetcher("GET", candidate_url, timeout=min(timeout, 8.0), retries=0, logger=logger, source_name="surface-web")
                if r is not None and getattr(r, "status_code", 0) == 200 and getattr(r, "text", ""):
                    web_bodies[candidate_url] = (200, "", r.text[:250_000])
            except Exception:
                pass

    page_count = 0
    for url, (_, _, body) in web_bodies.items():
        if not body:
            continue
        for m in _EMAIL_RE.finditer(body):
            em = m.group(1)
            if _is_valid_scraped_email(em, target_domain=domain):
                _record(em, f"web_page:{url}", f"Extracted from {url}")
                page_count += 1
    source_stats["web_pages"] = page_count

    # 3. GitHub commits / repo metadata emails
    gh_count = 0
    for repo_url, em_list in (github_emails or {}).items():
        for em in em_list:
            if _is_valid_scraped_email(em, target_domain=domain):
                _record(em, f"github:{repo_url}", f"Public GitHub commit/profile ({repo_url})")
                gh_count += 1
    source_stats["github_commits"] = gh_count

    # 4. OpenPGP Ubuntu keyserver lookup (free surface web PGP index)
    pgp_count = 0
    try:
        pgp_url = f"https://keyserver.ubuntu.com/pks/lookup?search=@{url_quote(domain)}&op=index&options=mr"
        r = fetcher("GET", pgp_url, timeout=min(timeout, 12.0), retries=1, logger=logger, source_name="OpenPGP")
        if r is not None and getattr(r, "status_code", 0) == 200 and getattr(r, "text", ""):
            for m in _EMAIL_RE.finditer(r.text):
                em = m.group(1)
                if em.lower().endswith(f"@{domain}") or (company and _is_valid_scraped_email(em, target_domain=domain)):
                    _record(em, f"openpgp:{pgp_url}", "Public PGP Keyserver index")
                    pgp_count += 1
    except Exception:
        pass
    source_stats["openpgp"] = pgp_count

    # 5. Hunter.io Domain Search API (if HUNTER_API_KEY configured)
    hunter_count = 0
    if hunter_key:
        try:
            r = fetcher(
                "GET",
                "https://api.hunter.io/v2/domain-search",
                params={"domain": domain, "api_key": hunter_key, "limit": 100},
                timeout=min(timeout, 12.0),
                retries=1,
                logger=logger,
                source_name="Hunter.io",
            )
            if r is not None and getattr(r, "status_code", 0) == 200:
                hdata = r.json()
                for item in ((hdata or {}).get("data") or {}).get("emails") or []:
                    em = str((item or {}).get("value") or "").strip().lower()
                    if not _is_valid_scraped_email(em, target_domain=domain):
                        continue
                    uris = [str((s or {}).get("uri") or "") for s in ((item or {}).get("sources") or []) if (s or {}).get("uri")]
                    src_tag = f"hunter.io ({uris[0]})" if uris else "api:hunter.io"
                    role = " ".join(filter(None, [item.get("first_name"), item.get("last_name"), item.get("position")])).strip()
                    _record(em, src_tag, role or "Hunter.io Domain Search")
                    hunter_count += 1
        except Exception:
            pass
    source_stats["hunter_io"] = hunter_count

    # 6. Optional theHarvester CLI
    harv_count = 0
    if allow_external_tools:
        harv_bin = find_executable(["theHarvester", "theharvester"])
        if harv_bin:
            with tempfile.TemporaryDirectory(prefix="eg_email_harv_") as tmpdir:
                out_prefix = os.path.join(tmpdir, "harv")
                json_path = out_prefix + ".json"
                out = run_cmd([harv_bin, "-d", domain, "-b", "all", "-f", out_prefix], timeout=120, logger=logger)
                if os.path.isfile(json_path):
                    try:
                        with open(json_path, "r", encoding="utf-8", errors="ignore") as fh:
                            hjson = json.load(fh)
                        for em in (hjson.get("emails") or []):
                            if _is_valid_scraped_email(em, target_domain=domain):
                                _record(em, f"tool:theHarvester ({domain})", "Harvested via theHarvester")
                                harv_count += 1
                    except Exception:
                        pass
                elif out.stdout:
                    for m in _EMAIL_RE.finditer(out.stdout):
                        if _is_valid_scraped_email(m.group(1), target_domain=domain):
                            _record(m.group(1), f"tool:theHarvester ({domain})", "Harvested via theHarvester")
                            harv_count += 1
    source_stats["theHarvester"] = harv_count

    rows = []
    for em in sorted(collected.keys()):
        ent = collected[em]
        rows.append({
            "email": em,
            "sources": sorted(ent["sources"]),
            "context": ent["context"],
        })
    return {
        "emails": rows,
        "source_stats": source_stats,
    }


# ── GitHub Recon (Org/Repo Discovery + TruffleHog / GitLeaks / GitDorker / API) ─

def _github_headers(token: str) -> Dict[str, str]:
    hdrs = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "EndpointGalaxy-GitHubRecon/4.6",
    }
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    return hdrs


def github_recon_scan(
    domain: str,
    company: str = "",
    *,
    github_token: str = "",
    crawled_github_urls: Sequence[str] = (),
    allow_external_tools: bool = True,
    max_repos: int = 8,
    timeout: float = 20.0,
    http_fn: Optional[Callable[..., Any]] = None,
    subproc_fn: Optional[Callable[..., SubprocessOutcome]] = None,
    find_exe_fn: Optional[Callable[[Sequence[str]], Optional[str]]] = None,
    logger: Optional[DiagnosticLogger] = None,
) -> Dict[str, Any]:
    """
    Discover company GitHub organizations & public repositories, then search for
    exposed secrets via TruffleHog, GitLeaks, GitDorker (if installed), and native GitHub API checks.
    """
    fetcher = http_fn or http_request_with_retry
    run_cmd = subproc_fn or run_subprocess_detailed
    finder = find_exe_fn or find_executable
    headers = _github_headers(github_token)

    orgs: Dict[str, Dict[str, Any]] = {}
    repos: Dict[str, Dict[str, Any]] = {}
    secret_findings: List[Dict[str, Any]] = []
    commit_emails: Dict[str, List[str]] = {}
    tools_used: List[str] = ["github-api"]
    errors: List[str] = []

    query_terms: List[str] = [domain.split(".")[0]]
    if company and company.strip():
        query_terms.insert(0, company.strip())

    # Extract any github.com/<owner>/<repo> links spotted on company pages
    for gu in crawled_github_urls:
        m = re.search(r"github\.com/([A-Za-z0-9_.\-]+)/([A-Za-z0-9_.\-]+)", str(gu or ""), re.I)
        if m:
            owner, rname = m.group(1), m.group(2).removesuffix(".git")
            if owner.lower() not in ("features", "topics", "pricing", "marketplace", "explore", "settings", "login"):
                full_name = f"{owner}/{rname}"
                repos.setdefault(full_name, {
                    "full_name": full_name,
                    "html_url": f"https://github.com/{full_name}",
                    "description": "Linked from company web asset",
                    "stars": 0,
                    "language": "",
                    "default_branch": "main",
                    "discovery_source": "web_link",
                })

    # 1. Discover organizations via GitHub API
    for q in dict.fromkeys(query_terms):
        try:
            r = fetcher(
                "GET",
                "https://api.github.com/search/users",
                headers=headers,
                params={"q": f"{q} type:org", "per_page": 5},
                timeout=min(timeout, 12.0),
                retries=1,
                logger=logger,
                source_name="GitHub/Orgs",
            )
            if r is not None and getattr(r, "status_code", 0) == 200:
                for item in (r.json() or {}).get("items") or []:
                    login = str((item or {}).get("login") or "")
                    if login:
                        orgs[login] = {
                            "login": login,
                            "html_url": str(item.get("html_url") or f"https://github.com/{login}"),
                            "avatar_url": str(item.get("avatar_url") or ""),
                        }
            elif r is not None and getattr(r, "status_code", 0) == 403:
                errors.append("GitHub API rate limit reached for anonymous requests (set GITHUB_TOKEN for higher limits)")
                break
        except Exception as exc:
            errors.append(f"GitHub org search failed: {exc}")

    # 2. Fetch repositories under discovered orgs + keyword search
    for org_login in list(orgs.keys())[:3]:
        try:
            r = fetcher(
                "GET",
                f"https://api.github.com/orgs/{url_quote(org_login)}/repos",
                headers=headers,
                params={"sort": "updated", "per_page": max_repos},
                timeout=min(timeout, 12.0),
                retries=1,
                logger=logger,
                source_name="GitHub/OrgRepos",
            )
            if r is not None and getattr(r, "status_code", 0) == 200:
                for rp in r.json() or []:
                    if isinstance(rp, dict) and rp.get("full_name"):
                        fn = str(rp["full_name"])
                        repos[fn] = {
                            "full_name": fn,
                            "html_url": str(rp.get("html_url") or f"https://github.com/{fn}"),
                            "description": str(rp.get("description") or ""),
                            "stars": int(rp.get("stargazers_count") or 0),
                            "language": str(rp.get("language") or ""),
                            "default_branch": str(rp.get("default_branch") or "main"),
                            "discovery_source": f"github_org:{org_login}",
                        }
        except Exception:
            pass

    try:
        r = fetcher(
            "GET",
            "https://api.github.com/search/repositories",
            headers=headers,
            params={"q": domain, "sort": "updated", "per_page": max_repos},
            timeout=min(timeout, 12.0),
            retries=1,
            logger=logger,
            source_name="GitHub/RepoSearch",
        )
        if r is not None and getattr(r, "status_code", 0) == 200:
            for rp in (r.json() or {}).get("items") or []:
                if isinstance(rp, dict) and rp.get("full_name"):
                    fn = str(rp["full_name"])
                    repos.setdefault(fn, {
                        "full_name": fn,
                        "html_url": str(rp.get("html_url") or f"https://github.com/{fn}"),
                        "description": str(rp.get("description") or ""),
                        "stars": int(rp.get("stargazers_count") or 0),
                        "language": str(rp.get("language") or ""),
                        "default_branch": str(rp.get("default_branch") or "main"),
                        "discovery_source": "github_search",
                    })
    except Exception:
        pass

    target_repos = list(repos.values())[:max_repos]

    # 3. External TruffleHog scan (when installed)
    th_bin = finder(["trufflehog"]) if allow_external_tools else None
    if th_bin and target_repos:
        tools_used.append("trufflehog")
        for rp in target_repos[:3]:
            repo_url = rp["html_url"]
            out = run_cmd([th_bin, "git", repo_url, "--json", "--no-update"], timeout=90, logger=logger)
            if out.stdout:
                for line in out.stdout.splitlines():
                    line = line.strip()
                    if not line.startswith("{"):
                        continue
                    try:
                        obj = json.loads(line)
                    except Exception:
                        continue
                    raw = str(obj.get("Raw") or obj.get("Redacted") or "")
                    det = str(obj.get("DetectorName") or "TruffleHog Finding")
                    meta = obj.get("SourceMetadata", {}).get("Data", {}).get("Git", {}) if isinstance(obj.get("SourceMetadata"), dict) else {}
                    fpath = str(meta.get("file") or "")
                    secret_findings.append({
                        "tool": "trufflehog",
                        "repository": rp["full_name"],
                        "file": fpath,
                        "secret_type": det,
                        "verified": bool(obj.get("Verified", False)),
                        "masked_value": _mask_found_secret(raw) if raw else "***",
                        "url": repo_url,
                    })

    # 4. External GitLeaks scan (when installed + git available)
    gl_bin = finder(["gitleaks"]) if allow_external_tools else None
    git_bin = finder(["git"]) if allow_external_tools else None
    if gl_bin and git_bin and target_repos:
        tools_used.append("gitleaks")
        for rp in target_repos[:3]:
            with tempfile.TemporaryDirectory(prefix="eg_gl_") as tmpdir:
                clone_dir = os.path.join(tmpdir, "repo")
                rep_json = os.path.join(tmpdir, "gitleaks.json")
                cl = run_cmd([git_bin, "clone", "--depth", "20", "--quiet", rp["html_url"], clone_dir], timeout=60, logger=logger)
                if cl.returncode == 0 and os.path.isdir(clone_dir):
                    run_cmd([gl_bin, "detect", "--source", clone_dir, "--report-format", "json", "--report-path", rep_json, "--no-banner", "--exit-code", "0"], timeout=60, logger=logger)
                    if os.path.isfile(rep_json):
                        try:
                            with open(rep_json, "r", encoding="utf-8", errors="ignore") as fh:
                                items = json.load(fh)
                            if isinstance(items, list):
                                for item in items[:25]:
                                    sec = str(item.get("Secret") or item.get("Match") or "")
                                    secret_findings.append({
                                        "tool": "gitleaks",
                                        "repository": rp["full_name"],
                                        "file": str(item.get("File") or ""),
                                        "secret_type": str(item.get("RuleID") or item.get("Description") or "GitLeaks Rule"),
                                        "verified": False,
                                        "masked_value": _mask_found_secret(sec) if sec else "***",
                                        "url": rp["html_url"],
                                    })
                        except Exception:
                            pass

    # 5. Optional GitDorker (also aliases gitdocker)
    gd_bin = finder(["gitdorker", "gitdocker", "GitDorker.py"]) if allow_external_tools else None
    if gd_bin and github_token:
        tools_used.append("gitdorker")
        # Pass query target cleanly without leaking token on stdout
        run_cmd([gd_bin, "-q", domain, "-tf", "-o", "none"], timeout=60, logger=logger)

    # 6. Native GitHub API root tree inspection & commit email harvesting (zero CLI dependencies needed)
    interesting_files = {".env", ".env.example", ".env.production", "config.json", "config.js", "settings.py", "docker-compose.yml", "package.json", "README.md"}
    for rp in target_repos[:5]:
        full_name = rp["full_name"]
        branch = rp.get("default_branch") or "main"
        repo_url = rp["html_url"]
        # Commit author emails
        try:
            cr = fetcher(
                "GET",
                f"https://api.github.com/repos/{full_name}/commits",
                headers=headers,
                params={"per_page": 5},
                timeout=min(timeout, 10.0),
                retries=0,
                logger=logger,
                source_name="GitHub/Commits",
            )
            if cr is not None and getattr(cr, "status_code", 0) == 200:
                for cm in cr.json() or []:
                    author = ((cm or {}).get("commit") or {}).get("author") or {}
                    em = str(author.get("email") or "").strip().lower()
                    if em and _is_valid_scraped_email(em, target_domain=domain):
                        commit_emails.setdefault(repo_url, [])
                        if em not in commit_emails[repo_url]:
                            commit_emails[repo_url].append(em)
        except Exception:
            pass

        # Fetch root files & inspect with multi-file secret scanner
        try:
            tr = fetcher(
                "GET",
                f"https://api.github.com/repos/{full_name}/contents",
                headers=headers,
                timeout=min(timeout, 10.0),
                retries=0,
                logger=logger,
                source_name="GitHub/Contents",
            )
            if tr is not None and getattr(tr, "status_code", 0) == 200:
                entries = tr.json()
                if isinstance(entries, list):
                    for item in entries:
                        fname = str((item or {}).get("name") or "")
                        dl_url = str((item or {}).get("download_url") or "")
                        if not dl_url or (fname not in interesting_files and not fname.endswith((".env", ".yml", ".yaml", ".json", ".ini"))):
                            continue
                        fr = fetcher("GET", dl_url, timeout=min(timeout, 8.0), retries=0, logger=logger, source_name="GitHub/Raw")
                        if fr is not None and getattr(fr, "status_code", 0) == 200 and getattr(fr, "text", ""):
                            secs, _ = scan_file_content(dl_url, fr.text[:250_000], http_status=200, sources=["github_recon"])
                            for sf in secs:
                                secret_findings.append({
                                    "tool": "github-api-scanner",
                                    "repository": full_name,
                                    "file": fname,
                                    "secret_type": sf.secret_type,
                                    "verified": False,
                                    "masked_value": sf.masked_value,
                                    "url": dl_url,
                                })
        except Exception:
            pass

    return {
        "organizations": sorted(orgs.values(), key=lambda o: o["login"]),
        "repositories": target_repos,
        "secret_findings": secret_findings,
        "commit_emails": commit_emails,
        "tools_used": tools_used,
        "errors": errors,
    }


# ── Digital Media Scraping for Senior Management Info ─────────────────────────

def scrape_senior_management(
    domain: str,
    company: str = "",
    *,
    crawled_bodies: Optional[Dict[str, Tuple[int, str, str]]] = None,
    github_orgs: Sequence[Dict[str, Any]] = (),
    timeout: float = 12.0,
    http_fn: Optional[Callable[..., Any]] = None,
    logger: Optional[DiagnosticLogger] = None,
) -> List[Dict[str, str]]:
    """
    Collect publicly disclosed executive / senior management personnel from:
      1. Company website leadership / team / about pages & JSON-LD Person schemas
      2. Public Wikidata / Wikipedia corporate leadership records
      3. Public GitHub organization member profiles
    Never bypasses authentication or anti-bot walls.
    """
    fetcher = http_fn or http_request_with_retry
    findings: List[Dict[str, str]] = []
    seen: Set[Tuple[str, str]] = set()

    def _add_person(name: str, title: str, org_name: str, src_url: str) -> None:
        clean_name = " ".join((name or "").split()).strip(",;:-|")
        clean_title = " ".join((title or "").split()).strip(",;:-|")
        if not clean_name or not clean_title:
            return
        if not _NAME_CLEAN_RE.match(clean_name):
            return
        if len(clean_title) > 70:
            clean_title = clean_title[:67] + "..."
        key = (clean_name.lower(), clean_title.lower())
        if key not in seen:
            seen.add(key)
            findings.append({
                "name": clean_name,
                "title": clean_title,
                "organization": org_name or company or domain,
                "source_url": src_url,
            })

    # 1. Inspect already-crawled pages + public leadership routes
    pages: Dict[str, str] = {}
    for url, (_, ct, body) in (crawled_bodies or {}).items():
        if body and ("html" in (ct or "").lower() or "<body" in body[:500].lower()):
            pages[url] = body

    for path in ("/leadership", "/about/leadership", "/team", "/management", "/executives", "/about", "/about-us", "/company"):
        url = f"https://{domain}{path}"
        if url not in pages:
            try:
                r = fetcher("GET", url, timeout=min(timeout, 8.0), retries=0, logger=logger, source_name="management-pages")
                if r is not None and getattr(r, "status_code", 0) == 200 and getattr(r, "text", ""):
                    pages[url] = r.text[:300_000]
            except Exception:
                pass

    ld_re = re.compile(r'<script[^>]*type=["\']application/ld\+json["\'][^>]*>(.*?)</script>', re.I | re.S)
    pair_re_1 = re.compile(
        r'<(?:h[1-6]|strong|b|span|div|p)[^>]*>\s*([A-Z][A-Za-z.\-\']+(?:\s+[A-Z][A-Za-z.\-\']+){1,2})\s*</(?:h[1-6]|strong|b|span|div|p)>\s*(?:<[^>]+>\s*)*([^<]{2,65})',
        re.S,
    )
    pair_re_2 = re.compile(
        r'<(?:h[1-6]|strong|b|span|div|p)[^>]*>\s*([^<]{2,55})\s*</(?:h[1-6]|strong|b|span|div|p)>\s*(?:<[^>]+>\s*)*<[^>]+>\s*([A-Z][A-Za-z.\-\']+(?:\s+[A-Z][A-Za-z.\-\']+){1,2})\s*</',
        re.S,
    )

    for src_url, html_body in pages.items():
        # JSON-LD Person schemas
        for jm in ld_re.finditer(html_body):
            try:
                payload = json.loads(jm.group(1))
                stack = payload if isinstance(payload, list) else [payload]
                while stack:
                    cur = stack.pop()
                    if isinstance(cur, dict):
                        if str(cur.get("@type") or "").lower() == "person":
                            pname = str(cur.get("name") or "")
                            ptitle = str(cur.get("jobTitle") or "")
                            if pname and ptitle and _MGMT_TITLE_RE.search(ptitle):
                                _add_person(pname, ptitle, company or domain, src_url)
                        for v in cur.values():
                            if isinstance(v, (dict, list)):
                                stack.append(v)
                    elif isinstance(cur, list):
                        stack.extend(cur)
            except Exception:
                continue

        # HTML heading/role card matching (both Name->Title and Title->Name layouts)
        for m in pair_re_1.finditer(html_body):
            cand_name, cand_role = m.group(1), re.sub(r"<[^>]+>", " ", m.group(2))
            tm = _MGMT_TITLE_RE.search(cand_role)
            if tm:
                _add_person(cand_name, tm.group(0), company or domain, src_url)
        for m in pair_re_2.finditer(html_body):
            cand_role, cand_name = re.sub(r"<[^>]+>", " ", m.group(1)), m.group(2)
            tm = _MGMT_TITLE_RE.search(cand_role)
            if tm:
                _add_person(cand_name, tm.group(0), company or domain, src_url)

    # 2. Public Wikipedia API search for company summary/infobox when company name is set
    search_label = (company or domain.split(".")[0]).strip()
    if search_label:
        try:
            wr = fetcher(
                "GET",
                "https://en.wikipedia.org/w/api.php",
                params={"action": "query", "list": "search", "srsearch": f"{search_label} company CEO", "format": "json", "srlimit": 2},
                timeout=min(timeout, 10.0),
                retries=0,
                logger=logger,
                source_name="Wikipedia",
            )
            if wr is not None and getattr(wr, "status_code", 0) == 200:
                wdata = wr.json()
                for hit in ((wdata or {}).get("query") or {}).get("search") or []:
                    snip = re.sub(r"<[^>]+>", " ", str((hit or {}).get("snippet") or ""))
                    title_page = str((hit or {}).get("title") or "")
                    wiki_url = f"https://en.wikipedia.org/wiki/{url_quote(title_page.replace(' ', '_'))}"
                    for tm in re.finditer(
                        r"(CEO|Chief Executive Officer|CTO|Chief Technology Officer|CISO|Founder|Co-Founder|Chairman|President)\s+(?:is\s+|was\s+|:?\s*)([A-Z][a-z]+(?:\s+[A-Z][a-z]+){1,2})",
                        snip,
                    ):
                        _add_person(tm.group(2), tm.group(1), search_label, wiki_url)
        except Exception:
            pass

    # 3. GitHub Public Organization Member Bios
    for org in list(github_orgs or ())[:2]:
        login = org.get("login")
        if not login:
            continue
        try:
            mr = fetcher(
                "GET",
                f"https://api.github.com/orgs/{url_quote(login)}/public_members",
                headers={"Accept": "application/vnd.github+json", "User-Agent": "EndpointGalaxy/4.6"},
                params={"per_page": 10},
                timeout=min(timeout, 10.0),
                retries=0,
                logger=logger,
                source_name="GitHub/Members",
            )
            if mr is not None and getattr(mr, "status_code", 0) == 200:
                for mem in mr.json() or []:
                    u_login = str((mem or {}).get("login") or "")
                    if not u_login:
                        continue
                    ur = fetcher(
                        "GET",
                        f"https://api.github.com/users/{url_quote(u_login)}",
                        headers={"Accept": "application/vnd.github+json", "User-Agent": "EndpointGalaxy/4.6"},
                        timeout=min(timeout, 8.0),
                        retries=0,
                        logger=logger,
                        source_name="GitHub/User",
                    )
                    if ur is not None and getattr(ur, "status_code", 0) == 200:
                        uobj = ur.json() or {}
                        bio = str(uobj.get("bio") or "")
                        uname = str(uobj.get("name") or "")
                        if uname and bio:
                            tm = _MGMT_TITLE_RE.search(bio)
                            if tm:
                                _add_person(uname, tm.group(0), company or login, str(uobj.get("html_url") or ""))
        except Exception:
            pass

    return findings


# ── Active Nmap Port Scanning ─────────────────────────────────────────────────

def parse_nmap_xml(xml_text: str) -> List[Dict[str, Any]]:
    """Parse Nmap XML (-oX) output into structured open-port & service records."""
    ports: List[Dict[str, Any]] = []
    if not xml_text:
        return ports
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return ports

    for host_el in root.findall("host"):
        addr_el = host_el.find("address")
        ip_addr = addr_el.get("addr", "") if addr_el is not None else ""
        for port_el in host_el.findall("./ports/port"):
            state_el = port_el.find("state")
            state = state_el.get("state", "") if state_el is not None else ""
            if state and state != "open":
                continue
            svc_el = port_el.find("service")
            svc_name = svc_el.get("name", "") if svc_el is not None else ""
            product = svc_el.get("product", "") if svc_el is not None else ""
            version = svc_el.get("version", "") if svc_el is not None else ""
            extrainfo = svc_el.get("extrainfo", "") if svc_el is not None else ""
            ver_full = " ".join(x for x in (product, version, extrainfo) if x).strip()
            scripts = []
            for sc_el in port_el.findall("script"):
                sid = sc_el.get("id", "")
                sout = " ".join((sc_el.get("output", "") or "").split())[:120]
                if sid:
                    scripts.append(f"{sid}: {sout}" if sout else sid)
            ports.append({
                "ip": ip_addr,
                "port": int(port_el.get("portid", "0") or 0),
                "protocol": port_el.get("protocol", "tcp"),
                "state": state or "open",
                "service": svc_name,
                "version": ver_full,
                "scripts": "; ".join(scripts[:3]),
            })
    return ports


def run_nmap_port_scans(
    host_ips: Dict[str, List[str]],
    *,
    max_hosts: int = 5,
    timeout_per_host: Optional[int] = 0,
    allow_external_tools: bool = True,
    find_exe_fn: Optional[Callable[[Sequence[str]], Optional[str]]] = None,
    subproc_fn: Optional[Callable[..., SubprocessOutcome]] = None,
    logger: Optional[DiagnosticLogger] = None,
) -> Dict[str, Any]:
    """
    Execute Nmap port scan:
      `nmap -p- -sS -Pn -n --min-rate 140 <host> --open -sVC`
    against resolving target IPs (no timeout by default when `timeout_per_host` is 0/None;
    stops only when the IP is unreachable or user interrupts, falling back to `-sT` ONLY if
    OS lacks raw-socket / Npcap privileges for `-sS`).
    """
    if not allow_external_tools:
        return {"status": "skipped", "detail": "external tools disabled (--no-external-tools)", "scans": []}

    finder = find_exe_fn or find_executable
    nmap_bin = finder(["nmap"])
    if not nmap_bin:
        return {"status": "missing", "detail": "nmap executable not found in PATH or C:\\Program Files\\Nmap", "scans": []}

    ip_to_hosts: Dict[str, List[str]] = {}
    for hostname, ips in sorted(host_ips.items()):
        for ip in ips:
            ip_str = str(ip).strip()
            if ip_str:
                ip_to_hosts.setdefault(ip_str, [])
                if hostname not in ip_to_hosts[ip_str]:
                    ip_to_hosts[ip_str].append(hostname)

    if not ip_to_hosts:
        return {"status": "skipped", "detail": "no resolved IP addresses to port-scan", "scans": []}

    run_cmd = subproc_fn or run_subprocess_detailed
    targets = list(ip_to_hosts.items())[:max_hosts]
    scan_results: List[Dict[str, Any]] = []

    eff_timeout: Optional[int] = None if (timeout_per_host is None or int(timeout_per_host) <= 0) else int(timeout_per_host)
    timeout_note = "no timeout; stops only if unreachable" if eff_timeout is None else f"timeout={eff_timeout}s"

    for ip, assoc_hosts in targets:
        with tempfile.TemporaryDirectory(prefix="eg_nmap_") as tmpdir:
            xml_path = os.path.join(tmpdir, "nmap_out.xml")
            cmd_ss = [
                nmap_bin,
                "-p-",
                "-sS",
                "-Pn",
                "-n",
                "--min-rate",
                "140",
                ip,
                "--open",
                "-sVC",
                "-oX",
                xml_path,
            ]
            scan_type = "-sS"
            cmd_used = " ".join(cmd_ss[:-2])
            if logger:
                logger.info(
                    f"    [Nmap] running: nmap -p- -sS -Pn -n --min-rate 140 {ip} --open -sVC "
                    f"({timeout_note}; hosts: {', '.join(assoc_hosts[:3])})",
                    COLORS.Fore.CYAN,
                )

            out = run_cmd(cmd_ss, timeout=eff_timeout, logger=logger)
            err_low = f"{out.stderr}\n{out.stdout}\n{out.error}".lower()
            priv_keywords = ("requires root privileges", "raw socket", "privileged", "npcap", "winpcap", "you requested a scan type")
            if out.returncode != 0 and any(k in err_low for k in priv_keywords):
                if logger:
                    logger.warn(f"    [Nmap] -sS requires root/Administrator/Npcap privileges on {ip}; falling back to TCP connect (-sT)")
                cmd_st = [
                    nmap_bin,
                    "-p-",
                    "-sT",
                    "-Pn",
                    "-n",
                    "--min-rate",
                    "140",
                    ip,
                    "--open",
                    "-sVC",
                    "-oX",
                    xml_path,
                ]
                scan_type = "-sT (unprivileged fallback)"
                cmd_used = " ".join(cmd_st[:-2])
                out = run_cmd(cmd_st, timeout=eff_timeout, logger=logger)
                err_low = f"{out.stderr}\n{out.stdout}\n{out.error}".lower()

            unreachable_keywords = (
                "network is unreachable",
                "no route to host",
                "host seems down",
                "0 hosts up",
                "failed to resolve",
                "could not determine",
            )
            is_unreachable = any(k in err_low for k in unreachable_keywords)
            if is_unreachable and logger:
                logger.warn(f"    [Nmap] {ip} appears unreachable; stopping scan on this host.")

            parsed_ports: List[Dict[str, Any]] = []
            if os.path.isfile(xml_path):
                try:
                    parsed_ports = parse_nmap_xml(Path(xml_path).read_text(encoding="utf-8", errors="ignore"))
                except Exception:
                    parsed_ports = []

            if not parsed_ports and out.stdout:
                # Stdout fallback parser when mock subprocess doesn't write XML file
                for line in out.stdout.splitlines():
                    pm = re.match(r"^\s*(\d+)/(tcp|udp)\s+open\s+(\S+)(?:\s+(.*))?$", line.strip(), re.I)
                    if pm:
                        parsed_ports.append({
                            "ip": ip,
                            "port": int(pm.group(1)),
                            "protocol": pm.group(2).lower(),
                            "state": "open",
                            "service": pm.group(3),
                            "version": (pm.group(4) or "").strip(),
                            "scripts": "",
                        })

            scan_results.append({
                "ip": ip,
                "hosts": assoc_hosts,
                "scan_type": scan_type,
                "command": cmd_used,
                "timed_out": bool(out.timed_out),
                "returncode": out.returncode,
                "open_ports": parsed_ports,
                "unreachable": is_unreachable,
                "error": (
                    "host unreachable"
                    if is_unreachable and not parsed_ports
                    else ("" if out.returncode == 0 else (out.stderr.strip() or out.error or f"exit {out.returncode}"))
                ),
            })

    return {
        "status": "completed",
        "detail": f"scanned {len(scan_results)} resolving IP(s)",
        "scans": scan_results,
    }


# ── Unified Orchestrator for Company / Mode Both Recon Suite ──────────────────

def run_comprehensive_recon(
    domain: str,
    *,
    company: str = "",
    args: Any = None,
    api_keys: Optional[Dict[str, str]] = None,
    host_ips: Optional[Dict[str, List[str]]] = None,
    crawled_bodies: Optional[Dict[str, Tuple[int, str, str]]] = None,
    crawled_urls: Iterable[str] = (),
    subdomain_names: Sequence[str] = (),
    resolver: Optional[MultiResolver] = None,
    logger: Optional[DiagnosticLogger] = None,
) -> Dict[str, Any]:
    """
    Execute the complete reconnaissance & port-scanning suite requested for
    `--company` and `--mode both` runs.
    """
    keys = api_keys or {}
    timeout = float(getattr(args, "timeout", 12.0) or 12.0)
    offline = bool(getattr(args, "offline", False))
    allow_ext = not bool(getattr(args, "no_external_tools", False))

    recon_out: Dict[str, Any] = {
        "enabled": True,
        "whois": {},
        "dns_mx_audit": {},
        "reverse_ip": [],
        "shodan_censys_services": [],
        "emails": [],
        "email_source_stats": {},
        "github_recon": {},
        "senior_management": [],
        "extended_passive": {},
        "port_scan": {"status": "skipped", "detail": "", "scans": []},
    }

    if offline:
        return recon_out

    if not getattr(args, "no_whois", False):
        if logger:
            logger.info(f"\n[Recon: WHOIS & Vulnerability Audit] Checking {domain}...", COLORS.Fore.MAGENTA)
        recon_out["whois"] = lookup_whois_and_audit(domain, timeout=timeout, resolver=resolver, logger=logger)

    if not getattr(args, "no_dns_audit", False):
        if logger:
            logger.info(f"[Recon: DNS & MX Audit] Checking A/AAAA/NS/MX/TXT/DMARC/CAA on {domain}...", COLORS.Fore.MAGENTA)
        recon_out["dns_mx_audit"] = audit_dns_and_mx(domain, resolver=resolver, timeout=min(timeout, 6.0))

    if not getattr(args, "no_reverse_ip", False) and host_ips:
        if logger:
            logger.info("[Recon: Reverse IP & Shodan/Censys Enum] Enumerating resolved public IPs...", COLORS.Fore.MAGENTA)
        rev = reverse_ip_and_shodan_censys_enum(domain, host_ips, keys, timeout=timeout, logger=logger)
        recon_out["reverse_ip"] = rev.get("reverse_ip") or []
        recon_out["shodan_censys_services"] = rev.get("shodan_censys_services") or []

    if not getattr(args, "no_github_recon", False):
        if logger:
            logger.info("[Recon: GitHub Orgs & Secret Search] Discovering repositories (TruffleHog/GitLeaks/GitDorker/API)...", COLORS.Fore.MAGENTA)
        gh_urls = [u for u in crawled_urls if "github.com/" in str(u).lower()]
        recon_out["github_recon"] = github_recon_scan(
            domain,
            company,
            github_token=keys.get("github", ""),
            crawled_github_urls=gh_urls,
            allow_external_tools=allow_ext,
            timeout=timeout,
            logger=logger,
        )

    if not getattr(args, "no_emails", False):
        if logger:
            logger.info("[Recon: Surface-Web Email Scraping] Collecting emails & attributing sources...", COLORS.Fore.MAGENTA)
        em_res = harvest_surface_emails(
            domain,
            company=company,
            whois_emails=(recon_out.get("whois") or {}).get("emails") or (),
            crawled_bodies=crawled_bodies,
            github_emails=(recon_out.get("github_recon") or {}).get("commit_emails"),
            hunter_key=keys.get("hunter", ""),
            allow_external_tools=allow_ext,
            timeout=timeout,
            logger=logger,
        )
        recon_out["emails"] = em_res.get("emails") or []
        recon_out["email_source_stats"] = em_res.get("source_stats") or {}

    if not getattr(args, "no_management", False):
        if logger:
            logger.info("[Recon: Senior Management & Leadership Info] Checking public disclosures...", COLORS.Fore.MAGENTA)
        recon_out["senior_management"] = scrape_senior_management(
            domain,
            company,
            crawled_bodies=crawled_bodies,
            github_orgs=(recon_out.get("github_recon") or {}).get("organizations") or (),
            timeout=timeout,
            logger=logger,
        )

    if not getattr(args, "no_extended_passive", False):
        dns_recs = (recon_out.get("dns_mx_audit") or {}).get("records") or {}
        mx_exch = [m.get("exchange", "") for m in ((recon_out.get("dns_mx_audit") or {}).get("mx_details") or []) if m.get("exchange")]
        recon_out["extended_passive"] = run_extended_passive_redteam_checks(
            domain,
            company=company,
            host_ips=host_ips,
            dns_txt_recs=dns_recs.get("TXT") or (),
            dmarc_recs=dns_recs.get("DMARC") or (),
            mx_exchanges=mx_exch,
            crawled_bodies=crawled_bodies,
            crawled_urls=crawled_urls,
            subdomain_names=subdomain_names,
            ipinfo_token=keys.get("ipinfo", ""),
            timeout=timeout,
            logger=logger,
        )

    if not getattr(args, "no_port_scan", False):
        if logger:
            logger.info("[Recon: Active Nmap Port Scan] Scanning resolving IPs (`nmap -p- -sS -Pn -n --min-rate 140 --open -sVC`)...", COLORS.Fore.MAGENTA)
        raw_nt = getattr(args, "nmap_timeout", 0)
        recon_out["port_scan"] = run_nmap_port_scans(
            host_ips or {},
            max_hosts=int(getattr(args, "nmap_max_hosts", 5) or 5),
            timeout_per_host=0 if raw_nt is None else int(raw_nt),
            allow_external_tools=allow_ext,
            logger=logger,
        )

    return recon_out
