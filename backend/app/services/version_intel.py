"""
Service & Web Banner Version Intelligence Engine (Metadata-Only):
- Extracts & normalizes vendor, product, version, and CPE strings from Nmap, Nuclei, HTTP headers, WhatWeb, httpx & protocol banners
- Correlates against legitimate public advisory & exploit-existence metadata platforms:
  - Exploit-DB official metadata CSV (`files_exploits.csv` — metadata & URLs only; never downloads exploit source code)
  - Optional local `searchsploit -j` metadata (when installed)
  - CISA Known Exploited Vulnerabilities (KEV) Catalog
  - NVD API v2.0 (`cpeName` and `keywordSearch`)
  - FIRST EPSS (Exploit Prediction Scoring System) API
- Caches feeds locally (24h TTL) + per-software results in `cve_intel_cache` for fast offline fallback
- Accounts for distro backport suffixes (Debian, Ubuntu, RHEL/el8/el9, Alpine) to reduce version-only false positives
- Assigns calibrated confidence levels: `confirmed` | `likely_affected` | `potentially_affected` | `not_enough_information`
"""

from __future__ import annotations

import csv
import io
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import httpx

from app.config import DATA_DIR
from app.core.database import Database, build_cve_cache_key, row_to_dict, utcnow_iso

_BACKPORT_HINTS = ("ubuntu", "debian", "el7", "el8", "el9", "el10", "rhel", "fedora", "alpine", "deb", "+dfsg", "lts")
_FEED_CACHE_TTL_SEC = 86400  # 24 hours
_INTEL_CACHE_DIR = DATA_DIR / "intel_cache"

_EXPLOITDB_CSV_URL = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
_BAKED_EXPLOITDB_CSV = Path("/opt/flawhawk-intel/files_exploits.csv")
_CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_logger = logging.getLogger("flawhawk.version_intel")


def _write_file_atomic(target: Path, content: str) -> None:
    """Write text atomically via a same-directory temp file + os.replace to prevent partial reads."""
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
_NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_FIRST_EPSS_URL = "https://api.first.org/data/v1/epss"

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_PRODUCT_VER_PATTERNS = [
    # WhatWeb style: Apache[2.4.49], PHP[8.1.2]
    re.compile(r"\b([A-Za-z][A-Za-z0-9._+-]{1,30})\[(\d+\.\d+(?:\.\d+)?[A-Za-z0-9._-]*)\]"),
    # HTTP header / slash style: nginx/1.24.0, Apache/2.4.49, PHP/8.1.0-dev, OpenSSL/1.1.1f
    re.compile(r"\b([A-Za-z][A-Za-z0-9._-]{1,30})/(\d+\.\d+(?:\.\d+)?[A-Za-z0-9._-]*)"),
    # Colon style (httpx tech-detect): WordPress:6.4.2, nginx:1.24.0
    re.compile(r"\b([A-Za-z][A-Za-z0-9._+-]{1,30}):(\d+\.\d+(?:\.\d+)?[A-Za-z0-9._-]*)"),
    # Banner / underscore / space style: OpenSSH_8.9p1, vsFTPd 2.3.4, Exim 4.91, ProFTPD 1.3.3c
    re.compile(r"\b(OpenSSH|OpenSSL|Apache(?:\s+httpd)?|nginx|vsFTPd|ProFTPD|Exim|Samba|Postfix|Dovecot|MySQL|MariaDB|PostgreSQL|Redis|MongoDB|Werkzeug|Tomcat|WordPress|Drupal|Joomla|jQuery|PHP|Microsoft-IIS)[_\s]+v?(\d+\.\d+(?:\.\d+)?[A-Za-z0-9._-]*)", re.I),
]

# Curated local seed advisories for high-impact CVEs (used offline & to corroborate backport nuances)
_KNOWN_ADVISORIES: List[Dict[str, Any]] = [
    {
        "product": "openssh",
        "vendor": "openbsd",
        "cve": "CVE-2024-6387",
        "cvss": 8.1,
        "kev": False,
        "affected_lt": (9, 8),
        "affected_gte": (8, 5),
        "summary": "OpenSSH server regreSSHion signal handler race condition (glibc-based Linux prior to 9.8p1 unless vendor-patched).",
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2024-6387",
            "https://www.qualys.com/2024/07/01/cve-2024-6387/regresshion.txt",
        ],
        "exploit_refs": [],
    },
    {
        "product": "apache",
        "vendor": "apache",
        "cve": "CVE-2021-41773",
        "cvss": 7.5,
        "kev": True,
        "exact_versions": {"2.4.49", "2.4.50"},
        "summary": "Apache HTTP Server path traversal and file disclosure flaw (2.4.49 / 2.4.50).",
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2021-41773",
            "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            "https://www.exploit-db.com/exploits/50383",
        ],
        "exploit_refs": [
            {"source": "exploitdb", "id": "50383", "title": "Apache HTTP Server 2.4.49 - Path Traversal (Reference)", "url": "https://www.exploit-db.com/exploits/50383", "date": "2021-10-08", "platform": "linux"},
        ],
    },
    {
        "product": "nginx",
        "vendor": "f5",
        "cve": "CVE-2021-23017",
        "cvss": 7.7,
        "kev": False,
        "affected_lt": (1, 21),
        "affected_gte": (0, 6),
        "summary": "nginx 1-byte memory overwrite in DNS resolver when `resolver` directive is enabled (0.6.18–1.20.0).",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-23017"],
        "exploit_refs": [],
    },
    {
        "product": "vsftpd",
        "vendor": "beasts",
        "cve": "CVE-2011-2523",
        "cvss": 9.8,
        "kev": False,
        "exact_versions": {"2.3.4"},
        "summary": "vsftpd 2.3.4 compromised distribution backdoor advisory.",
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2011-2523",
            "https://www.exploit-db.com/exploits/17491",
        ],
        "exploit_refs": [
            {"source": "exploitdb", "id": "17491", "title": "vsftpd 2.3.4 - Backdoor Advisory (Reference)", "url": "https://www.exploit-db.com/exploits/17491", "date": "2011-07-05", "platform": "unix"},
        ],
    },
    {
        "product": "proftpd",
        "vendor": "proftpd",
        "cve": "CVE-2010-4221",
        "cvss": 9.8,
        "kev": False,
        "affected_lt": (1, 3, 3, 3),
        "affected_gte": (1, 2),
        "summary": "ProFTPD telnet IAC stack-based buffer overflow advisory.",
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2010-4221",
            "https://www.exploit-db.com/exploits/15449",
        ],
        "exploit_refs": [
            {"source": "exploitdb", "id": "15449", "title": "ProFTPD 1.3.2rc3 - 1.3.3b Advisory (Reference)", "url": "https://www.exploit-db.com/exploits/15449", "date": "2010-11-05", "platform": "linux"},
        ],
    },
    {
        "product": "openssl",
        "vendor": "openssl",
        "cve": "CVE-2014-0160",
        "cvss": 7.5,
        "kev": True,
        "exact_versions": {"1.0.1", "1.0.1a", "1.0.1b", "1.0.1c", "1.0.1d", "1.0.1e", "1.0.1f"},
        "summary": "OpenSSL TLS heartbeat read over-read (Heartbleed) information disclosure.",
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2014-0160",
            "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            "https://www.exploit-db.com/exploits/32745",
        ],
        "exploit_refs": [
            {"source": "exploitdb", "id": "32745", "title": "OpenSSL 1.0.1f - Heartbleed Advisory (Reference)", "url": "https://www.exploit-db.com/exploits/32745", "date": "2014-04-08", "platform": "multiple"},
        ],
    },
    {
        "product": "php",
        "vendor": "php",
        "cve": "CVE-2024-4577",
        "cvss": 9.8,
        "kev": True,
        "affected_lt": (8, 3, 8),
        "affected_gte": (8, 3, 0),
        "summary": "PHP CGI argument injection on Windows configurations (prior to 8.3.8; verify OS/SAPI before confirming).",
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2024-4577",
            "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        ],
        "exploit_refs": [],
    },
    {
        "product": "exim",
        "vendor": "exim",
        "cve": "CVE-2019-10149",
        "cvss": 9.8,
        "kev": True,
        "affected_lt": (4, 92),
        "affected_gte": (4, 87),
        "summary": "Exim MTA 4.87–4.91 address parsing flaw (Return of the WIZard).",
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2019-10149",
            "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            "https://www.exploit-db.com/exploits/46974",
        ],
        "exploit_refs": [
            {"source": "exploitdb", "id": "46974", "title": "Exim 4.87-4.91 - Advisory (Reference)", "url": "https://www.exploit-db.com/exploits/46974", "date": "2019-06-07", "platform": "linux"},
        ],
    },
]


def _ver_tuple(ver_str: str) -> Tuple[int, ...]:
    nums = [int(x) for x in re.findall(r"\d+", (ver_str or "").split("-")[0].split("p")[0])[:4]]
    return tuple(nums)


def extract_product_version_candidates(raw_text: str) -> List[Tuple[str, str, str]]:
    """Extract normalized `(product, version, extrainfo)` candidates from banners, headers, or tech tags."""
    text = (raw_text or "").strip()
    if not text:
        return []
    found: List[Tuple[str, str, str]] = []
    seen: set[Tuple[str, str]] = set()
    for pat in _PRODUCT_VER_PATTERNS:
        for m in pat.finditer(text):
            prod = m.group(1).strip()
            ver = m.group(2).strip()
            if prod.lower() in ("http", "https", "tls", "ssl", "rfc", "html", "utf", "iso", "mozilla", "chrome", "safari", "applewebkit", "gecko"):
                continue
            key = (prod.lower(), ver.lower())
            if key not in seen:
                seen.add(key)
                found.append((prod, ver, text[:200]))
    return found


def normalize_product_version(product: str, version: str = "", extrainfo: str = "", cpe: str = "") -> Dict[str, Any]:
    raw_prod = (product or "").strip()
    raw_ver = (version or "").strip()
    combined = f"{raw_prod} {raw_ver} {extrainfo} {cpe}".lower()

    vendor = ""
    norm_prod = raw_prod.lower()
    if cpe and cpe.startswith("cpe:"):
        parts = cpe.split(":")
        # Support CPE 2.3 (`cpe:2.3:a:vendor:product:version:...`) and CPE 2.2 (`cpe:/a:vendor:product:version`)
        if len(parts) >= 5 and parts[1] == "2.3":
            vendor = parts[3]
            norm_prod = norm_prod or parts[4]
            if not raw_ver and len(parts) > 5 and parts[5] not in ("*", "-"):
                raw_ver = parts[5]
        elif len(parts) >= 4:
            vendor = parts[2]
            norm_prod = norm_prod or parts[3]

    if "microsoft" in norm_prod or "iis" in norm_prod:
        norm_prod = "iis"
        vendor = vendor or "microsoft"
    elif "apache" in norm_prod or ("httpd" in norm_prod and "microsoft" not in norm_prod and "iis" not in norm_prod):
        norm_prod = "apache"
        vendor = vendor or "apache"
    elif "openssh" in norm_prod:
        norm_prod = "openssh"
        vendor = vendor or "openbsd"
    elif "nginx" in norm_prod:
        norm_prod = "nginx"
        vendor = vendor or "f5"
    elif "openssl" in norm_prod:
        norm_prod = "openssl"
        vendor = vendor or "openssl"
    elif "vsftpd" in norm_prod:
        norm_prod = "vsftpd"
        vendor = vendor or "beasts"
    elif "proftpd" in norm_prod:
        norm_prod = "proftpd"
        vendor = vendor or "proftpd"
    elif "exim" in norm_prod:
        norm_prod = "exim"
        vendor = vendor or "exim"

    has_backport_indicator = any(h in combined for h in _BACKPORT_HINTS)
    ver_clean_m = re.search(r"(\d+\.\d+(?:\.\d+)?)", raw_ver)
    clean_ver = ver_clean_m.group(1) if ver_clean_m else raw_ver
    return {
        "vendor": vendor,
        "product": norm_prod,
        "version": clean_ver,
        "raw_version": raw_ver,
        "cpe": cpe,
        "has_backport_indicator": has_backport_indicator,
    }


def _evaluate_local_advisories(norm: Dict[str, Any]) -> List[Dict[str, Any]]:
    matches: List[Dict[str, Any]] = []
    prod = norm["product"]
    ver = norm["version"]
    raw_ver = (norm.get("raw_version") or "").lower()
    if not ver:
        return matches
    vt = _ver_tuple(ver)
    for adv in _KNOWN_ADVISORIES:
        if adv["product"] != prod:
            continue
        hit = False
        if "exact_versions" in adv and (ver in adv["exact_versions"] or raw_ver in adv["exact_versions"]):
            hit = True
        elif "affected_lt" in adv and vt and vt < adv["affected_lt"] and vt >= adv.get("affected_gte", (0,)):
            hit = True
        if hit:
            conf = "potentially_affected" if norm["has_backport_indicator"] else ("confirmed" if adv.get("kev") and "exact_versions" in adv else "likely_affected")
            matches.append({
                "cve": adv["cve"],
                "cvss": adv["cvss"],
                "kev": bool(adv.get("kev")),
                "epss": None,
                "epss_percentile": None,
                "confidence": conf,
                "summary": adv["summary"],
                "exploit_refs": list(adv.get("exploit_refs") or []),
                "sources": list(adv["references"]),
                "backport_caveat": "Vendor distro string indicates backported security patches are possible." if norm["has_backport_indicator"] else "",
            })
    return matches


def _is_fresh(path: Path, ttl_sec: int = _FEED_CACHE_TTL_SEC) -> bool:
    try:
        return path.is_file() and path.stat().st_size > 0 and (time.time() - path.stat().st_mtime) < ttl_sec
    except OSError:
        return False


def _query_local_searchsploit_metadata(query: str, max_results: int = 8) -> List[Dict[str, Any]]:
    """Query local `searchsploit -j` metadata only (never reads or returns exploit file contents)."""
    bin_path = shutil.which("searchsploit")
    if not bin_path or not query.strip():
        return []
    try:
        proc = subprocess.run(
            [bin_path, "-j", query.strip()],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=8,
        )
        if proc.returncode != 0 or not proc.stdout.strip().startswith("{"):
            return []
        data = json.loads(proc.stdout)
        out: List[Dict[str, Any]] = []
        for item in (data.get("RESULTS_EXPLOIT") or [])[:max_results]:
            edb_id = str(item.get("EDB-ID") or "").strip()
            if not edb_id.isdigit():
                continue
            out.append({
                "source": "exploitdb_searchsploit",
                "id": edb_id,
                "title": str(item.get("Title") or "")[:180],
                "url": f"https://www.exploit-db.com/exploits/{edb_id}",
                "date": str(item.get("Date_Published") or item.get("Date") or ""),
                "platform": str(item.get("Platform") or ""),
                "codes": str(item.get("Codes") or ""),
            })
        return out
    except Exception:
        return []


_VULN_VER_RE = re.compile(
    r"(?:(?:<=?|>=?|<|>)\s*\d+(?:\.\d+)+(?:[a-z0-9._-]*)?"
    r"|\b\d+(?:\.\d+)+\s*(?:-|to|through)\s*\d+(?:\.\d+)+(?:[a-z0-9._-]*)?"
    r"|\b\d+(?:\.\d+)+(?:[a-z]\d*|rc\d+|p\d+)?\b)",
    re.IGNORECASE,
)


def extract_vulnerable_version_spec(title: str, fallback_version: str = "") -> str:
    """Extract vulnerable version or version range metadata from an Exploit-DB title."""
    txt = str(title or "")
    # Focus on the product/version portion before the first ' - ' separator when present
    head = txt.split(" - ", 1)[0] if " - " in txt else txt
    found = [m.group(0).strip() for m in _VULN_VER_RE.finditer(head)]
    if found:
        # Preserve range/comparison strings first, deduplicating while keeping order
        uniq = list(dict.fromkeys(found))
        return ", ".join(uniq[:3])
    return (fallback_version or "").strip()


def _parse_exploitdb_csv_matches(csv_text: str, *, product: str = "", version: str = "", cve_ids: Optional[List[str]] = None, max_results: int = 200) -> List[Dict[str, Any]]:
    """Parse official Exploit-DB `files_exploits.csv` metadata index (ID, title, vulnerable version, date, platform, CVE codes, URL only)."""
    cve_set = {c.upper() for c in (cve_ids or []) if c}
    prod_low = (product or "").lower().strip()
    ver_low = (version or "").lower().strip()
    if not cve_set and not (prod_low and ver_low):
        return []
    matches: List[Dict[str, Any]] = []
    reader = csv.DictReader(io.StringIO(csv_text))
    for row in reader:
        edb_id = str(row.get("id") or "").strip()
        if not edb_id.isdigit():
            continue
        desc = str(row.get("description") or "").strip()
        codes = str(row.get("codes") or "").strip()
        desc_low = desc.lower()
        hit = False
        if cve_set and any(c in codes.upper() or c in desc.upper() for c in cve_set):
            hit = True
        elif prod_low and ver_low and prod_low in desc_low and re.search(rf"(?<![0-9.]){re.escape(ver_low)}(?![0-9.])", desc_low):
            hit = True
        if hit:
            matches.append({
                "source": "exploitdb",
                "id": edb_id,
                "title": desc[:260],
                "vulnerable_version": extract_vulnerable_version_spec(desc, fallback_version=version),
                "url": f"https://www.exploit-db.com/exploits/{edb_id}",
                "date": str(row.get("date_published") or ""),
                "platform": str(row.get("platform") or ""),
                "exploit_type": str(row.get("type") or ""),
                "verified": str(row.get("verified") or "") == "1",
                "codes": codes,
            })
            if len(matches) >= max_results:
                break
    return matches


def _dedupe_exploit_refs(refs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    seen: set[str] = set()
    for r in refs:
        key = str(r.get("url") or f"{r.get('source')}:{r.get('id')}")
        if key and key not in seen:
            seen.add(key)
            out.append(r)
    return out


class VersionIntelService:
    """Cached CVE / CISA KEV / EPSS / Exploit-DB metadata evaluator with offline fallback."""

    def __init__(self, db: Database) -> None:
        self.db = db
        self._kev_mem: Optional[Dict[str, Dict[str, Any]]] = None
        self._edb_csv_path = _INTEL_CACHE_DIR / "files_exploits.csv"
        self._kev_json_path = _INTEL_CACHE_DIR / "cisa_kev.json"
        self._last_edb_refresh: Dict[str, Any] = {}

    async def _load_cisa_kev_map(self, *, allow_network: bool = True) -> Dict[str, Dict[str, Any]]:
        if self._kev_mem is not None:
            return self._kev_mem
        raw_text = ""
        if _is_fresh(self._kev_json_path):
            raw_text = self._kev_json_path.read_text(encoding="utf-8", errors="ignore")
        elif allow_network:
            try:
                async with httpx.AsyncClient(timeout=8.0) as client:
                    resp = await client.get(_CISA_KEV_URL)
                    if resp.status_code == 200 and "vulnerabilities" in resp.text:
                        _INTEL_CACHE_DIR.mkdir(parents=True, exist_ok=True)
                        self._kev_json_path.write_text(resp.text, encoding="utf-8")
                        raw_text = resp.text
            except Exception:
                pass
        if not raw_text and self._kev_json_path.is_file():
            raw_text = self._kev_json_path.read_text(encoding="utf-8", errors="ignore")

        kev_map: Dict[str, Dict[str, Any]] = {}
        if raw_text:
            try:
                data = json.loads(raw_text)
                for v in data.get("vulnerabilities") or []:
                    cid = str(v.get("cveID") or "").upper()
                    if cid:
                        kev_map[cid] = {
                            "date_added": str(v.get("dateAdded") or ""),
                            "due_date": str(v.get("dueDate") or ""),
                            "required_action": str(v.get("requiredAction") or ""),
                            "short_description": str(v.get("shortDescription") or ""),
                        }
            except Exception:
                pass
        self._kev_mem = kev_map
        return kev_map

    async def refresh_exploitdb_csv(self, *, force: bool = True, timeout_sec: float = 30.0) -> Dict[str, Any]:
        """Download the latest Exploit-DB metadata-only `files_exploits.csv` atomically into intel cache."""
        if not force and _is_fresh(self._edb_csv_path):
            status = {
                "status": "fresh",
                "path": str(self._edb_csv_path),
                "bytes": self._edb_csv_path.stat().st_size,
                "updated_at": utcnow_iso(),
            }
            self._last_edb_refresh = status
            return status
        try:
            async with httpx.AsyncClient(timeout=timeout_sec, follow_redirects=True) as client:
                resp = await client.get(_EXPLOITDB_CSV_URL)
            lines = resp.text.splitlines()
            if resp.status_code != 200 or len(lines) < 2 or "description" not in lines[0].lower():
                raise ValueError(f"Unexpected Exploit-DB CSV response (HTTP {resp.status_code}, lines={len(lines)})")
            _write_file_atomic(self._edb_csv_path, resp.text)
            status = {
                "status": "updated",
                "path": str(self._edb_csv_path),
                "bytes": self._edb_csv_path.stat().st_size,
                "rows": len(lines) - 1,
                "updated_at": utcnow_iso(),
            }
            self._last_edb_refresh = status
            _logger.info("Updated Exploit-DB metadata CSV at %s (%s rows).", self._edb_csv_path, status["rows"])
            return status
        except Exception as exc:
            fallback = str(self._edb_csv_path) if self._edb_csv_path.is_file() else (
                str(_BAKED_EXPLOITDB_CSV) if _BAKED_EXPLOITDB_CSV.is_file() else ""
            )
            status = {
                "status": "failed_using_fallback" if fallback else "failed",
                "path": fallback,
                "error": str(exc),
                "updated_at": utcnow_iso(),
            }
            self._last_edb_refresh = status
            _logger.warning("Failed to refresh Exploit-DB CSV (%s); fallback=%s", exc, fallback or "none")
            return status

    async def _load_exploitdb_csv(self, *, allow_network: bool = True) -> str:
        """Load cached official Exploit-DB metadata CSV (`id,file,description,date_published,...,codes`)."""
        if _is_fresh(self._edb_csv_path):
            return self._edb_csv_path.read_text(encoding="utf-8", errors="ignore")
        if allow_network:
            ref = await self.refresh_exploitdb_csv(force=True, timeout_sec=12.0)
            if ref.get("status") == "updated" and self._edb_csv_path.is_file():
                return self._edb_csv_path.read_text(encoding="utf-8", errors="ignore")
        if self._edb_csv_path.is_file():
            return self._edb_csv_path.read_text(encoding="utf-8", errors="ignore")
        if _BAKED_EXPLOITDB_CSV.is_file():
            return _BAKED_EXPLOITDB_CSV.read_text(encoding="utf-8", errors="ignore")
        return ""

    async def _fetch_epss_scores(self, cve_ids: List[str], *, allow_network: bool = True) -> Dict[str, Tuple[float, float]]:
        if not allow_network or not cve_ids:
            return {}
        clean = sorted({c.upper() for c in cve_ids if _CVE_RE.fullmatch(c.strip())})[:20]
        if not clean:
            return {}
        try:
            async with httpx.AsyncClient(timeout=6.0) as client:
                resp = await client.get(_FIRST_EPSS_URL, params={"cve": ",".join(clean)})
                if resp.status_code == 200:
                    out: Dict[str, Tuple[float, float]] = {}
                    for item in resp.json().get("data") or []:
                        cid = str(item.get("cve") or "").upper()
                        if cid:
                            out[cid] = (float(item.get("epss", 0.0)), float(item.get("percentile", 0.0)))
                    return out
        except Exception:
            pass
        return {}

    async def _enrich_cves_with_feeds(
        self,
        cves: List[Dict[str, Any]],
        *,
        product: str = "",
        version: str = "",
        allow_network: bool = True,
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """Cross-reference discovered CVEs and product+version against Exploit-DB, searchsploit, CISA KEV & FIRST EPSS."""
        cve_ids = [str(c.get("cve") or "").upper() for c in cves if c.get("cve")]
        kev_map = await self._load_cisa_kev_map(allow_network=allow_network)
        epss_map = await self._fetch_epss_scores(cve_ids, allow_network=allow_network)

        edb_refs: List[Dict[str, Any]] = []
        if allow_network or self._edb_csv_path.is_file():
            csv_text = await self._load_exploitdb_csv(allow_network=allow_network)
            if csv_text:
                edb_refs.extend(_parse_exploitdb_csv_matches(csv_text, product=product, version=version, cve_ids=cve_ids))
        # Also check optional local `searchsploit -j` metadata when installed
        if product and version:
            edb_refs.extend(_query_local_searchsploit_metadata(f"{product} {version}", max_results=200))
        for cid in cve_ids[:10]:
            edb_refs.extend(_query_local_searchsploit_metadata(cid, max_results=50))
        edb_refs = _dedupe_exploit_refs(edb_refs)
        for er in edb_refs:
            if not er.get("vulnerable_version"):
                er["vulnerable_version"] = extract_vulnerable_version_spec(str(er.get("title") or ""), fallback_version=version)

        for c in cves:
            cid = str(c.get("cve") or "").upper()
            existing_refs = list(c.get("exploit_refs") or [])
            matched_edb = [r for r in edb_refs if cid and cid in (r.get("codes", "").upper() + " " + r.get("title", "").upper())]
            merged_refs = _dedupe_exploit_refs(existing_refs + matched_edb)
            c["exploit_refs"] = merged_refs
            src_list = list(c.get("sources") or [])
            for er in merged_refs:
                if er.get("url") and er["url"] not in src_list:
                    src_list.append(er["url"])
            if cid in kev_map:
                c["kev"] = True
                c["kev_due_date"] = kev_map[cid].get("due_date", "")
                c["kev_required_action"] = kev_map[cid].get("required_action", "")
                if _CISA_KEV_URL not in src_list and "https://www.cisa.gov/known-exploited-vulnerabilities-catalog" not in src_list:
                    src_list.append("https://www.cisa.gov/known-exploited-vulnerabilities-catalog")
            if cid in epss_map:
                c["epss"] = round(epss_map[cid][0], 5)
                c["epss_percentile"] = round(epss_map[cid][1], 5)
            c["sources"] = src_list

        return cves, edb_refs

    async def lookup_cve(self, cve_id: str, *, allow_network: bool = True) -> Dict[str, Any]:
        """Enrich an isolated CVE ID (e.g., detected by Nuclei) with Exploit-DB, CISA KEV, EPSS & NVD metadata."""
        cid = (cve_id or "").strip().upper()
        if not _CVE_RE.fullmatch(cid):
            return {"cve": cid, "exploit_refs": [], "kev": False, "epss": None, "sources": []}
        cache_key = build_cve_cache_key("cve", cid, "", "")
        with self.db.connection() as conn:
            cached = row_to_dict(conn.execute("SELECT * FROM cve_intel_cache WHERE cache_key = ?", (cache_key,)).fetchone())
        if cached:
            cves = json.loads(cached["cves_json"] or "[]")
            if cves:
                return {**cves[0], "from_cache": True}

        stub: List[Dict[str, Any]] = [{
            "cve": cid,
            "cvss": None,
            "kev": False,
            "epss": None,
            "epss_percentile": None,
            "exploit_refs": [],
            "sources": [f"https://nvd.nist.gov/vuln/detail/{cid}"],
        }]
        enriched, _ = await self._enrich_cves_with_feeds(stub, allow_network=allow_network)
        entry = enriched[0]
        now = utcnow_iso()
        with self.db.connection() as conn:
            conn.execute(
                """
                INSERT INTO cve_intel_cache (cache_key, vendor, product, version, cpe, confidence, cves_json, sources_json, fetched_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    cves_json = excluded.cves_json,
                    sources_json = excluded.sources_json,
                    fetched_at = excluded.fetched_at
                """,
                (cache_key, "cve", cid, "", "", "confirmed" if entry.get("kev") else "likely_affected", json.dumps([entry]), json.dumps(entry.get("sources") or []), now),
            )
        return {**entry, "from_cache": False}

    async def lookup_software(
        self,
        *,
        product: str,
        version: str = "",
        extrainfo: str = "",
        cpe: str = "",
        allow_network: bool = True,
    ) -> Dict[str, Any]:
        norm = normalize_product_version(product, version, extrainfo, cpe)
        if not norm["product"] or not norm["version"]:
            return {
                **norm,
                "confidence": "not_enough_information",
                "cves": [],
                "exploit_refs": [],
                "sources": [],
                "from_cache": False,
                "note": "Product banner lacks sufficient version metadata to assess CVEs reliably.",
            }

        cache_key = build_cve_cache_key(norm["vendor"], norm["product"], norm["version"], norm["cpe"])
        with self.db.connection() as conn:
            cached = row_to_dict(conn.execute("SELECT * FROM cve_intel_cache WHERE cache_key = ?", (cache_key,)).fetchone())
        if cached:
            cached_cves = json.loads(cached["cves_json"] or "[]")
            cached_refs = _dedupe_exploit_refs([r for c in cached_cves for r in (c.get("exploit_refs") or [])])
            if not cached_refs:
                csv_text = await self._load_exploitdb_csv(allow_network=False)
                if csv_text:
                    c_ids = [str(c.get("cve") or "").upper() for c in cached_cves if c.get("cve")]
                    cached_refs = _dedupe_exploit_refs(
                        _parse_exploitdb_csv_matches(csv_text, product=norm["product"], version=norm["version"], cve_ids=c_ids)
                    )
            for er in cached_refs:
                if not er.get("vulnerable_version"):
                    er["vulnerable_version"] = extract_vulnerable_version_spec(str(er.get("title") or ""), fallback_version=norm["version"])
            return {
                **norm,
                "confidence": cached["confidence"],
                "cves": cached_cves,
                "exploit_refs": cached_refs,
                "sources": json.loads(cached["sources_json"] or "[]"),
                "fetched_at": cached["fetched_at"],
                "from_cache": True,
            }

        cves = _evaluate_local_advisories(norm)

        # Bounded online query against NVD API v2 (by CPE when present, else keywordSearch)
        if allow_network and not cves:
            params: Dict[str, Any] = (
                {"cpeName": norm["cpe"], "resultsPerPage": 5}
                if norm["cpe"]
                else {"keywordSearch": f"{norm['product']} {norm['version']}", "resultsPerPage": 5}
            )
            try:
                async with httpx.AsyncClient(timeout=6.0) as client:
                    resp = await client.get(_NVD_API_URL, params=params)
                    if resp.status_code == 200:
                        vulns = resp.json().get("vulnerabilities") or []
                        for v in vulns[:5]:
                            cve_obj = v.get("cve") or {}
                            cid = str(cve_obj.get("id") or "")
                            descs = cve_obj.get("descriptions") or []
                            desc = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "")
                            metrics = cve_obj.get("metrics") or {}
                            cvss_val = None
                            for m_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                                arr = metrics.get(m_key) or []
                                if arr and isinstance(arr[0], dict):
                                    cvss_val = (arr[0].get("cvssData") or {}).get("baseScore")
                                    break
                            conf = "potentially_affected" if norm["has_backport_indicator"] else "likely_affected"
                            if cid:
                                cves.append({
                                    "cve": cid,
                                    "cvss": cvss_val,
                                    "kev": False,
                                    "epss": None,
                                    "epss_percentile": None,
                                    "confidence": conf,
                                    "summary": desc[:320],
                                    "exploit_refs": [],
                                    "sources": [f"https://nvd.nist.gov/vuln/detail/{cid}"],
                                    "backport_caveat": "Vendor distro package may include backported security fixes." if norm["has_backport_indicator"] else "",
                                })
            except Exception:
                pass

        # Enrich with Exploit-DB metadata, optional local searchsploit metadata, CISA KEV & FIRST EPSS
        cves, product_edb_refs = await self._enrich_cves_with_feeds(
            cves, product=norm["product"], version=norm["version"], allow_network=allow_network
        )
        all_exploit_refs = _dedupe_exploit_refs(
            product_edb_refs + [r for c in cves for r in (c.get("exploit_refs") or [])]
        )
        sources = sorted(
            {s for item in cves for s in item.get("sources", [])}
            | {r["url"] for r in all_exploit_refs if r.get("url")}
        )

        top_conf = (
            max((c.get("confidence", "potentially_affected") for c in cves), key=lambda c: {"confirmed": 3, "likely_affected": 2, "potentially_affected": 1}.get(c, 0))
            if cves
            else ("potentially_affected" if all_exploit_refs else "not_enough_information")
        )
        now = utcnow_iso()
        with self.db.connection() as conn:
            conn.execute(
                """
                INSERT INTO cve_intel_cache (cache_key, vendor, product, version, cpe, confidence, cves_json, sources_json, fetched_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    confidence = excluded.confidence,
                    cves_json = excluded.cves_json,
                    sources_json = excluded.sources_json,
                    fetched_at = excluded.fetched_at
                """,
                (cache_key, norm["vendor"], norm["product"], norm["version"], norm["cpe"], top_conf, json.dumps(cves), json.dumps(sources), now),
            )

        return {
            **norm,
            "confidence": top_conf,
            "cves": cves,
            "exploit_refs": all_exploit_refs,
            "sources": sources,
            "fetched_at": now,
            "from_cache": False,
        }
