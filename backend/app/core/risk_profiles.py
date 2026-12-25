"""
Risk-Based Assessment Profiles (LOW / MEDIUM / HIGH) for FlawHawk 2.0.

Unlike cosmetic UI labels, each risk level produces concrete differences across:
- Nmap timing, script categories, UDP/service probe depth
- Nuclei template tags & exclusions (e.g. LOW=safe tags only vs MEDIUM=`nuclei -u` safe-filtered vs HIGH=comprehensive non-DoS)
- Web, API, JS/TS, SQLi/Ghauri, Kiterunner & Network protocol depth
- Concurrency limits and explicit confirmation guards for HIGH intrusive profiles
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Literal, Optional

RiskLevel = Literal["low", "medium", "high"]
_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def validate_cve_ids(raw_cves: str) -> List[str]:
    """Validate and normalize comma/whitespace-separated CVE identifiers (e.g. CVE-2024-6387)."""
    if not (raw_cves or "").strip():
        return []
    tokens = [t.strip().upper() for t in re.split(r"[\s,;]+", raw_cves.strip()) if t.strip()]
    out: List[str] = []
    seen: set[str] = set()
    for tok in tokens:
        if not _CVE_ID_RE.match(tok):
            raise ValueError(f"Invalid CVE identifier '{tok}'. Expected format CVE-YYYY-NNNN.")
        if tok not in seen:
            seen.add(tok)
            out.append(tok)
    return out

# Forbidden across ALL risk levels (never auto-run DoS, destructive writes, or raw exploitation)
ALWAYS_FORBIDDEN_NUCLEI_TAGS = ["dos", "fuzz", "intrusive", "exploit", "bruteforce", "brute-force"]
ALWAYS_FORBIDDEN_NMAP_CATEGORIES = "brute or exploit or dos or intrusive or fuzzer"


@dataclass(frozen=True)
class RiskExecutionProfile:
    level: RiskLevel
    label: str
    description: str
    operational_impact: str
    nmap_rate_pps: float
    nmap_timing: str
    nmap_service_scripts: str
    nmap_top_ports: int
    nuclei_mode: str  # "safe_tags" | "default_target_safe_filtered" | "intensive_non_dos"
    nuclei_tags: List[str]
    nuclei_exclude_tags: List[str]
    nuclei_rate_limit: Optional[int]
    nuclei_concurrency: int
    enable_js_deep_scan: bool
    enable_param_analysis: bool
    enable_sqli_non_destructive: bool
    enable_kiterunner_discovery: bool
    enable_cve_version_lookup: bool
    network_depth: str  # "passive_banner" | "standard_config" | "deep_enum"
    max_target_concurrency: int
    requires_explicit_confirmation: bool

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


RISK_PROFILES: Dict[RiskLevel, RiskExecutionProfile] = {
    "low": RiskExecutionProfile(
        level="low",
        label="LOW — Conservative Assessment",
        description="Minimal operational impact: passive-first checks, safe Nuclei tags, conservative Nmap timing with safe vuln NSE (no brute/dos/exploit), non-intrusive headers/TLS.",
        operational_impact="Very Low (<2-10 req/s; runs safe Nmap vuln NSE excluding brute/dos/exploit; no active SQLi/fuzzing)",
        nmap_rate_pps=10.0,
        nmap_timing="-T2",
        nmap_service_scripts="(default or safe or vuln) and not (dos or exploit or brute)",
        nmap_top_ports=1000,
        nuclei_mode="safe_tags",
        nuclei_tags=["misconfig", "exposure", "ssl", "tls", "tech"],
        nuclei_exclude_tags=["dos", "fuzz", "intrusive", "exploit", "bruteforce", "brute-force", "sqli", "rce", "xss"],
        nuclei_rate_limit=1,
        nuclei_concurrency=2,
        enable_js_deep_scan=True,
        enable_param_analysis=True,
        enable_sqli_non_destructive=False,
        enable_kiterunner_discovery=False,
        enable_cve_version_lookup=True,
        network_depth="passive_banner",
        max_target_concurrency=1,
        requires_explicit_confirmation=False,
    ),
    "medium": RiskExecutionProfile(
        level="medium",
        label="MEDIUM — Comprehensive Assessment",
        description="Standard authorized VAPT depth: equivalent of `nuclei -u <target>` with no `-rl` cap (excluding DoS/exploit/brute/fuzz), Nmap `--min-rate 140` safe+vuln NSE, SQLi non-destructive checks, JS/API audit.",
        operational_impact="Moderate (no forced `-rl` cap on Nuclei; Nmap `--min-rate 140`; executes standard non-DoS Nuclei templates and safe Nmap vuln NSE scripts)",
        nmap_rate_pps=140.0,
        nmap_timing="-T3",
        nmap_service_scripts="(default or safe or vuln) and not (dos or exploit or brute)",
        nmap_top_ports=1000,
        nuclei_mode="default_target_safe_filtered",
        nuclei_tags=[],  # Empty tag list = full default Nuclei run (`nuclei -u target -etags ...`)
        nuclei_exclude_tags=["dos", "exploit", "bruteforce", "brute-force", "fuzz"],
        nuclei_rate_limit=None,  # No -rl flag on MEDIUM; uses Nuclei's built-in default
        nuclei_concurrency=6,
        enable_js_deep_scan=True,
        enable_param_analysis=True,
        enable_sqli_non_destructive=True,
        enable_kiterunner_discovery=True,
        enable_cve_version_lookup=True,
        network_depth="standard_config",
        max_target_concurrency=2,
        requires_explicit_confirmation=False,
    ),
    "high": RiskExecutionProfile(
        level="high",
        label="HIGH — Intensive Assessment (Approval Required)",
        description="Deep authorized engagement: expanded NSE discovery/version/vuln checks, comprehensive non-DoS Nuclei coverage, full Kiterunner/parameter/JS analysis, SQLMap/Ghauri non-destructive param verification.",
        operational_impact="Elevated (higher active probe concurrency, expanded NSE & Nuclei templates; explicit impact approval required)",
        nmap_rate_pps=50.0,
        nmap_timing="-T3",
        nmap_service_scripts="(default or discovery or safe or version or vuln) and not (dos or exploit or brute)",
        nmap_top_ports=5000,
        nuclei_mode="intensive_non_dos",
        nuclei_tags=[],
        nuclei_exclude_tags=["dos", "exploit", "bruteforce", "brute-force"],
        nuclei_rate_limit=15,
        nuclei_concurrency=8,
        enable_js_deep_scan=True,
        enable_param_analysis=True,
        enable_sqli_non_destructive=True,
        enable_kiterunner_discovery=True,
        enable_cve_version_lookup=True,
        network_depth="deep_enum",
        max_target_concurrency=3,
        requires_explicit_confirmation=True,
    ),
}


def get_risk_profile(level: str = "medium") -> RiskExecutionProfile:
    norm = (level or "medium").lower().strip()
    if norm not in RISK_PROFILES:
        return RISK_PROFILES["medium"]
    return RISK_PROFILES[norm]  # type: ignore[index]


def validate_risk_request(level: str = "medium", approve_high_risk_intrusive: bool = False) -> RiskExecutionProfile:
    prof = get_risk_profile(level)
    if prof.requires_explicit_confirmation and not approve_high_risk_intrusive:
        raise ValueError(
            "HIGH risk assessment requires explicit confirmation (`approve_high_risk_intrusive=true`) "
            "due to elevated concurrency and expanded vulnerability check intensity."
        )
    return prof


def summarize_risk_plan(
    module: str,
    level: str = "medium",
    *,
    approve_high_risk_intrusive: bool = False,
) -> Dict[str, Any]:
    prof = get_risk_profile(level)
    if prof.requires_explicit_confirmation and not approve_high_risk_intrusive:
        warning = (
            "HIGH risk mode runs intensive non-DoS Nmap/Nuclei/Web/API checks at higher concurrency "
            "and requires explicit confirmation (`approve_high_risk_intrusive=true`)."
        )
    else:
        warning = ""

    tools_activated = {
        "network": ["nmap", "protocol_probes(30+)", "cve_version_intel"] + (["sslscan/testssl", "ssh-audit", "smbclient/ldapsearch/showmount"] if prof.level != "low" else []),
        "web": ["httpx", "web_headers_tls", "js_ts_analyzer", "pathplunderer"] + (["nuclei", "katana", "kiterunner", "sqlmap/ghauri_safe", "wapiti"] if prof.level != "low" else ["nuclei(safe_tags)"]),
        "api": ["openapi_postman_wsdl_parser", "js_ts_analyzer", "api_top10_checks"] + (["kiterunner", "arjun", "nuclei", "offat"] if prof.level != "low" else []),
        "redteam": ["endpointgalaxy_v4.12.0", "passive_ct_dns", "cloud_metadata"] + (["active_dns_wordlist", "kiterunner", "bloodhound_optional", "network_web_followup"] if prof.level != "low" else []),
        "cloud": ["cloud_cname_enum", "metadata_only_checks"] + (["trivy", "lazys3_meta"] if prof.level != "low" else ["trivy_local"]),
    }.get(module, ["core_assessors"])

    return {
        "module": module,
        "level": prof.level,
        "risk_level": prof.level,
        "label": prof.label,
        "description": prof.description,
        "operational_impact": prof.operational_impact,
        "tools_activated": tools_activated,
        "nuclei_mode": prof.nuclei_mode,
        "nuclei_tags": prof.nuclei_tags or ["all_default_templates"],
        "nuclei_exclude_tags": prof.nuclei_exclude_tags,
        "nuclei_rate_limit": prof.nuclei_rate_limit,
        "max_target_concurrency": prof.max_target_concurrency,
        "nmap_timing": prof.nmap_timing,
        "nmap_rate_pps": prof.nmap_rate_pps,
        "nmap_scripts": prof.nmap_service_scripts,
        "scan_intensity": "conservative" if prof.level == "low" else ("comprehensive" if prof.level == "medium" else "intensive"),
        "requires_explicit_confirmation": prof.requires_explicit_confirmation,
        "confirmation_warning": warning,
        "profile": prof.to_dict(),
    }
