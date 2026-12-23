"""Master scan orchestration, domain classification, and structured output writers."""

from __future__ import annotations

import asyncio
import os
import socket
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .__version__ import __version__
from .cli_tools import (
    amass_enum_for_asn,
    fetch_amass_active,
    fetch_amass_passive,
    fetch_asnmap_cidrs,
    fetch_assetfinder,
    fetch_cero,
    fetch_chaos_cli,
    fetch_dnsrecon,
    fetch_findomain,
    fetch_github_subdomains,
    fetch_gitlab_subdomains,
    fetch_subfinder,
    fetch_sublist3r,
    fetch_tlsx_san,
    fetch_uncover,
    get_asns_from_ips,
    resolve_host_to_ips,
)
from .company_discovery import (
    fetch_censys_org,
    fetch_crtsh_org,
    fetch_reversewhois_viewdns,
    fetch_shodan_org,
    fetch_theharvester,
)
from .config import BUILTIN_WORDLIST, DNS_TIMEOUT_DEFAULT, MAX_PERMUTATION_BASE
from .dns_engine import (
    MultiResolver,
    WildcardDetector,
    attempt_zone_transfer,
    bruteforce_subdomains,
    load_resolvers_file,
    permutation_scan,
    verify_domains_dns,
    verify_with_dnsx,
)
from .endpoints import (
    EndpointAggregator,
    collect_for_subdomain,
    gather_alive_detailed,
    gather_domains_detailed,
    has_media_extension,
    probe_sensitive_urls,
)
from .models import (
    DnsStatus,
    DomainRecord,
    EndpointRecord,
    ExtractedFilePathFinding,
    JsSecretFinding,
    RejectedCandidate,
    ScopeType,
    SensitiveFinding,
    TakeoverFinding,
    ValidationCategory,
)
from .crawler import crawl_live_host
from .dir_scan import run_dir_scan
from .js_secrets import scan_js_secrets, scan_potential_files
from .preflight import print_preflight_summary, run_preflight
from .recon import run_comprehensive_recon
from .reporting import build_juicy_highlights, print_segmented_cli_report, write_all_reports
from .takeover import scan_takeover_candidates
from .tool_health import TOOL_SPECS, check_single_tool
from .passive_sources import (
    fetch_alienvault_subdomains,
    fetch_anubis_db,
    fetch_binaryedge,
    fetch_bufferover,
    fetch_censys_subdomains,
    fetch_certspotter,
    fetch_chaos,
    fetch_crtsh,
    fetch_fullhunt,
    fetch_hackertarget,
    fetch_leakix,
    fetch_rapiddns,
    fetch_securitytrails,
    fetch_shodan_subdomains,
    fetch_threatcrowd,
    fetch_threatminer,
    fetch_urlscan_subdomains,
    fetch_virustotal,
    fetch_wayback_subdomains,
    fetch_zoomeye,
)
from .state import ScanCheckpoint
from .utils import COLORS, DiagnosticLogger, atomic_write_json, atomic_write_lines
from .validation import classify_scope, extract_host, is_in_scope, normalize_url, validate_and_normalize_domain


class DiscoveryCollector:
    """Collects, normalizes, validates, deduplicates, and classifies candidate domains."""

    def __init__(
        self,
        root_domain: str,
        *,
        strict_scope: bool = False,
        records: Optional[Dict[str, DomainRecord]] = None,
        rejected: Optional[Dict[str, RejectedCandidate]] = None,
        source_counts: Optional[Dict[str, int]] = None,
    ):
        self.root_domain = root_domain.lower().rstrip(".")
        self.strict_scope = strict_scope
        self.records: Dict[str, DomainRecord] = records if records is not None else {}
        self.rejected: Dict[str, RejectedCandidate] = rejected if rejected is not None else {}
        self.source_counts: Dict[str, int] = source_counts if source_counts is not None else {}

        if self.root_domain not in self.records:
            self.records[self.root_domain] = DomainRecord(
                domain=self.root_domain,
                raw_inputs={self.root_domain},
                sources={"target"},
                scope=ScopeType.TARGET_ROOT,
                validation_status="valid",
                category=ValidationCategory.VALID_UNRESOLVED,
            )

    def add_candidates(
        self,
        source_name: str,
        raw_candidates: Iterable[str],
        *,
        from_company_source: bool = False,
        allow_leading_wildcard_strip: bool = False,
        first_seen_map: Optional[Dict[str, str]] = None,
        announce: bool = True,
    ) -> int:
        valid_added: Set[str] = set()
        for raw in raw_candidates:
            raw_str = str(raw or "").strip()
            if not raw_str:
                continue
            outcome = validate_and_normalize_domain(
                raw_str,
                allow_leading_wildcard_strip=allow_leading_wildcard_strip,
            )
            if not outcome.is_valid:
                rej_key = f"{source_name}:{raw_str}"
                self.rejected[rej_key] = RejectedCandidate(
                    raw=raw_str,
                    source=source_name,
                    reason=outcome.reason,
                )
                continue

            norm = outcome.normalized
            in_target_scope = is_in_scope(norm, self.root_domain)
            if not in_target_scope and (not from_company_source or self.strict_scope):
                rej_key = f"{source_name}:{raw_str}"
                self.rejected[rej_key] = RejectedCandidate(
                    raw=raw_str,
                    source=source_name,
                    reason="out_of_scope",
                    normalized_candidate=norm,
                )
                continue

            scope_type = classify_scope(norm, self.root_domain, from_company_source=from_company_source)
            rec = self.records.get(norm)
            if rec is None:
                rec = DomainRecord(
                    domain=norm,
                    scope=scope_type,
                    validation_status="valid",
                    category=ValidationCategory.VALID_UNRESOLVED,
                )
                self.records[norm] = rec
            else:
                # Upgrade company_asset -> target_subdomain if also seen in target scope
                if in_target_scope and rec.scope == ScopeType.COMPANY_ASSET:
                    rec.scope = scope_type

            rec.raw_inputs.add(raw_str)
            rec.sources.add(source_name)
            if first_seen_map and norm in first_seen_map:
                ts = first_seen_map[norm]
                if ts and (not rec.first_seen or ts < rec.first_seen):
                    rec.first_seen = ts
            valid_added.add(norm)

        self.source_counts[source_name] = len(valid_added)
        if announce and valid_added:
            print(COLORS.Fore.CYAN + f"  ✓ [{source_name}] added {len(valid_added)} subdomains")
        return len(valid_added)


def classify_records_with_dns(
    collector: DiscoveryCollector,
    args,
    resolver: MultiResolver,
    detector: WildcardDetector,
    logger: Optional[DiagnosticLogger] = None,
) -> Dict[str, List[DomainRecord]]:
    """
    Verify syntactically valid records via DNS + Wildcard detection (+ optional DNSX)
    and separate them strictly into result categories.
    """
    valid_domains = sorted(collector.records.keys())
    run_dns = not getattr(args, "no_dns_verify", False)

    if run_dns and valid_domains:
        print(COLORS.Fore.MAGENTA + "\n[Phase 8] Multi-resolver DNS & wildcard classification")
        dns_results = verify_domains_dns(valid_domains, collector.root_domain, resolver, detector)
        for dom, (dns_res, is_wc, wc_reason) in dns_results.items():
            rec = collector.records[dom]
            rec.dns_status = dns_res.status
            rec.resolved_ips = list(dns_res.ips or dns_res.ipv6)
            rec.cname_targets = list(dns_res.cnames)
            rec.is_wildcard = is_wc
            rec.wildcard_reason = wc_reason

            if is_wc:
                rec.category = ValidationCategory.POTENTIAL_WILDCARD
            elif dns_res.status == DnsStatus.RESOLVED:
                rec.category = ValidationCategory.VALID_RESOLVED
            else:
                rec.category = ValidationCategory.VALID_UNRESOLVED
            rec.compute_confidence()

    # Optional external DNSX verification pass
    if getattr(args, "dnsx_verify", False) and valid_domains:
        print(COLORS.Fore.MAGENTA + "\n[Phase 8b] External DNSX verification pass")
        dnsx_verified = verify_with_dnsx(valid_domains, root_domain=collector.root_domain, logger=logger)
        if dnsx_verified is not None:
            dnsx_set = set(dnsx_verified)
            for dom, rec in collector.records.items():
                if dom in dnsx_set:
                    if not rec.is_wildcard:
                        rec.dns_status = DnsStatus.RESOLVED
                        rec.category = ValidationCategory.VALID_RESOLVED
                elif not run_dns:
                    # Only mark unresolved if DNSX ran standalone without built-in DNS
                    if dom != collector.root_domain:
                        rec.dns_status = DnsStatus.NXDOMAIN
                        rec.category = ValidationCategory.VALID_UNRESOLVED
                rec.compute_confidence()

    categories: Dict[str, List[DomainRecord]] = {
        ValidationCategory.VALID_RESOLVED: [],
        ValidationCategory.VALID_UNRESOLVED: [],
        ValidationCategory.POTENTIAL_WILDCARD: [],
    }
    for dom in sorted(collector.records.keys()):
        rec = collector.records[dom]
        rec.compute_confidence()
        categories.setdefault(rec.category, []).append(rec)
    return categories


def run_subdomain_discovery(
    domain: str,
    company: str,
    args,
    api_keys: Dict[str, str],
    *,
    collector: Optional[DiscoveryCollector] = None,
    checkpoint: Optional[ScanCheckpoint] = None,
    resolver: Optional[MultiResolver] = None,
    detector: Optional[WildcardDetector] = None,
    logger: Optional[DiagnosticLogger] = None,
) -> Set[str]:
    """
    Master 8-phase subdomain discovery engine.
    Returns a deduplicated set of validated subdomains (legacy-compatible return type),
    while populating `collector` with full validation/DNS/wildcard/source metadata.
    """
    if collector is None:
        collector = DiscoveryCollector(domain, strict_scope=getattr(args, "strict_scope", False))

    custom_resolvers = load_resolvers_file(getattr(args, "resolvers", None))
    if resolver is None:
        resolver = MultiResolver(
            resolvers=custom_resolvers or None,
            timeout=float(getattr(args, "dns_timeout", DNS_TIMEOUT_DEFAULT) or DNS_TIMEOUT_DEFAULT),
        )
    if detector is None:
        detector = WildcardDetector(resolver)

    timeout = float(getattr(args, "timeout", 12.0) or 12.0)
    retries = int(getattr(args, "retries", 2) or 2)
    first_seen_meta: Dict[str, str] = {}

    def _sync_cp(phase_id: str):
        if checkpoint is not None:
            checkpoint.records = collector.records
            checkpoint.rejected = collector.rejected
            checkpoint.source_counts = collector.source_counts
            checkpoint.mark_phase_done(phase_id)

    # ── Phase 1: CLI tools ───────────────────────────────────────────────────
    if checkpoint and checkpoint.is_phase_done("phase1_cli"):
        print(COLORS.Fore.YELLOW + "\n[Phase 1] Resumed (already completed)")
    else:
        print(COLORS.Fore.MAGENTA + "\n[Phase 1] CLI-based subdomain tools")
        if not getattr(args, "no_external_tools", False):
            if not getattr(args, "no_amass_passive", False):
                collector.add_candidates("amass-passive", fetch_amass_passive(domain, logger=logger))
            if not getattr(args, "no_amass_active", False):
                collector.add_candidates("amass-active", fetch_amass_active(domain, logger=logger))
            if not getattr(args, "no_assetfinder", False):
                collector.add_candidates("assetfinder", fetch_assetfinder(domain, logger=logger))
            if not getattr(args, "no_subfinder", False):
                collector.add_candidates("subfinder", fetch_subfinder(domain, logger=logger))
            if not getattr(args, "no_findomain", False):
                collector.add_candidates("findomain", fetch_findomain(domain, logger=logger))
            collector.add_candidates("chaos-cli", fetch_chaos_cli(domain, api_key=api_keys.get("chaos", ""), logger=logger))
            collector.add_candidates("github-subdomains", fetch_github_subdomains(domain, github_token=api_keys.get("github", ""), logger=logger))
            collector.add_candidates("gitlab-subdomains", fetch_gitlab_subdomains(domain, gitlab_token=api_keys.get("gitlab", ""), logger=logger))
            collector.add_candidates("sublist3r", fetch_sublist3r(domain, logger=logger))
            collector.add_candidates("tlsx", fetch_tlsx_san(domain, logger=logger))
            collector.add_candidates("cero", fetch_cero(domain, logger=logger))
            collector.add_candidates("uncover", fetch_uncover(domain, logger=logger))
            collector.add_candidates("dnsrecon", fetch_dnsrecon(domain, logger=logger))
        else:
            print(COLORS.Fore.YELLOW + "    [CLI] skipped (--no-external-tools)")
        _sync_cp("phase1_cli")

    # ── Phase 2: Free passive APIs ───────────────────────────────────────────
    if checkpoint and checkpoint.is_phase_done("phase2_passive"):
        print(COLORS.Fore.YELLOW + "\n[Phase 2] Resumed (already completed)")
    else:
        print(COLORS.Fore.MAGENTA + "\n[Phase 2] Free passive API sources")
        if not getattr(args, "no_passive_apis", False):
            collector.add_candidates(
                "crt.sh",
                fetch_crtsh(domain, timeout=max(timeout, 20.0), retries=retries, logger=logger, first_seen_out=first_seen_meta),
                first_seen_map=first_seen_meta,
            )
            collector.add_candidates("hackertarget", fetch_hackertarget(domain, timeout=max(timeout, 20.0), retries=retries, logger=logger))
            collector.add_candidates(
                "certspotter",
                fetch_certspotter(domain, timeout=max(timeout, 20.0), retries=retries, logger=logger, first_seen_out=first_seen_meta),
                first_seen_map=first_seen_meta,
            )
            collector.add_candidates("rapiddns", fetch_rapiddns(domain, timeout=max(timeout, 20.0), retries=retries, logger=logger))
            collector.add_candidates("bufferover", fetch_bufferover(domain, timeout=max(timeout, 15.0), retries=min(retries, 1), logger=logger))
            collector.add_candidates("threatminer", fetch_threatminer(domain, timeout=max(timeout, 20.0), retries=min(retries, 1), logger=logger))
            collector.add_candidates("threatcrowd", fetch_threatcrowd(domain, timeout=max(timeout, 15.0), retries=min(retries, 1), logger=logger))
            collector.add_candidates(
                "alienvault-dns",
                fetch_alienvault_subdomains(domain, api_keys.get("otx"), timeout=max(timeout, 20.0), retries=retries, logger=logger, first_seen_out=first_seen_meta),
                first_seen_map=first_seen_meta,
            )
            collector.add_candidates(
                "leakix",
                fetch_leakix(domain, api_keys.get("leakix"), timeout=max(timeout, 20.0), retries=retries, logger=logger, first_seen_out=first_seen_meta),
                first_seen_map=first_seen_meta,
            )
            collector.add_candidates("anubis-db", fetch_anubis_db(domain, timeout=max(timeout, 15.0), retries=min(retries, 1), logger=logger))
            collector.add_candidates("urlscan-dns", fetch_urlscan_subdomains(domain, api_keys.get("urlscan"), timeout=max(timeout, 20.0), retries=min(retries, 1), logger=logger))
            if not getattr(args, "no_wayback", False):
                collector.add_candidates("wayback-dns", fetch_wayback_subdomains(domain, timeout=max(timeout, 20.0), retries=min(retries, 1), logger=logger))
        else:
            print(COLORS.Fore.YELLOW + "    [Passive APIs] skipped (--no-passive-apis)")
        _sync_cp("phase2_passive")

    # ── Phase 3: API-key sources ─────────────────────────────────────────────
    if checkpoint and checkpoint.is_phase_done("phase3_apikeys"):
        print(COLORS.Fore.YELLOW + "\n[Phase 3] Resumed (already completed)")
    else:
        print(COLORS.Fore.MAGENTA + "\n[Phase 3] API-key based sources")
        if api_keys.get("shodan"):
            collector.add_candidates("shodan-dns", fetch_shodan_subdomains(domain, api_keys["shodan"], timeout=max(timeout, 20.0), retries=retries, logger=logger))
        if api_keys.get("securitytrails"):
            collector.add_candidates("securitytrails", fetch_securitytrails(domain, api_keys["securitytrails"], timeout=max(timeout, 20.0), retries=retries, logger=logger))
        if api_keys.get("virustotal"):
            collector.add_candidates(
                "virustotal",
                fetch_virustotal(domain, api_keys["virustotal"], timeout=max(timeout, 20.0), retries=retries, logger=logger, first_seen_out=first_seen_meta),
                first_seen_map=first_seen_meta,
            )
        if api_keys.get("fullhunt"):
            collector.add_candidates("fullhunt", fetch_fullhunt(domain, api_keys["fullhunt"], timeout=max(timeout, 20.0), retries=retries, logger=logger))
        if api_keys.get("binaryedge"):
            collector.add_candidates("binaryedge", fetch_binaryedge(domain, api_keys["binaryedge"], timeout=max(timeout, 20.0), retries=retries, logger=logger))
        if api_keys.get("censys_token") or (api_keys.get("censys_id") and api_keys.get("censys_secret")):
            collector.add_candidates(
                "censys",
                fetch_censys_subdomains(
                    domain,
                    api_keys.get("censys_id", ""),
                    api_keys.get("censys_secret", ""),
                    api_token=api_keys.get("censys_token", ""),
                    org_id=api_keys.get("censys_org_id", ""),
                    timeout=max(timeout, 25.0),
                    retries=retries,
                    logger=logger,
                ),
            )
        if api_keys.get("chaos"):
            collector.add_candidates("chaos", fetch_chaos(domain, api_keys["chaos"], timeout=max(timeout, 20.0), retries=retries, logger=logger))
        if api_keys.get("zoomeye"):
            collector.add_candidates("zoomeye", fetch_zoomeye(domain, api_keys["zoomeye"], timeout=max(timeout, 20.0), retries=retries, logger=logger))
        _sync_cp("phase3_apikeys")

    # ── Phase 4: Company name discovery ─────────────────────────────────────
    if checkpoint and checkpoint.is_phase_done("phase4_company"):
        print(COLORS.Fore.YELLOW + "\n[Phase 4] Resumed (already completed)")
    else:
        if company:
            print(COLORS.Fore.MAGENTA + f"\n[Phase 4] Company-name discovery for '{company}'")
            collector.add_candidates(
                "crt.sh/org",
                fetch_crtsh_org(company, timeout=max(timeout, 25.0), retries=retries, logger=logger, first_seen_out=first_seen_meta),
                from_company_source=True,
                first_seen_map=first_seen_meta,
            )
            collector.add_candidates(
                "reversewhois",
                fetch_reversewhois_viewdns(company, timeout=max(timeout, 20.0), retries=retries, logger=logger),
                from_company_source=True,
            )
            if not getattr(args, "no_external_tools", False):
                collector.add_candidates(
                    "theharvester",
                    fetch_theharvester(domain, company, logger=logger),
                    from_company_source=True,
                )
            if api_keys.get("shodan"):
                collector.add_candidates(
                    "shodan/org",
                    fetch_shodan_org(company, api_keys["shodan"], timeout=max(timeout, 25.0), retries=retries, logger=logger),
                    from_company_source=True,
                )
            if api_keys.get("censys_token") or (api_keys.get("censys_id") and api_keys.get("censys_secret")):
                collector.add_candidates(
                    "censys/org",
                    fetch_censys_org(
                        company,
                        api_keys.get("censys_id", ""),
                        api_keys.get("censys_secret", ""),
                        api_token=api_keys.get("censys_token", ""),
                        org_id=api_keys.get("censys_org_id", ""),
                        timeout=max(timeout, 25.0),
                        retries=retries,
                        logger=logger,
                    ),
                    from_company_source=True,
                )
        else:
            print(COLORS.Fore.YELLOW + "\n[Phase 4] Skipped (no --company name provided)")
        _sync_cp("phase4_company")

    # ── Phase 5: Active techniques ───────────────────────────────────────────
    wc_sig = detector.probe_zone(domain)
    if wc_sig["active"]:
        first_wc = sorted(wc_sig["ips"])[:1] or sorted(wc_sig["ipv6"])[:1] or sorted(wc_sig["cnames"])[:1]
        print(COLORS.Fore.YELLOW + f"    [Wildcard] active on {domain} -> {first_wc[0] if first_wc else 'detected'}")

    if checkpoint and checkpoint.is_phase_done("phase5_active"):
        print(COLORS.Fore.YELLOW + "\n[Phase 5] Resumed (already completed)")
    else:
        print(COLORS.Fore.MAGENTA + "\n[Phase 5] Active discovery techniques")
        if not getattr(args, "no_zone_transfer", False):
            zt = attempt_zone_transfer(domain, logger=logger)
            collector.add_candidates("zone-transfer", zt)
        else:
            print(COLORS.Fore.YELLOW + "    [ZoneTransfer] skipped (--no-zone-transfer)")

        if not getattr(args, "no_bruteforce", False):
            wordlist = list(BUILTIN_WORDLIST)
            wl_path = getattr(args, "wordlist", "")
            if wl_path and os.path.isfile(wl_path):
                print(COLORS.Fore.CYAN + f"    [BruteForce] loading external wordlist: {wl_path}")
                with open(wl_path, "r", encoding="utf-8", errors="ignore") as fh:
                    external = [line.strip() for line in fh if line.strip()]
                wordlist = list(dict.fromkeys(wordlist + external))
            elif wl_path:
                print(COLORS.Fore.YELLOW + f"    [BruteForce] wordlist not found ({wl_path}); using built-in list")

            bf = bruteforce_subdomains(
                domain,
                wordlist,
                resolver=resolver,
                resolvers_list=custom_resolvers or None,
                allow_external_tools=not getattr(args, "no_external_tools", False),
                logger=logger,
            )
            collector.add_candidates("bruteforce", bf)
        else:
            print(COLORS.Fore.YELLOW + "    [BruteForce] skipped (--no-bruteforce)")
        _sync_cp("phase5_active")

    # ── Phase 6: ASN enrichment ──────────────────────────────────────────────
    if checkpoint and checkpoint.is_phase_done("phase6_asn"):
        print(COLORS.Fore.YELLOW + "\n[Phase 6] Resumed (already completed)")
    else:
        print(COLORS.Fore.MAGENTA + "\n[Phase 6] ASN enrichment")
        if not getattr(args, "no_asn", False):
            if not getattr(args, "no_external_tools", False):
                asnmap_cidrs = fetch_asnmap_cidrs(domain, company=company, logger=logger)
                if asnmap_cidrs:
                    print(COLORS.Fore.CYAN + f"    [asnmap] {len(asnmap_cidrs)} CIDR range(s): {', '.join(asnmap_cidrs[:10])}")
            all_ips: Set[str] = set()
            for host in sorted(collector.records.keys()):
                if is_in_scope(host, domain):
                    for ip in resolve_host_to_ips(host):
                        all_ips.add(ip)
            if all_ips:
                print(COLORS.Fore.CYAN + f"    Resolved {len(all_ips)} IPs; querying ipinfo for ASNs...")
                asns = get_asns_from_ips(
                    sorted(all_ips)[:50],
                    ipinfo_token=api_keys.get("ipinfo", ""),
                    logger=logger,
                )
                if asns:
                    print(COLORS.Fore.CYAN + f"    ASNs found: {', '.join(sorted(asns))}")
                    if not getattr(args, "no_external_tools", False):
                        for asn in sorted(asns):
                            collector.add_candidates(f"amass/asn-{asn}", amass_enum_for_asn(asn, domain, logger=logger))
                else:
                    print(COLORS.Fore.YELLOW + "    No ASNs found (possible rate-limit)")
            else:
                print(COLORS.Fore.YELLOW + "    No IPs resolved — skipping ASN enrichment")
        else:
            print(COLORS.Fore.YELLOW + "    [ASN] skipped (--no-asn)")
        _sync_cp("phase6_asn")

    # ── Phase 7: Permutation scanning ───────────────────────────────────────
    if checkpoint and checkpoint.is_phase_done("phase7_permutations"):
        print(COLORS.Fore.YELLOW + "\n[Phase 7] Resumed (already completed)")
    else:
        if not getattr(args, "no_permutations", False):
            print(COLORS.Fore.MAGENTA + "\n[Phase 7] Subdomain permutation scanning")
            known = [
                s for s in sorted(collector.records.keys())
                if s != domain and is_in_scope(s, domain)
            ][:MAX_PERMUTATION_BASE]
            perms = permutation_scan(
                domain,
                known,
                resolver=resolver,
                resolvers_list=custom_resolvers or None,
                allow_external_tools=not getattr(args, "no_external_tools", False),
                logger=logger,
            )
            collector.add_candidates("permutations", perms)
        else:
            print(COLORS.Fore.YELLOW + "\n[Phase 7] Permutations skipped (--no-permutations)")
        _sync_cp("phase7_permutations")

    # ── Phase 8: Multi-resolver DNS & wildcard classification ───────────────
    categories = classify_records_with_dns(collector, args, resolver, detector, logger=logger)
    _sync_cp("phase8_dns")

    # Print transparent summary
    print(COLORS.Fore.MAGENTA + "\n[Validation & Classification Summary]")
    print(f"  Valid & DNS-resolved : {len(categories.get(ValidationCategory.VALID_RESOLVED, []))}")
    print(f"  Valid (unresolved)   : {len(categories.get(ValidationCategory.VALID_UNRESOLVED, []))}")
    print(f"  Potential wildcard   : {len(categories.get(ValidationCategory.POTENTIAL_WILDCARD, []))}")
    print(f"  Rejected candidates  : {len(collector.rejected)}")

    if collector.source_counts:
        print(COLORS.Fore.MAGENTA + "\n[Subdomain Source Summary]")
        max_val = max(collector.source_counts.values()) or 1
        for src, count in sorted(collector.source_counts.items(), key=lambda x: -x[1]):
            bar = "#" * min(30, int(count * 30 / max_val)) if count > 0 else ""
            print(f"  {COLORS.Fore.CYAN}{src:<25}{COLORS.Style.RESET_ALL} {bar} {count}")

    include_unresolved = getattr(args, "include_unresolved", False) or getattr(args, "no_dns_verify", False)
    selected: Set[str] = {domain}
    for rec in categories.get(ValidationCategory.VALID_RESOLVED, []):
        selected.add(rec.domain)
    if include_unresolved:
        for rec in categories.get(ValidationCategory.VALID_UNRESOLVED, []):
            selected.add(rec.domain)
    return selected


def execute_scan(domain: str, args, api_keys: Dict[str, str], logger: DiagnosticLogger) -> int:
    """Run full scan pipeline (subdomains, endpoints, probing, categorized outputs, JSON report)."""
    company = (getattr(args, "company", "") or "").strip()
    out_dir_arg = (getattr(args, "output", "") or "").strip()
    base_out = Path(out_dir_arg).expanduser().resolve() if out_dir_arg else Path(domain).resolve()
    base_out.mkdir(parents=True, exist_ok=True)

    state_path = base_out / "scan_state.json"
    checkpoint: Optional[ScanCheckpoint] = None
    if getattr(args, "resume", False):
        try:
            loaded = ScanCheckpoint.load(state_path, domain)
            if loaded is not None:
                checkpoint = loaded
                logger.info(f"[+] Resuming scan from checkpoint: {state_path}", COLORS.Fore.GREEN)
            else:
                checkpoint = ScanCheckpoint(state_path, domain, args.mode, company)
        except ValueError as exc:
            logger.error(f"[!] {exc}")
            return 2
    else:
        checkpoint = ScanCheckpoint(state_path, domain, args.mode, company)

    collector = DiscoveryCollector(
        domain,
        strict_scope=getattr(args, "strict_scope", False),
        records=checkpoint.records,
        rejected=checkpoint.rejected,
        source_counts=checkpoint.source_counts,
    )

    custom_resolvers = load_resolvers_file(getattr(args, "resolvers", None))
    resolver = MultiResolver(
        resolvers=custom_resolvers or None,
        timeout=float(getattr(args, "dns_timeout", DNS_TIMEOUT_DEFAULT) or DNS_TIMEOUT_DEFAULT),
    )
    detector = WildcardDetector(resolver)

    # ── Before-Scan Workflow: Config -> API Preflight -> Tool Health -> Scope ──
    preflight_results = []
    if not getattr(args, "skip_preflight", False):
        has_any_key = any(bool(v) for v in api_keys.values())
        if has_any_key:
            preflight_results, api_keys = run_preflight(
                api_keys,
                offline=getattr(args, "offline", False),
                timeout=min(float(getattr(args, "timeout", 12.0) or 12.0), 8.0),
                logger=logger,
            )
            if not getattr(args, "quiet", False):
                print_preflight_summary(preflight_results, show_missing=False)
            logger.set_secrets([v for v in api_keys.values() if v])
            disabled_msgs = [
                f"{r.service} ({r.status})"
                for r in preflight_results
                if not r.enabled_for_scan and r.status != "Missing"
            ]
            if disabled_msgs:
                logger.warn(f"[!] Disabled invalid/rejected integrations for this scan: {', '.join(disabled_msgs)}")

    available_tools: List[str] = []
    missing_tools: List[str] = []
    missing_details: List[Dict[str, str]] = []
    from .utils import find_executable
    for spec in TOOL_SPECS:
        if find_executable(spec.executables):
            available_tools.append(spec.name)
        else:
            missing_tools.append(spec.name)
            missing_details.append({"name": spec.name, "description": spec.description})

    _tool_groups = (
        ("Subdomain / Passive", {"subfinder", "assetfinder", "findomain", "amass", "chaos", "github-subdomains", "gitlab-subdomains", "sublist3r", "tlsx", "cero", "uncover"}),
        ("DNS / ASN / Recon", {"dnsx", "puredns", "shuffledns", "massdns", "dnsgen", "altdns", "asnmap", "dnsrecon", "theHarvester", "whois", "dig"}),
        ("Archive / Crawling", {"gau", "urlfinder", "waybackurls", "hakrawler", "gospider", "katana"}),
        ("Secrets / Scan / Git", {"trufflehog", "gitleaks", "gitdorker", "nmap", "pathplunderer", "dirb", "git"}),
    )

    if not getattr(args, "quiet", False):
        if available_tools:
            logger.info(
                f"[+] External tools available ({len(available_tools)}): {', '.join(available_tools)}",
                COLORS.Fore.CYAN,
            )
        else:
            logger.warn("[WARNING] External tools available (0): none detected in PATH or managed tools dir.")
        if missing_tools:
            logger.warn(
                f"[WARNING] External tools missing ({len(missing_tools)}/{len(TOOL_SPECS)}): {', '.join(missing_tools)}"
            )
            missing_set = set(missing_tools)
            grouped_seen: Set[str] = set()
            for grp_label, grp_names in _tool_groups:
                grp_missing = sorted(missing_set & grp_names)
                if grp_missing:
                    grouped_seen.update(grp_missing)
                    logger.warn(f"[WARNING]   - {grp_label:<20}: {', '.join(grp_missing)}")
            ungrouped = sorted(missing_set - grouped_seen)
            if ungrouped:
                logger.warn(f"[WARNING]   - {'Other':<20}: {', '.join(ungrouped)}")
        if getattr(args, "no_external_tools", False):
            logger.warn("[WARNING] External CLI execution disabled (--no-external-tools); using built-in Python sources.")
        elif missing_tools:
            logger.warn("[WARNING] Affected phases will skip missing binaries or fall back to built-in Python modules.")
            logger.info("    Tip: run '--check-tools' or '--update-tools' to audit/install optional tools.", COLORS.Fore.WHITE)

    active_keys = [k for k, v in api_keys.items() if v]
    if active_keys:
        logger.info(f"[+] Active API keys: {', '.join(active_keys)}", COLORS.Fore.GREEN)
    else:
        logger.warn("[!] No verified/active API keys configured; running free passive and archive sources.")
    if company:
        logger.info(f"[+] Company mode enabled: '{company}'", COLORS.Fore.GREEN)

    logger.info(
        f"[+] Starting EndpointGalaxy v{__version__} for {domain} at {datetime.now(timezone.utc).isoformat()}",
        COLORS.Fore.GREEN,
    )
    logger.info(f"[+] Mode: {args.mode} | Output: {base_out}\n", COLORS.Fore.GREEN)

    do_subdomains = args.mode in ("subdomains", "both")
    do_endpoints = args.mode in ("endpoints", "both")

    subdomains: Set[str] = {domain}
    if do_subdomains:
        subdomains = run_subdomain_discovery(
            domain,
            company,
            args,
            api_keys,
            collector=collector,
            checkpoint=checkpoint,
            resolver=resolver,
            detector=detector,
            logger=logger,
        )
    else:
        # Endpoints-only mode with --company: run company discovery + default active subdomain brute forcing + DNS verify
        if company:
            logger.info(f"\n[Company Domain Lookup] Discovering assets for '{company}'...", COLORS.Fore.MAGENTA)
            timeout_v = float(getattr(args, "timeout", 12.0) or 12.0)
            retries_v = int(getattr(args, "retries", 2) or 2)
            collector.add_candidates("crt.sh/org", fetch_crtsh_org(company, timeout=max(timeout_v, 25.0), retries=retries_v, logger=logger), from_company_source=True)
            collector.add_candidates("reversewhois", fetch_reversewhois_viewdns(company, timeout=max(timeout_v, 20.0), retries=retries_v, logger=logger), from_company_source=True)
            if not getattr(args, "no_external_tools", False):
                collector.add_candidates("theharvester", fetch_theharvester(domain, company, logger=logger), from_company_source=True)
            if api_keys.get("shodan"):
                collector.add_candidates("shodan/org", fetch_shodan_org(company, api_keys["shodan"], timeout=max(timeout_v, 25.0), retries=retries_v, logger=logger), from_company_source=True)
            if api_keys.get("censys_id") and api_keys.get("censys_secret"):
                collector.add_candidates("censys/org", fetch_censys_org(company, api_keys["censys_id"], api_keys["censys_secret"], timeout=max(timeout_v, 25.0), retries=retries_v, logger=logger), from_company_source=True)
            if not getattr(args, "no_bruteforce", False):
                wordlist = list(BUILTIN_WORDLIST)
                wl_path = getattr(args, "wordlist", "")
                if wl_path and os.path.isfile(wl_path):
                    with open(wl_path, "r", encoding="utf-8", errors="ignore") as fh:
                        wordlist = list(dict.fromkeys(wordlist + [line.strip() for line in fh if line.strip()]))
                bf = bruteforce_subdomains(
                    domain,
                    wordlist,
                    resolver=resolver,
                    resolvers_list=custom_resolvers or None,
                    allow_external_tools=not getattr(args, "no_external_tools", False),
                    logger=logger,
                )
                collector.add_candidates("bruteforce", bf)
        classify_records_with_dns(collector, args, resolver, detector, logger=logger)

    # ── Subdomain Takeover Detection (non-destructive) ────────────────────────
    takeover_findings: List[TakeoverFinding] = []
    if not getattr(args, "no_takeover", False):
        in_scope_records = [
            r for r in collector.records.values()
            if is_in_scope(r.domain, domain) and r.category != ValidationCategory.POTENTIAL_WILDCARD
        ]
        if in_scope_records:
            logger.info("\n[Subdomain Takeover Check]", COLORS.Fore.MAGENTA)
            takeover_findings = scan_takeover_candidates(
                in_scope_records,
                domain,
                resolver=resolver,
                max_workers=min(10, max(2, args.domain_concurrency)),
                timeout=min(float(args.timeout), 8.0),
                logger=logger,
            )

    # Probe hosts (and collect endpoints when requested)
    in_scope_endpoints: List[str] = []
    company_endpoints: List[str] = []
    excluded_endpoints: List[str] = []
    sensitive_out: List[str] = []
    sensitive_findings: List[SensitiveFinding] = []
    js_secret_findings: List[JsSecretFinding] = []
    file_path_findings: List[ExtractedFilePathFinding] = []
    crawler_js_cache: Dict[str, Tuple[int, str, str]] = {}
    crawler_text_cache: Dict[str, Tuple[int, str, str]] = {}
    crawled_urls_all: Set[str] = set()
    host_http_map: Dict[str, Tuple[Optional[int], str]] = {}
    alive_lines: List[str] = []
    alive_detailed_rows: List[Dict[str, Any]] = []
    domain_hosts_rows: List[Dict[str, Any]] = []
    tool_counts: Dict[str, int] = defaultdict(int)
    endpoint_stats: Dict[str, int] = {}
    aggregator: Optional[EndpointAggregator] = None
    all_endpoints_path: Optional[Path] = None

    # Default crawl targets (used by all modes: subdomains, endpoints, both)
    company_assets_all = sorted(
        r.domain for r in collector.records.values()
        if r.scope == ScopeType.COMPANY_ASSET and r.category == ValidationCategory.VALID_RESOLVED
    )
    crawl_targets = sorted(
        {domain}
        | {
            r.domain
            for r in collector.records.values()
            if r.category == ValidationCategory.VALID_RESOLVED
            and is_in_scope(r.domain, domain)
        }
        | set(company_assets_all if not getattr(args, "strict_scope", False) else ())
    )

    if not do_endpoints:
        all_hosts = sorted(set(subdomains) | set(crawl_targets))
        if all_hosts and not getattr(args, "no_http_probe", False):
            try:
                domain_results = asyncio.run(gather_domains_detailed(all_hosts, args.domain_concurrency, args.timeout))
            except Exception:
                domain_results = []
            for host, code, p_status, p_err in sorted(domain_results or [], key=lambda x: x[0]):
                host_http_map[host] = (code, p_status)
                if host in collector.records:
                    collector.records[host].http_status = code
                    collector.records[host].compute_confidence()
                label = str(code) if code is not None else p_status.upper()
                domain_hosts_rows.append({"host": host, "status_label": label, "http_status": code, "probe_status": p_status, "error": p_err})
        if not domain_hosts_rows:
            for h in all_hosts:
                rec = collector.records.get(h)
                if rec and rec.resolved_ips:
                    domain_hosts_rows.append({"host": h, "status_label": f"RESOLVE:{rec.resolved_ips[0]}", "http_status": None, "probe_status": "dns_only", "error": ""})
                else:
                    domain_hosts_rows.append({"host": h, "status_label": "NOT_TESTED", "http_status": None, "probe_status": "not_tested", "error": ""})
    else:
        logger.info("\n[Endpoint Collection Phase]", COLORS.Fore.MAGENTA)
        company_assets = company_assets_all
        aggregator = EndpointAggregator(
            domain,
            company_domains=company_assets,
            strict_scope=getattr(args, "strict_scope", False),
        )

        # Collect archive endpoints across valid target subdomains + verified company domains (if --company)
        target_subs = sorted(
            {domain}
            | {
                r.domain
                for r in collector.records.values()
                if r.category in (ValidationCategory.VALID_RESOLVED, ValidationCategory.VALID_UNRESOLVED)
                and is_in_scope(r.domain, domain)
            }
            | set(company_assets if not getattr(args, "strict_scope", False) else ())
        )
        crawl_targets = target_subs

        # Pre-check root HTTP status for resolved hosts so 403/404/timeout hosts still get archive coverage
        if not getattr(args, "no_http_probe", False):
            live_candidates = [
                h for h in target_subs
                if (collector.records.get(h) is None or collector.records[h].dns_status == DnsStatus.RESOLVED)
            ]
            if live_candidates:
                try:
                    pre_probes = asyncio.run(gather_domains_detailed(live_candidates, args.domain_concurrency, min(float(args.timeout), 8.0)))
                    for h, code, p_status, _ in pre_probes:
                        host_http_map[h] = (code, p_status)
                        if h in collector.records:
                            collector.records[h].http_status = code
                            collector.records[h].compute_confidence()
                except Exception:
                    pass

        logger.info(f"[*] Collecting endpoints across {len(target_subs)} target(s)...", COLORS.Fore.CYAN)
        if checkpoint.endpoints:
            aggregator.add_urls("resume_checkpoint", checkpoint.endpoints)
        for k, v in checkpoint.tool_counts.items():
            tool_counts[k] = v

        for sub in target_subs:
            if sub in checkpoint.completed_endpoint_subs:
                logger.detail(f"[resume] skipping completed endpoint target: {sub}", COLORS.Fore.YELLOW)
                continue
            rec = collector.records.get(sub)
            is_live_dns = True if rec is None else (rec.dns_status == DnsStatus.RESOLVED or not do_subdomains)
            h_code, h_pstatus = host_http_map.get(sub, (None, "not_tested"))
            logger.info(f"[>>] {sub}", COLORS.Fore.BLUE)
            try:
                eps, _, counts = collect_for_subdomain(
                    sub,
                    args,
                    api_keys.get("otx"),
                    api_keys.get("urlscan"),
                    scope_root=domain,
                    is_live_dns=is_live_dns,
                    host_http_status=h_code,
                    host_probe_status=h_pstatus,
                    aggregator=aggregator,
                    logger=logger,
                )
                for k, v in counts.items():
                    tool_counts[k] += v
                checkpoint.completed_endpoint_subs.add(sub)
                checkpoint.endpoints = set(aggregator.all_eligible_urls())
                checkpoint.tool_counts = dict(tool_counts)
                checkpoint.save()
            except Exception as exc:
                logger.error(f"    [!] error on {sub}: {exc}")

    # Built-in PathPlunderer-style live page crawling in ALL modes by default (unless disabled)
    if (
        not getattr(args, "no_crawl", False)
        and not getattr(args, "no_http_probe", False)
        and not getattr(args, "offline", False)
    ):
        crawl_depth = int(getattr(args, "crawl_depth", 3) or 3)
        crawl_max_pages = int(getattr(args, "crawl_max_pages", 120) or 120)
        for sub in crawl_targets:
            h_code, h_pstatus = host_http_map.get(sub, (None, "not_tested"))
            if h_code is None or h_code >= 400 or h_pstatus in ("timeout", "tls_error", "connection_error"):
                continue
            if not getattr(args, "quiet", False):
                logger.info(
                    f"[*] Live-crawling right pages on {sub} (depth={crawl_depth}, max_pages={crawl_max_pages})...",
                    COLORS.Fore.CYAN,
                )
            existing_seeds = (
                [
                    u for u, rec in aggregator.records.items()
                    if rec.host == sub and not rec.is_js
                ][:20]
                if aggregator is not None
                else []
            )
            try:
                crawl_res = crawl_live_host(
                    sub,
                    scope_root=domain,
                    seed_urls=existing_seeds,
                    max_depth=crawl_depth,
                    max_pages=crawl_max_pages,
                    threads=min(10, max(2, args.threads)),
                    timeout=min(float(args.timeout), 10.0),
                    logger=logger,
                )
                if crawl_res.items:
                    crawled_urls_all.update(crawl_res.items)
                    if aggregator is not None:
                        aggregator.record_source_result(crawl_res)
                    tool_counts["live_crawler"] += len(crawl_res.items)
                meta = crawl_res.metadata if isinstance(crawl_res.metadata, dict) else {}
                for cu, ccode in (meta.get("http_statuses") or {}).items():
                    if aggregator is not None and cu in aggregator.records:
                        aggregator.records[cu].http_status = ccode
                        aggregator.records[cu].probe_status = "tested"
                for ju, jdata in (meta.get("fetched_js_bodies") or {}).items():
                    crawler_js_cache[ju] = jdata
                    crawler_text_cache.setdefault(ju, jdata)
                for tu, tdata in (meta.get("fetched_text_bodies") or {}).items():
                    crawler_text_cache[tu] = tdata
            except Exception as exc:
                logger.debug(f"[LiveCrawler] error crawling {sub}: {exc}")

    if do_endpoints and aggregator is not None:
        in_scope_endpoints = aggregator.in_scope_urls()
        company_endpoints = aggregator.company_candidate_urls()
        excluded_endpoints = sorted(aggregator.out_of_scope)

        logger.info(
            f"[scope] {len(in_scope_endpoints)} in-scope, "
            f"{len(company_endpoints)} company-candidate, "
            f"{len(excluded_endpoints)} out-of-scope, "
            f"{aggregator.invalid_removed} invalid removed",
            COLORS.Fore.CYAN,
        )
        # Only all_endpoints is emitted as a .txt file; everything else goes to CLI + HTML/DOCX/PDF
        all_endpoints_path = atomic_write_lines(base_out / "all_endpoints.txt", in_scope_endpoints)
        logger.info(f"[saved] {len(in_scope_endpoints)} endpoints -> {all_endpoints_path}", COLORS.Fore.MAGENTA)

        # Build host status table from validated subdomains union in-scope endpoint hosts
        endpoint_hosts = {extract_host(u) for u in in_scope_endpoints if u}
        validated_hosts = {
            r.domain for r in collector.records.values()
            if r.category == ValidationCategory.VALID_RESOLVED
        }
        all_hosts = sorted({h for h in (endpoint_hosts | validated_hosts) if h and validate_and_normalize_domain(h).is_valid})
        logger.info(f"[domains] {len(all_hosts)} unique hosts", COLORS.Fore.CYAN)

        if all_hosts and not getattr(args, "no_http_probe", False):
            remaining = [h for h in all_hosts if h not in host_http_map]
            if remaining:
                try:
                    domain_results = asyncio.run(gather_domains_detailed(remaining, args.domain_concurrency, args.timeout))
                    for host, code, p_status, _ in domain_results or []:
                        host_http_map[host] = (code, p_status)
                        if host in collector.records:
                            collector.records[host].http_status = code
                            collector.records[host].compute_confidence()
                except Exception as exc:
                    logger.warn(f"[domains] HTTP probe error: {exc} — falling back to DNS")
            for host in all_hosts:
                if host in host_http_map:
                    code, p_status = host_http_map[host]
                    label = str(code) if code is not None else p_status.upper()
                    domain_hosts_rows.append({"host": host, "status_label": label, "http_status": code, "probe_status": p_status, "error": ""})
        if not domain_hosts_rows:
            for h in all_hosts or [domain]:
                res = resolver.resolve(h)
                if res.status == DnsStatus.RESOLVED and res.ips:
                    domain_hosts_rows.append({"host": h, "status_label": f"RESOLVE:{res.ips[0]}", "http_status": None, "probe_status": "dns_only", "error": ""})
                else:
                    domain_hosts_rows.append({"host": h, "status_label": "NOT_TESTED", "http_status": None, "probe_status": "not_tested", "error": ""})

        # Alive endpoints probing (updates EndpointRecord.http_status & probe_status)
        if getattr(args, "alive", False) and in_scope_endpoints and not getattr(args, "no_http_probe", False):
            logger.warn(f"[alive] probing {len(in_scope_endpoints)} endpoints...")
            try:
                alive_results = asyncio.run(gather_alive_detailed(in_scope_endpoints, args.threads, args.timeout))
            except Exception:
                alive_results = []
            for u, c, p_status, p_err in alive_results:
                if u in aggregator.records:
                    aggregator.records[u].http_status = c
                    aggregator.records[u].probe_status = p_status
                    aggregator.records[u].probe_error = p_err
                label = str(c) if c is not None else p_status.upper()
                alive_lines.append(f"{label}\t{u}")
                alive_detailed_rows.append({"url": u, "status_label": label, "http_status": c, "probe_status": p_status, "error": p_err})
            alive_detailed_rows.sort(key=lambda r: (0 if str(r["status_label"]).isdigit() else 1, r["url"]))
            alive_lines.sort()

        # Context-aware sensitive URL classification & non-body-exposing header probe
        sensitive_findings = [
            f for f in aggregator.analyze_sensitive()
            if is_in_scope(extract_host(f.url), domain) and not has_media_extension(f.url)
        ]
        if sensitive_findings:
            if not getattr(args, "no_http_probe", False):
                to_probe = [(f.url, f.category) for f in sensitive_findings if aggregator.records.get(f.url, None) is None or aggregator.records[f.url].probe_status == "not_tested"]
                if to_probe:
                    logger.warn(f"[sensitive] probing headers of {len(to_probe)} items...")
                    probed = probe_sensitive_urls(
                        to_probe,
                        threads=args.threads,
                        timeout=min(float(args.timeout), 8.0),
                        quiet=getattr(args, "quiet", False),
                    )
                    for f in sensitive_findings:
                        if f.url in probed:
                            f.http_status = probed[f.url]
                            if f.url in aggregator.records:
                                aggregator.records[f.url].http_status = probed[f.url]
                                aggregator.records[f.url].probe_status = "tested" if probed[f.url] is not None else "connection_error"
            for f in sensitive_findings:
                if f.http_status is None and f.url in aggregator.records:
                    f.http_status = aggregator.records[f.url].http_status
                status_str = str(f.http_status) if f.http_status is not None else "NOT_TESTED"
                sensitive_out.append(
                    "\t".join([
                        f.url,
                        f.category,
                        f.confidence,
                        str(f.score),
                        f.reason,
                        ",".join(f.matched_indicators),
                        ",".join(f.sources),
                        status_str,
                    ])
                )

        endpoint_stats = aggregator.build_summary_stats(sensitive_findings)

    # Scan ALL potential readable files for secrets & leaked file paths in ALL modes by default
    if (
        not getattr(args, "no_js_secrets", False)
        and not getattr(args, "no_http_probe", False)
        and not getattr(args, "offline", False)
    ):
        combined_prefetched = dict(crawler_text_cache)
        combined_prefetched.update(crawler_js_cache)
        if aggregator is not None:
            scan_records = list(aggregator.records.values())
        else:
            # In subdomains-only mode, build EndpointRecords directly from crawled URLs & live hosts
            scan_records = [
                EndpointRecord(
                    url=u,
                    host=extract_host(u),
                    sources={"live_crawler"},
                    scope_class="in_scope" if is_in_scope(extract_host(u), domain) else "company_candidate",
                    is_js=u.lower().split("?", 1)[0].endswith((".js", ".mjs", ".cjs")),
                )
                for u in sorted(crawled_urls_all | set(combined_prefetched.keys()))
            ]
        if scan_records or combined_prefetched:
            js_secret_findings, file_path_findings = scan_potential_files(
                scan_records,
                max_files=int(getattr(args, "js_max_files", 150) or 150),
                threads=args.threads,
                timeout=min(float(args.timeout), 10.0),
                prefetched_bodies=combined_prefetched,
                quiet=getattr(args, "quiet", False),
                logger=logger,
            )

    # Comprehensive passive OSINT & active Nmap recon when --company or --mode both is enabled
    recon_data: Dict[str, Any] = {}
    if (args.mode == "both" or bool(company)) and not getattr(args, "no_recon", False):
        resolved_host_ips: Dict[str, List[str]] = {
            r.domain: list(r.resolved_ips)
            for r in collector.records.values()
            if r.category == ValidationCategory.VALID_RESOLVED
            and r.resolved_ips
            and (is_in_scope(r.domain, domain) or (r.scope == ScopeType.COMPANY_ASSET and not getattr(args, "strict_scope", False)))
        }
        all_discovered_urls = sorted(
            set(aggregator.all_eligible_urls() if aggregator is not None else ()) | crawled_urls_all
        )
        recon_data = run_comprehensive_recon(
            domain,
            company=company,
            args=args,
            api_keys=api_keys,
            host_ips=resolved_host_ips,
            crawled_bodies=crawler_text_cache,
            crawled_urls=all_discovered_urls,
            subdomain_names=sorted(collector.records.keys()),
            resolver=resolver,
            logger=logger,
        )

    # Optional PathPlunderer / Dirb directory scan against alive in-scope endpoints
    dir_scan_data: Dict[str, Any] = {}
    dir_scan_choice = str(getattr(args, "dir_scan", "") or "").strip().lower()
    if dir_scan_choice and not getattr(args, "offline", False):
        alive_pairs: List[Tuple[str, Optional[int]]] = []
        for row in alive_detailed_rows:
            u = row.get("url")
            c = row.get("http_status")
            if u and c is not None and 200 <= int(c) < 400:
                alive_pairs.append((str(u), int(c)))
        if aggregator is not None:
            for rec in aggregator.records.values():
                if rec.scope_class == "in_scope" and rec.http_status is not None and 200 <= int(rec.http_status) < 400:
                    alive_pairs.append((rec.url, int(rec.http_status)))
        known_schemes: Dict[str, str] = {}
        for u in list(crawled_urls_all) + (list(aggregator.records.keys()) if aggregator is not None else []):
            hu = extract_host(u)
            if hu and hu not in known_schemes and (u.startswith("http://") or u.startswith("https://")):
                known_schemes[hu] = u.split("://", 1)[0]
        for h, (h_code, _) in host_http_map.items():
            if h_code is not None and 200 <= int(h_code) < 400 and is_in_scope(h, domain):
                scheme = known_schemes.get(h, "https")
                alive_pairs.append((f"{scheme}://{h}/", int(h_code)))
        logger.info(
            f"[*] Running optional directory scan (--dir-scan {dir_scan_choice}) on alive endpoints...",
            COLORS.Fore.CYAN,
        )
        dir_scan_data = run_dir_scan(
            alive_pairs,
            domain,
            tool_choice=dir_scan_choice,
            wordlist=str(getattr(args, "dir_wordlist", "") or ""),
            max_targets=int(getattr(args, "dir_max_targets", 10) or 10),
            threads=int(getattr(args, "threads", 10) or 10),
            timeout_per_target=int(getattr(args, "dir_timeout", 180) or 180),
            allow_external_tools=not getattr(args, "no_external_tools", False),
            logger=logger,
        )
        ds_status = dir_scan_data.get("status", "")
        ds_detail = dir_scan_data.get("detail", "")
        if ds_status == "completed":
            logger.info(f"[+] [dir-scan] {ds_detail}", COLORS.Fore.GREEN)
        else:
            logger.warn(f"[!] [dir-scan] {ds_status}: {ds_detail}")
        ds_findings = dir_scan_data.get("findings") or []
        if ds_findings and aggregator is not None:
            ds_tool = str(dir_scan_data.get("tool_used") or "dir_scan")
            new_ds_urls = [str(f["url"]) for f in ds_findings if f.get("url")]
            aggregator.add_urls(ds_tool, new_ds_urls)
            for f in ds_findings:
                fu = normalize_url(str(f.get("url") or ""))
                fs = f.get("status")
                if fu and fu in aggregator.records and fs:
                    if aggregator.records[fu].http_status is None:
                        aggregator.records[fu].http_status = int(fs)
                    aggregator.records[fu].probe_status = "tested"
            tool_counts[ds_tool] += len(new_ds_urls)
            in_scope_endpoints = aggregator.in_scope_urls()
            company_endpoints = aggregator.company_candidate_urls()
            excluded_endpoints = sorted(aggregator.out_of_scope)
            endpoint_stats = aggregator.build_summary_stats(sensitive_findings)
            if do_endpoints and all_endpoints_path is not None:
                all_endpoints_path = atomic_write_lines(base_out / "all_endpoints.txt", in_scope_endpoints)

    # Ensure confidences are finalized across all collected domain records
    sorted_records = sorted(collector.records.values(), key=lambda x: x.domain)
    for rec in sorted_records:
        rec.compute_confidence()

    if aggregator:
        js_rows = [
            {
                "url": r.url,
                "http_status": r.http_status,
                "sources": sorted(r.sources),
            }
            for r in sorted(aggregator.records.values(), key=lambda x: x.url)
            if r.is_js
        ]
    else:
        js_rows = [
            {"url": u, "http_status": crawler_js_cache[u][0] if u in crawler_js_cache else None, "sources": ["live_crawler"]}
            for u in sorted(crawled_urls_all | set(crawler_js_cache.keys()))
            if u.lower().split("?", 1)[0].endswith((".js", ".mjs", ".cjs"))
        ]

    ext_p = recon_data.get("extended_passive") or {}

    company_domains_list = [
        r.to_dict() for r in sorted_records
        if r.scope == ScopeType.COMPANY_ASSET
    ]

    report_payload = {
        "tool": "EndpointGalaxy",
        "version": __version__,
        "target": domain,
        "company": company,
        "mode": args.mode,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "valid_resolved": sum(1 for r in sorted_records if r.category == ValidationCategory.VALID_RESOLVED),
            "valid_unresolved": sum(1 for r in sorted_records if r.category == ValidationCategory.VALID_UNRESOLVED),
            "potential_wildcard": sum(1 for r in sorted_records if r.category == ValidationCategory.POTENTIAL_WILDCARD),
            "rejected_candidates": len(collector.rejected),
            "company_domains": len(company_domains_list),
            "probed_hosts": len(domain_hosts_rows),
            "in_scope_endpoints": len(in_scope_endpoints),
            "company_candidate_endpoints": len(company_endpoints),
            "excluded_endpoints": len(excluded_endpoints),
            "sensitive_files": len(sensitive_out),
            "js_secrets": len(js_secret_findings),
            "file_paths_extracted": len(file_path_findings),
            "takeover_findings": len(takeover_findings),
            "emails_found": len(recon_data.get("emails") or []),
            "github_repos": len((recon_data.get("github_recon") or {}).get("repositories") or []),
            "github_secrets": len((recon_data.get("github_recon") or {}).get("secret_findings") or []),
            "open_ports": sum(
                len(s.get("open_ports") or [])
                for s in ((recon_data.get("port_scan") or {}).get("scans") or [])
            ),
            "tls_issues": len((ext_p.get("tls_audit") or {}).get("issues") or []),
            "http_sec_issues": len((ext_p.get("http_security") or {}).get("issues") or []),
            "saas_detected": len((ext_p.get("saas_idp") or {}).get("saas_services") or []),
            "cloud_buckets": len((ext_p.get("cloud_references") or {}).get("cloud_buckets") or []),
            "dev_artifacts": len(ext_p.get("external_dev_footprint") or []),
            "dir_scan_findings": len(dir_scan_data.get("findings") or []),
            "available_tools": len(available_tools),
            "missing_tools": len(missing_tools),
            **({"endpoint_stats": endpoint_stats} if endpoint_stats else {}),
        },
        "tool_inventory": {
            "available": available_tools,
            "missing": missing_tools,
            "missing_details": missing_details,
        },
        "source_counts": dict(collector.source_counts),
        "preflight": [p.to_dict() for p in preflight_results],
        "domain_hosts": domain_hosts_rows,
        "company_domains": company_domains_list,
        "takeover_findings": [f.to_dict() for f in takeover_findings],
        "recon": recon_data,
        "dir_scan": dir_scan_data,
        "subdomains": {
            ValidationCategory.VALID_RESOLVED: [r.to_dict() for r in sorted_records if r.category == ValidationCategory.VALID_RESOLVED],
            ValidationCategory.VALID_UNRESOLVED: [r.to_dict() for r in sorted_records if r.category == ValidationCategory.VALID_UNRESOLVED],
            ValidationCategory.POTENTIAL_WILDCARD: [r.to_dict() for r in sorted_records if r.category == ValidationCategory.POTENTIAL_WILDCARD],
            ValidationCategory.REJECTED: [rej.to_dict() for rej in sorted(collector.rejected.values(), key=lambda x: x.raw)],
        },
        "endpoints": {
            "in_scope": in_scope_endpoints,
            "company_candidates": company_endpoints,
            "excluded": excluded_endpoints,
            "sensitive": sensitive_out,
            "sensitive_findings": [f.to_dict() for f in sensitive_findings],
            "alive": alive_lines,
            "alive_detailed": alive_detailed_rows,
            "javascript_urls": js_rows,
            "js_secrets": [f.to_dict() for f in js_secret_findings],
            "file_paths": [p.to_dict() for p in file_path_findings],
            "tool_counts": dict(tool_counts),
            "source_errors": dict(aggregator.source_errors) if aggregator else {},
            "detailed": [r.to_dict() for r in sorted(aggregator.records.values(), key=lambda x: x.url)] if aggregator else [],
        },
    }
    highlights = build_juicy_highlights(report_payload)
    report_payload["potentially_vulnerable_or_interesting"] = highlights
    report_payload["summary"]["highlights_count"] = len(highlights)

    # Always write colourful segmented HTML, DOCX, and PDF reports
    saved_paths: Dict[str, Path] = {}
    if all_endpoints_path is not None:
        saved_paths["TXT (Endpoints)"] = all_endpoints_path
    saved_paths.update(write_all_reports(base_out, report_payload))

    if getattr(args, "json", False):
        json_path = atomic_write_json(base_out / "report.json", report_payload)
        saved_paths["JSON Report"] = json_path

    # Present full segmented colourful output in CLI
    print_segmented_cli_report(
        report_payload,
        quiet=getattr(args, "quiet", False),
        verbose=getattr(args, "verbose", False),
        saved_paths=saved_paths,
    )

    logger.info(f"\n[+] Done. Outputs saved under: {base_out}", COLORS.Fore.GREEN)
    return 0
