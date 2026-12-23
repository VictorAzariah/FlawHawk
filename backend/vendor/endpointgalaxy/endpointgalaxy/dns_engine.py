"""Multi-resolver DNS verification, wildcard detection, AXFR, bruteforce, permutations, DNSX."""

from __future__ import annotations

import concurrent.futures
import os
import secrets
import socket
import tempfile
import threading
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .config import (
    DEFAULT_RESOLVERS,
    DNS_TIMEOUT_DEFAULT,
    MAX_PERMUTATION_CANDIDATES,
)
from .models import DnsCheckResult, DnsStatus
from .utils import COLORS, DiagnosticLogger, find_executable, run_subprocess_capture
from .validation import is_in_scope, validate_and_normalize_domain

try:
    import dns.exception
    import dns.query
    import dns.resolver
    import dns.zone
    _DNSPYTHON_AVAILABLE = True
except ImportError:
    _DNSPYTHON_AVAILABLE = False


def load_resolvers_file(path: Optional[str]) -> List[str]:
    """Load valid IPv4/IPv6 resolver addresses from a file."""
    if not path:
        return []
    p = Path(path)
    if not p.is_file():
        return []
    resolvers: List[str] = []
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        item = line.strip().split("#", 1)[0].strip()
        if item:
            resolvers.append(item)
    return list(dict.fromkeys(resolvers))


class MultiResolver:
    """
    Reliable DNS resolver that queries A/AAAA/CNAME and retries across multiple
    resolvers on SERVFAIL or timeout so transient resolver failures do not drop valid hosts.
    """

    def __init__(
        self,
        resolvers: Optional[Sequence[str]] = None,
        timeout: float = DNS_TIMEOUT_DEFAULT,
        use_system_first: bool = True,
        query_fn: Optional[Callable[[str, str, Optional[str], float], Tuple[str, List[str]]]] = None,
    ):
        self.timeout = max(0.5, float(timeout))
        self.custom_resolvers = list(resolvers) if resolvers else list(DEFAULT_RESOLVERS)
        self.use_system_first = use_system_first
        self._query_fn = query_fn

    def _resolver_chain(self) -> List[Optional[str]]:
        chain: List[Optional[str]] = []
        if self.use_system_first:
            chain.append(None)  # None = OS/system configured dnspython resolver
        for r in self.custom_resolvers:
            if r not in chain:
                chain.append(r)
        return chain or [None]

    def _dnspython_query(
        self, hostname: str, rdtype: str, nameserver: Optional[str], timeout: float
    ) -> Tuple[str, List[str]]:
        if not _DNSPYTHON_AVAILABLE:
            if rdtype == "A":
                try:
                    infos = socket.getaddrinfo(hostname, None, socket.AF_INET)
                    ips = sorted({info[4][0] for info in infos})
                    return (DnsStatus.RESOLVED, ips) if ips else (DnsStatus.NO_DATA, [])
                except socket.gaierror as exc:
                    err_no = getattr(exc, "errno", 0)
                    # EAI_NONAME / WSAHOST_NOT_FOUND
                    if err_no in (11001, -2, 8):
                        return DnsStatus.NXDOMAIN, []
                    return DnsStatus.DNS_ERROR, []
            return DnsStatus.NO_DATA, []

        resolver = dns.resolver.Resolver(configure=(nameserver is None))
        if nameserver is not None:
            resolver.nameservers = [nameserver]
        resolver.timeout = timeout
        resolver.lifetime = timeout
        try:
            answer = resolver.resolve(hostname, rdtype, raise_on_no_answer=True)
            values = [str(rdata).rstrip(".").lower() for rdata in answer]
            return DnsStatus.RESOLVED, values
        except dns.resolver.NXDOMAIN:
            return DnsStatus.NXDOMAIN, []
        except dns.resolver.NoAnswer:
            return DnsStatus.NO_DATA, []
        except dns.resolver.YXDOMAIN:
            return DnsStatus.NXDOMAIN, []
        except (dns.exception.Timeout, dns.resolver.NoNameservers):
            return DnsStatus.DNS_ERROR, []
        except dns.exception.DNSException:
            return DnsStatus.DNS_ERROR, []

    def resolve(self, hostname: str) -> DnsCheckResult:
        """Resolve A, AAAA, and CNAME records across the fallback resolver chain."""
        query = self._query_fn or self._dnspython_query
        chain = self._resolver_chain()
        last_error = ""

        for ns in chain:
            ns_label = ns or "system"
            try:
                status_a, ips_a = query(hostname, "A", ns, self.timeout)
            except Exception as exc:
                last_error = str(exc)
                continue

            if status_a == DnsStatus.DNS_ERROR:
                last_error = f"resolver {ns_label} failed or timed out"
                continue

            if status_a == DnsStatus.NXDOMAIN:
                return DnsCheckResult(
                    domain=hostname,
                    status=DnsStatus.NXDOMAIN,
                    resolver_used=ns_label,
                )

            # Either RESOLVED or NO_DATA on A; inspect AAAA & CNAME on same working resolver
            ips_aaaa: List[str] = []
            cnames: List[str] = []
            try:
                st6, vals6 = query(hostname, "AAAA", ns, self.timeout)
                if st6 == DnsStatus.RESOLVED:
                    ips_aaaa = vals6
            except Exception:
                pass
            try:
                stc, valsc = query(hostname, "CNAME", ns, self.timeout)
                if stc == DnsStatus.RESOLVED:
                    cnames = valsc
            except Exception:
                pass

            if ips_a or ips_aaaa or cnames:
                return DnsCheckResult(
                    domain=hostname,
                    status=DnsStatus.RESOLVED,
                    ips=sorted(set(ips_a)),
                    ipv6=sorted(set(ips_aaaa)),
                    cnames=sorted(set(cnames)),
                    resolver_used=ns_label,
                )

            return DnsCheckResult(
                domain=hostname,
                status=DnsStatus.NO_DATA,
                resolver_used=ns_label,
            )

        return DnsCheckResult(
            domain=hostname,
            status=DnsStatus.DNS_ERROR,
            error=last_error or "all resolvers failed",
        )


class WildcardDetector:
    """
    Detects wildcard DNS on root and sub-zones using multiple random probes
    and checks A, AAAA, and CNAME records to handle round-robin wildcards.
    """

    def __init__(self, resolver: MultiResolver, probe_count: int = 3):
        self.resolver = resolver
        self.probe_count = max(2, probe_count)
        self._lock = threading.Lock()
        self._zone_cache: Dict[str, Dict[str, Set[str]]] = {}

    def probe_zone(self, zone: str) -> Dict[str, Set[str]]:
        """Probe a parent zone for wildcard responses and cache the signature."""
        norm_zone = (zone or "").strip().rstrip(".").lower()
        with self._lock:
            if norm_zone in self._zone_cache:
                return self._zone_cache[norm_zone]

        ips: Set[str] = set()
        ipv6: Set[str] = set()
        cnames: Set[str] = set()
        wildcard_hits = 0

        for _ in range(self.probe_count):
            label = f"egwc-{secrets.token_hex(6)}"
            probe_host = f"{label}.{norm_zone}"
            res = self.resolver.resolve(probe_host)
            if res.status == DnsStatus.RESOLVED:
                wildcard_hits += 1
                ips.update(res.ips)
                ipv6.update(res.ipv6)
                cnames.update(res.cnames)

        signature = {
            "active": {"1"} if wildcard_hits >= 1 else set(),
            "ips": ips,
            "ipv6": ipv6,
            "cnames": cnames,
        }
        with self._lock:
            self._zone_cache[norm_zone] = signature
        return signature

    def match_candidate(self, dns_res: DnsCheckResult, root_domain: str) -> Tuple[bool, str]:
        """Check whether a resolved host matches wildcard DNS on root or immediate parent."""
        if dns_res.status != DnsStatus.RESOLVED:
            return False, ""

        zones_to_check: List[str] = [root_domain]
        parts = dns_res.domain.split(".")
        if len(parts) > len(root_domain.split(".")) + 1:
            parent_zone = ".".join(parts[1:])
            if parent_zone != root_domain and is_in_scope(parent_zone, root_domain):
                zones_to_check.append(parent_zone)

        for zone in zones_to_check:
            sig = self.probe_zone(zone)
            if not sig["active"]:
                continue

            cand_ips = set(dns_res.ips)
            cand_v6 = set(dns_res.ipv6)
            cand_cnames = set(dns_res.cnames)

            if cand_ips and sig["ips"] and cand_ips.issubset(sig["ips"]):
                return True, f"matches_wildcard_ips({zone}:{','.join(sorted(cand_ips))})"
            if cand_v6 and sig["ipv6"] and cand_v6.issubset(sig["ipv6"]):
                return True, f"matches_wildcard_ipv6({zone})"
            if cand_cnames and sig["cnames"] and cand_cnames.issubset(sig["cnames"]):
                return True, f"matches_wildcard_cname({zone})"

            # Round-robin wildcard fallback: probe a fresh random sibling under same parent
            parent = ".".join(dns_res.domain.split(".")[1:]) if "." in dns_res.domain else zone
            sibling_res = self.resolver.resolve(f"egwc-{secrets.token_hex(6)}.{parent}")
            if sibling_res.status == DnsStatus.RESOLVED:
                if cand_ips and sibling_res.ips and (cand_ips & set(sibling_res.ips)):
                    return True, f"matches_rotating_wildcard({parent})"
                if not cand_ips and not cand_v6 and cand_cnames and sibling_res.cnames:
                    return True, f"matches_rotating_wildcard_cname({parent})"

        return False, ""


def detect_wildcard(domain: str, resolver: Optional[MultiResolver] = None) -> Optional[str]:
    """Legacy-compatible wildcard check returning a wildcard IP (or CNAME) or None."""
    res_obj = resolver or MultiResolver()
    detector = WildcardDetector(res_obj)
    sig = detector.probe_zone(domain)
    if sig["active"]:
        first = sorted(sig["ips"])[:1] or sorted(sig["ipv6"])[:1] or sorted(sig["cnames"])[:1]
        val = first[0] if first else "wildcard"
        print(COLORS.Fore.YELLOW + f"    [Wildcard] detected! {domain} -> {val} (wildcard DNS active)")
        return val
    return None


def attempt_zone_transfer(
    domain: str,
    logger: Optional[DiagnosticLogger] = None,
    timeout: float = 10.0,
) -> List[str]:
    """Attempt DNS zone transfer (AXFR) against authoritative NS servers."""
    found: Set[str] = set()
    msg = f"    [ZoneTransfer] querying NS records for {domain}..."
    if logger:
        logger.info(msg, COLORS.Fore.CYAN)
    else:
        print(COLORS.Fore.CYAN + msg)

    if _DNSPYTHON_AVAILABLE:
        ns_list: List[str] = []
        try:
            res = dns.resolver.Resolver()
            res.timeout = min(timeout, 5.0)
            res.lifetime = min(timeout, 8.0)
            for rdata in res.resolve(domain, "NS"):
                ns_list.append(str(rdata.target).rstrip("."))
        except Exception:
            pass

        for ns in ns_list:
            try:
                z = dns.zone.from_xfr(dns.query.xfr(ns, domain, timeout=timeout))
                for name in z.nodes.keys():
                    n = str(name).rstrip(".")
                    fqdn = domain if n == "@" else (n if is_in_scope(n, domain) else f"{n}.{domain}")
                    outcome = validate_and_normalize_domain(fqdn)
                    if outcome.is_valid and is_in_scope(outcome.normalized, domain):
                        found.add(outcome.normalized)
                if found:
                    print(COLORS.Fore.GREEN + f"    [ZoneTransfer] SUCCESS on {ns}! {len(found)} records")
            except Exception:
                continue
        if found:
            return sorted(found)

    dig_bin = find_executable(["dig"])
    if dig_bin:
        ns_out = run_subprocess_capture([dig_bin, "+short", "NS", domain], timeout=10, logger=logger)
        for ns in ns_out.splitlines():
            ns_clean = ns.strip().rstrip(".")
            if not ns_clean:
                continue
            axfr = run_subprocess_capture([dig_bin, "AXFR", domain, f"@{ns_clean}"], timeout=15, logger=logger)
            for line in axfr.splitlines():
                if not line.strip() or line.lstrip().startswith(";"):
                    continue
                parts = line.split()
                if len(parts) >= 4:
                    outcome = validate_and_normalize_domain(parts[0])
                    if outcome.is_valid and is_in_scope(outcome.normalized, domain):
                        found.add(outcome.normalized)
        if found:
            print(COLORS.Fore.GREEN + f"    [ZoneTransfer] {len(found)} records via dig")

    if not found:
        print(COLORS.Fore.YELLOW + "    [ZoneTransfer] no zone transfer succeeded (expected)")
    return sorted(found)


def _python_resolve_candidates(
    domain: str,
    candidates: Sequence[str],
    resolver: MultiResolver,
    detector: Optional[WildcardDetector] = None,
    max_workers: int = 80,
) -> List[str]:
    """Resolve candidate FQDNs in parallel using MultiResolver and filter wildcards."""
    unique_cands: List[str] = []
    seen: Set[str] = set()
    for raw in candidates:
        outcome = validate_and_normalize_domain(raw)
        if outcome.is_valid and is_in_scope(outcome.normalized, domain) and outcome.normalized not in seen:
            seen.add(outcome.normalized)
            unique_cands.append(outcome.normalized)

    if not unique_cands:
        return []

    det = detector or WildcardDetector(resolver)
    det.probe_zone(domain)
    found: List[str] = []

    def _check(fqdn: str) -> Optional[str]:
        res = resolver.resolve(fqdn)
        if res.status != DnsStatus.RESOLVED:
            return None
        is_wc, _ = det.match_candidate(res, domain)
        return None if is_wc else fqdn

    workers = min(max_workers, max(1, len(unique_cands)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for res_host in pool.map(_check, unique_cands):
            if res_host:
                found.append(res_host)
    return sorted(set(found))


def bruteforce_subdomains(
    domain: str,
    wordlist: Sequence[str],
    wildcard_ip: Optional[str] = None,
    *,
    resolver: Optional[MultiResolver] = None,
    resolvers_list: Optional[Sequence[str]] = None,
    allow_external_tools: bool = True,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """
    DNS bruteforce using puredns/shuffledns/massdns when available, or MultiResolver fallback.
    """
    clean_words: List[str] = []
    seen_words: Set[str] = set()
    for w in wordlist:
        w_clean = (w or "").strip().lower().strip(".")
        if not w_clean or w_clean in seen_words:
            continue
        fqdn = f"{w_clean}.{domain}"
        if validate_and_normalize_domain(fqdn).is_valid:
            seen_words.add(w_clean)
            clean_words.append(w_clean)

    print(COLORS.Fore.CYAN + f"    [BruteForce] {len(clean_words)} words against {domain}...")
    if not clean_words:
        return []

    found: List[str] = []
    wl_file: Optional[str] = None
    resolvers_file: Optional[str] = None
    candidates_file: Optional[str] = None

    try:
        puredns_bin = find_executable(["puredns"]) if allow_external_tools else None
        shuffledns_bin = find_executable(["shuffledns"]) if allow_external_tools else None
        massdns_bin = find_executable(["massdns"]) if allow_external_tools else None

        if puredns_bin or shuffledns_bin or massdns_bin:
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".txt", delete=False) as tf:
                for word in clean_words:
                    tf.write(word + "\n")
                wl_file = tf.name

        if puredns_bin and wl_file:
            cmd = [puredns_bin, "bruteforce", wl_file, domain, "--quiet"]
            out = run_subprocess_capture(cmd, timeout=300, logger=logger)
            for line in out.splitlines():
                outcome = validate_and_normalize_domain(line)
                if outcome.is_valid and is_in_scope(outcome.normalized, domain):
                    found.append(outcome.normalized)
            print(COLORS.Fore.CYAN + f"    [puredns] {len(found)} subdomains")

        elif shuffledns_bin and wl_file:
            res_ips = list(resolvers_list) if resolvers_list else list(DEFAULT_RESOLVERS)
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".txt", delete=False) as rf:
                rf.write("\n".join(res_ips) + "\n")
                resolvers_file = rf.name
            out = run_subprocess_capture(
                [shuffledns_bin, "-d", domain, "-w", wl_file, "-r", resolvers_file, "-silent"],
                timeout=300,
                logger=logger,
            )
            for line in out.splitlines():
                outcome = validate_and_normalize_domain(line)
                if outcome.is_valid and is_in_scope(outcome.normalized, domain):
                    found.append(outcome.normalized)
            print(COLORS.Fore.CYAN + f"    [shuffledns] {len(found)} subdomains")

        elif massdns_bin and wl_file:
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".txt", delete=False) as cf:
                for w in clean_words:
                    cf.write(f"{w}.{domain}\n")
                candidates_file = cf.name
            res_ips = list(resolvers_list) if resolvers_list else list(DEFAULT_RESOLVERS)
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".txt", delete=False) as rf:
                rf.write("\n".join(res_ips) + "\n")
                resolvers_file = rf.name
            out = run_subprocess_capture(
                [massdns_bin, "-r", resolvers_file, "-t", "A", "-o", "S", "-w", "-", candidates_file],
                timeout=300,
                logger=logger,
            )
            for line in out.splitlines():
                parts = line.split()
                if parts:
                    outcome = validate_and_normalize_domain(parts[0])
                    if outcome.is_valid and is_in_scope(outcome.normalized, domain):
                        found.append(outcome.normalized)
            print(COLORS.Fore.CYAN + f"    [massdns] {len(found)} subdomains")

        else:
            print(COLORS.Fore.YELLOW + "    [BruteForce] using built-in multi-resolver engine...")
            res_obj = resolver or MultiResolver(resolvers=resolvers_list)
            det = WildcardDetector(res_obj)
            candidates = [f"{w}.{domain}" for w in clean_words]
            found = _python_resolve_candidates(domain, candidates, res_obj, det)
            print(COLORS.Fore.CYAN + f"    [BruteForce/Python] {len(found)} subdomains")

    finally:
        for fp in (wl_file, resolvers_file, candidates_file):
            if fp and os.path.exists(fp):
                try:
                    os.unlink(fp)
                except OSError:
                    pass

    return sorted(set(found))


def _find_altdns_wordlist() -> Optional[str]:
    candidates = [
        Path("/usr/share/altdns/words.txt"),
        Path("/usr/share/endpointgalaxy/altdns-words.txt"),
        Path.home() / ".endpointgalaxy" / "words.txt",
    ]
    for p in candidates:
        if p.is_file():
            return str(p)
    return None


def permutation_scan(
    domain: str,
    known_subs: Sequence[str],
    wildcard_ip: Optional[str] = None,
    *,
    resolver: Optional[MultiResolver] = None,
    resolvers_list: Optional[Sequence[str]] = None,
    allow_external_tools: bool = True,
    logger: Optional[DiagnosticLogger] = None,
) -> List[str]:
    """Generate and resolve subdomain permutations using dnsgen, altdns, or Python fallback."""
    print(COLORS.Fore.CYAN + f"    [Permutations] generating from {len(known_subs)} known subdomains...")
    if not known_subs:
        return []

    subs_file: Optional[str] = None
    out_file: Optional[str] = None
    perm_candidates: Set[str] = set()
    known_set = {s.lower().rstrip(".") for s in known_subs}

    try:
        dnsgen_bin = find_executable(["dnsgen"]) if allow_external_tools else None
        altdns_bin = find_executable(["altdns"]) if allow_external_tools else None
        altdns_words = _find_altdns_wordlist() if altdns_bin else None

        if dnsgen_bin or (altdns_bin and altdns_words):
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".txt", delete=False) as tf:
                for s in known_subs:
                    tf.write(s + "\n")
                subs_file = tf.name

        if dnsgen_bin and subs_file:
            out = run_subprocess_capture([dnsgen_bin, subs_file], timeout=120, logger=logger)
            for line in out.splitlines():
                outcome = validate_and_normalize_domain(line)
                if (
                    outcome.is_valid
                    and is_in_scope(outcome.normalized, domain)
                    and outcome.normalized not in known_set
                ):
                    perm_candidates.add(outcome.normalized)
                    if len(perm_candidates) >= MAX_PERMUTATION_CANDIDATES:
                        break
            print(COLORS.Fore.CYAN + f"    [dnsgen] {len(perm_candidates)} permutations")

        elif altdns_bin and altdns_words and subs_file:
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".txt", delete=False) as of:
                out_file = of.name
            run_subprocess_capture(
                [altdns_bin, "-i", subs_file, "-o", out_file, "-w", altdns_words],
                timeout=120,
                logger=logger,
            )
            if os.path.exists(out_file):
                with open(out_file, "r", encoding="utf-8", errors="ignore") as fh:
                    for line in fh:
                        outcome = validate_and_normalize_domain(line)
                        if (
                            outcome.is_valid
                            and is_in_scope(outcome.normalized, domain)
                            and outcome.normalized not in known_set
                        ):
                            perm_candidates.add(outcome.normalized)
                            if len(perm_candidates) >= MAX_PERMUTATION_CANDIDATES:
                                break
            print(COLORS.Fore.CYAN + f"    [altdns] {len(perm_candidates)} permutations")

        else:
            mutation_words = [
                "dev", "staging", "test", "prod", "api", "v1", "v2", "new", "old",
                "beta", "alpha", "admin", "internal", "corp", "us", "eu", "ap",
                "backup", "cdn", "static", "cloud", "secure", "vpn", "app", "web",
                "2", "3", "0", "old2", "backup2", "demo", "uat", "qa", "sandbox",
            ]
            suffix_dot = "." + domain
            for sub in known_subs:
                s_norm = sub.lower().rstrip(".")
                if not s_norm.endswith(suffix_dot):
                    continue
                sub_part = s_norm[: -len(suffix_dot)]
                if not sub_part:
                    continue
                parts = sub_part.split(".")
                for word in mutation_words:
                    for cand in (
                        f"{sub_part}-{word}.{domain}",
                        f"{word}-{sub_part}.{domain}",
                        f"{sub_part}{word}.{domain}",
                        f"{word}.{parts[-1]}.{domain}" if len(parts) > 1 else "",
                    ):
                        if cand and cand not in known_set and validate_and_normalize_domain(cand).is_valid:
                            perm_candidates.add(cand)
                            if len(perm_candidates) >= MAX_PERMUTATION_CANDIDATES:
                                break
                    if len(perm_candidates) >= MAX_PERMUTATION_CANDIDATES:
                        break
                if len(perm_candidates) >= MAX_PERMUTATION_CANDIDATES:
                    break
            print(COLORS.Fore.CYAN + f"    [Permutations/Python] {len(perm_candidates)} candidates")

        if not perm_candidates:
            return []

        res_obj = resolver or MultiResolver(resolvers=resolvers_list)
        det = WildcardDetector(res_obj)
        found = _python_resolve_candidates(domain, sorted(perm_candidates), res_obj, det)
        print(COLORS.Fore.CYAN + f"    [Permutations] {len(found)} new subdomains resolved")
        return found
    finally:
        for fp in (subs_file, out_file):
            if fp and os.path.exists(fp):
                try:
                    os.unlink(fp)
                except OSError:
                    pass


def verify_with_dnsx(
    subdomains: Sequence[str],
    *,
    root_domain: Optional[str] = None,
    logger: Optional[DiagnosticLogger] = None,
) -> Optional[List[str]]:
    """
    Use dnsx to verify which subdomains resolve.
    Returns verified list when dnsx executed cleanly, or None if dnsx is unavailable/failed.
    """
    dnsx_bin = find_executable(["dnsx"])
    if not dnsx_bin:
        print(COLORS.Fore.YELLOW + "    [DNSX] not installed — skipping external DNSX pass")
        return None
    if not subdomains:
        return []

    tmpfile: Optional[str] = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".txt", delete=False) as tf:
            for s in subdomains:
                tf.write(s + "\n")
            tmpfile = tf.name

        out = run_subprocess_capture(
            [dnsx_bin, "-l", tmpfile, "-silent", "-nc", "-a", "-resp"],
            timeout=180,
            logger=logger,
        )
        resolved: List[str] = []
        seen: Set[str] = set()
        for line in out.splitlines():
            line = line.strip()
            if not line:
                continue
            token = line.split()[0]
            outcome = validate_and_normalize_domain(token)
            if not outcome.is_valid:
                continue
            if root_domain and not is_in_scope(outcome.normalized, root_domain):
                continue
            if outcome.normalized not in seen:
                seen.add(outcome.normalized)
                resolved.append(outcome.normalized)

        print(COLORS.Fore.CYAN + f"    [DNSX] {len(resolved)}/{len(subdomains)} subdomains verified")
        return resolved
    except Exception as exc:
        print(COLORS.Fore.YELLOW + f"    [DNSX] error: {exc}")
        return None
    finally:
        if tmpfile and os.path.exists(tmpfile):
            try:
                os.unlink(tmpfile)
            except OSError:
                pass


def verify_domains_dns(
    domains: Sequence[str],
    root_domain: str,
    resolver: MultiResolver,
    detector: WildcardDetector,
    *,
    max_workers: int = 30,
) -> Dict[str, Tuple[DnsCheckResult, bool, str]]:
    """
    Verify a batch of validated hostnames via MultiResolver + WildcardDetector.
    Returns {domain: (DnsCheckResult, is_wildcard, wildcard_reason)}.
    """
    if not domains:
        return {}

    detector.probe_zone(root_domain)
    results: Dict[str, Tuple[DnsCheckResult, bool, str]] = {}

    def _check(dom: str) -> Tuple[str, DnsCheckResult, bool, str]:
        dns_res = resolver.resolve(dom)
        is_wc = False
        wc_reason = ""
        if dns_res.status == DnsStatus.RESOLVED:
            parent_root = root_domain if is_in_scope(dom, root_domain) else dom
            if is_in_scope(dom, root_domain) and dom != root_domain:
                is_wc, wc_reason = detector.match_candidate(dns_res, root_domain)
            elif parent_root != dom:
                is_wc, wc_reason = detector.match_candidate(dns_res, parent_root)
        return dom, dns_res, is_wc, wc_reason

    workers = min(max_workers, max(1, len(domains)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for dom, dns_res, is_wc, wc_reason in pool.map(_check, domains):
            results[dom] = (dns_res, is_wc, wc_reason)

    return results
