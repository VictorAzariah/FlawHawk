"""Command-line interface, aligned grouped help formatter, and entry point."""

from __future__ import annotations

import argparse
import importlib
import os
import re
import shutil
import sys
from pathlib import Path
from typing import List, Optional, Sequence

from .__version__ import APP_NAME, __version__
from .config import (
    BUILTIN_WORDLIST,
    DOMAIN_CONCURRENCY_DEFAULT,
    DNS_TIMEOUT_DEFAULT,
    HTTP_TIMEOUT_DEFAULT,
    RETRIES_DEFAULT,
    THREADS_DEFAULT,
    resolve_api_keys,
)
from .utils import COLORS, DiagnosticLogger, configure_colors, safe_print
from .validation import extract_target_domain

FULL_BANNER = r"""
███████╗███╗░░██╗██████╗░██████╗░░█████╗░██╗███╗░░██╗████████╗░██████╗░░█████╗░██╗░░░░░░█████╗░██╗░░██╗██╗░░░██╗
██╔════╝████╗░██║██╔══██╗██╔══██╗██╔══██╗██║████╗░██║╚══██╔══╝██╔════╝░██╔══██╗██║░░░░░██╔══██╗╚██╗██╔╝╚██╗░██╔╝
█████╗░░██╔██╗██║██║░░██║██████╔╝██║░░██║██║██╔██╗██║░░░██║░░░██║░░██╗░███████║██║░░░░░███████║░╚███╔╝░░╚████╔╝░
██╔══╝░░██║╚████║██║░░██║██╔═══╝░██║░░██║██║██║╚████║░░░██║░░░██║░░╚██╗██╔══██║██║░░░░░██╔══██║░██╔██╗░░░╚██╔╝░░
███████╗██║░╚███║██████╔╝██║░░░░░╚█████╔╝██║██║░╚███║░░░██║░░░╚██████╔╝██║░░██║███████╗██║░░██║██╔╝╚██╗░░░██║░░░
╚══════╝╚═╝░░╚══╝╚═════╝░╚═╝░░░░░░╚════╝░╚═╝╚═╝░░╚══╝░░░╚═╝░░░░╚═════╝░╚═╝░░╚═╝╚══════╝╚═╝░░╚═╝╚═╝░░╚═╝░░░╚═╝░░░
                        EndpointGalaxy v{version}  |  Maximum Subdomain & Endpoint Discovery
"""

COMPACT_BANNER = (
    "======================================================================\n"
    "  EndpointGalaxy v{version} - Subdomain & Endpoint Recon\n"
    "======================================================================"
)


def _compute_help_layout() -> tuple[int, int]:
    """Compute clean terminal width and option column width across Windows/Linux/files."""
    is_tty = hasattr(sys.stdout, "isatty") and sys.stdout.isatty()
    if is_tty:
        cols = shutil.get_terminal_size(fallback=(100, 24)).columns
        width = max(76, min(cols, 110))
    else:
        width = 100
    max_help_pos = 34 if width >= 90 else 28
    return width, max_help_pos


class AlignedHelpFormatter(argparse.RawDescriptionHelpFormatter):
    """Consistent, aligned, clutter-free help formatter without broken wrapping."""

    def __init__(self, prog: str):
        width, max_help_pos = _compute_help_layout()
        super().__init__(prog, indent_increment=2, max_help_position=max_help_pos, width=width)

    def _format_action_invocation(self, action: argparse.Action) -> str:
        if not action.option_strings:
            default = self._get_default_metavar_for_positional(action)
            (metavar,) = self._metavar_formatter(action, default)(1)
            return metavar
        parts: List[str] = []
        if action.nargs == 0:
            parts.extend(action.option_strings)
        else:
            default = self._get_default_metavar_for_optional(action)
            args_string = self._format_args(action, default)
            # Show metavar once at the end for clean aligned short+long options
            parts.append(", ".join(action.option_strings) + " " + args_string)
        return ", ".join(parts) if len(parts) > 1 else parts[0]

    def _get_help_string(self, action: argparse.Action) -> str:
        return action.help or ""


def _resolve_prog_name(prog: Optional[str] = None) -> str:
    if prog:
        return prog
    raw = os.path.basename(sys.argv[0] or "endpointgalaxy")
    if raw.endswith(".exe"):
        raw = raw[:-4]
    if raw in ("__main__.py", "-m", ""):
        return "endpointgalaxy"
    return raw


def build_parser(prog: Optional[str] = None) -> argparse.ArgumentParser:
    """Build the CLI parser organized into 12 logical option groups."""
    prog_name = _resolve_prog_name(prog)
    epilog = f"""Examples:
  {prog_name} example.com
  {prog_name} example.com --mode both --company "Acme Corp"
  {prog_name} example.com --mode subdomains --no-bruteforce --json
  {prog_name} example.com --wordlist wordlists.txt --dnsx-verify --alive
  {prog_name} --doctor
  {prog_name} --check-tools
  {prog_name} --preflight
  {prog_name} --check-update
  {prog_name} --update

Environment variables:
  SHODAN_API_KEY, SECURITYTRAILS_API_KEY, VIRUSTOTAL_API_KEY,
  FULLHUNT_API_KEY, BINARYEDGE_API_KEY, CHAOS_API_KEY, CENSYS_API_TOKEN,
  CENSYS_ORG_ID, ZOOMEYE_API_KEY, OTX_API_KEY, URLSCAN_API_KEY,
  LEAKIX_API_KEY, IPINFO_TOKEN, GITHUB_TOKEN, GITLAB_TOKEN, HUNTER_API_KEY"""

    parser = argparse.ArgumentParser(
        prog=prog_name,
        usage=f"{prog_name} [domain] [options]",
        description=f"{APP_NAME} v{__version__} - Cross-platform subdomain and endpoint discovery.",
        formatter_class=AlignedHelpFormatter,
        add_help=False,
        epilog=epilog,
    )

    # 1. General Options
    g_general = parser.add_argument_group("1. General Options")
    g_general.add_argument("domain", nargs="?", default="", help="Target root domain (e.g. example.com)")
    g_general.add_argument("-h", "--help", action="help", help="Show this help message and exit")
    g_general.add_argument(
        "--mode",
        choices=["subdomains", "endpoints", "both"],
        default="both",
        metavar="MODE",
        help="Execution mode: subdomains, endpoints, or both (default: both)",
    )
    g_general.add_argument("-q", "--quiet", action="store_true", help="Suppress banner and non-essential output")
    g_general.add_argument("--no-color", action="store_true", help="Disable ANSI colors in terminal output")

    # 2. Target and Scope
    g_scope = parser.add_argument_group("2. Target and Scope")
    g_scope.add_argument(
        "--strict-scope",
        action="store_true",
        help="Exclude external company domains from final subdomain list",
    )
    g_scope.add_argument(
        "--include-unresolved",
        action="store_true",
        help="Include unresolved passive subdomains in subdomains.txt",
    )

    # 3. Subdomain Discovery
    g_sub = parser.add_argument_group("3. Subdomain Discovery")
    g_sub.add_argument("--no-external-tools", action="store_true", help="Skip all external CLI reconnaissance tools")
    g_sub.add_argument("--no-amass-passive", action="store_true", help="Skip Amass passive enumeration")
    g_sub.add_argument("--no-amass-active", action="store_true", help="Skip Amass active enumeration")
    g_sub.add_argument("--no-assetfinder", action="store_true", help="Skip Assetfinder")
    g_sub.add_argument("--no-subfinder", action="store_true", help="Skip Subfinder")
    g_sub.add_argument("--no-findomain", action="store_true", help="Skip Findomain")
    g_sub.add_argument("--no-passive-apis", action="store_true", help="Skip free passive API sources")

    # 4. Company and Organization Discovery
    g_company = parser.add_argument_group("4. Company and Organization Discovery")
    g_company.add_argument(
        "--company",
        default="",
        metavar="NAME",
        help="Organization name for full OSINT recon, company assets, WHOIS/GitHub/email/port scan",
    )
    g_company.add_argument("--no-recon", action="store_true", help="Skip automatic extended OSINT/port-scan suite in --company / --mode both")
    g_company.add_argument("--no-whois", action="store_true", help="Skip WHOIS / RDAP lookup and registrar vulnerability audit")
    g_company.add_argument("--no-dns-audit", action="store_true", help="Skip DNS/MX/SPF/DMARC/CAA posture audit")
    g_company.add_argument("--no-reverse-ip", action="store_true", help="Skip Reverse IP & Shodan/Censys service enumeration")
    g_company.add_argument("--no-emails", action="store_true", help="Skip multi-source surface-web email scraping")
    g_company.add_argument("--no-github-recon", action="store_true", help="Skip GitHub repo discovery and TruffleHog/GitLeaks secret recon")
    g_company.add_argument("--no-management", action="store_true", help="Skip public digital media senior management scraping")
    g_company.add_argument("--no-extended-passive", action="store_true", help="Skip extended passive red-team checks (TLS, headers, DKIM/MTA-STS, SaaS/IdP, ASN, buckets, registries, well-known)")
    g_company.add_argument("--no-port-scan", action="store_true", help="Skip Nmap port scanning on resolving hosts")
    g_company.add_argument("--nmap-max-hosts", type=int, default=5, metavar="N", help="Max unique resolving IPs for Nmap port scan (default: 5)")
    g_company.add_argument("--nmap-timeout", type=int, default=0, metavar="SECS", help="Per-host Nmap timeout in seconds (default: 0 = no timeout; stops only if unreachable)")

    # 5. DNS Options
    g_dns = parser.add_argument_group("5. DNS Options")
    g_dns.add_argument("--no-zone-transfer", action="store_true", help="Skip DNS zone transfer (AXFR) checks")
    g_dns.add_argument("--no-bruteforce", action="store_true", help="Skip DNS brute-force discovery")
    g_dns.add_argument("--wordlist", default="", metavar="PATH", help=f"Custom wordlist merged with built-in {len(BUILTIN_WORDLIST)}-word list")
    g_dns.add_argument("--no-permutations", action="store_true", help="Skip subdomain permutation scanning")
    g_dns.add_argument("--no-asn", action="store_true", help="Skip ASN enrichment and Amass ASN enumeration")
    g_dns.add_argument("--no-takeover", action="store_true", help="Skip non-destructive subdomain takeover checks")
    g_dns.add_argument("--dnsx-verify", action="store_true", help="Run external DNSX verification pass")
    g_dns.add_argument("--no-dns-verify", action="store_true", help="Skip built-in multi-resolver DNS verification")
    g_dns.add_argument("--resolvers", default="", metavar="PATH", help="Custom DNS resolvers file (one IP per line)")

    # 6. Endpoint Discovery
    g_ep = parser.add_argument_group("6. Endpoint Discovery")
    g_ep.add_argument("--otx-limit", type=int, default=200, metavar="N", help="Max URLs per target from AlienVault OTX (default: 200)")
    g_ep.add_argument("--urlscan-limit", type=int, default=200, metavar="N", help="Max URLs per target from URLScan.io (default: 200)")
    g_ep.add_argument("--cc-index", default="", metavar="ID", help="Specific CommonCrawl index ID or CDX API URL")
    g_ep.add_argument("--no-robots", action="store_true", help="Skip robots.txt and sitemap.xml parsing")
    g_ep.add_argument("--no-wayback", action="store_true", help="Skip Wayback Machine CDX API collection")
    g_ep.add_argument("--no-commoncrawl", action="store_true", help="Skip CommonCrawl index collection")
    g_ep.add_argument("--no-crawl", action="store_true", help="Skip built-in PathPlunderer-style live page crawling (default: enabled in all modes)")
    g_ep.add_argument("--crawl-depth", type=int, default=3, metavar="N", help="Max recursive depth for live page crawling (default: 3)")
    g_ep.add_argument("--crawl-max-pages", type=int, default=120, metavar="N", help="Max pages crawled per live host (default: 120)")
    g_ep.add_argument("--no-js-secrets", "--no-file-secrets", dest="no_js_secrets", action="store_true", help="Skip scanning potential files for secrets & file paths (default: enabled in all modes)")
    g_ep.add_argument("--js-max-files", "--max-secret-files", dest="js_max_files", type=int, default=150, metavar="N", help="Max potential files to scan for secrets & file paths (default: 150)")

    # 7. HTTP Probing
    g_http = parser.add_argument_group("7. HTTP Probing")
    g_http.add_argument("--alive", action="store_true", help="Probe all in-scope endpoints for HTTP status codes")
    g_http.add_argument("--no-http-probe", action="store_true", help="Skip HTTP probing of hosts and sensitive URLs")
    g_http.add_argument("--dir-scan", choices=["auto", "pathplunderer", "dirb"], default="", metavar="TOOL", help="Optional directory scan on alive endpoints: auto, pathplunderer, or dirb")
    g_http.add_argument("--dir-wordlist", default="", metavar="PATH", help="Custom wordlist for --dir-scan (pathplunderer -w / dirb wordlist)")
    g_http.add_argument("--dir-max-targets", type=int, default=10, metavar="N", help="Max alive endpoints scanned by --dir-scan (default: 10)")
    g_http.add_argument("--dir-timeout", type=int, default=180, metavar="SECS", help="Per-target timeout in seconds for --dir-scan (default: 180)")

    # 8. API Configuration
    g_api = parser.add_argument_group("8. API Configuration")
    g_api.add_argument("--otx-key", default="", metavar="KEY", help="AlienVault OTX API key (env: OTX_API_KEY)")
    g_api.add_argument("--urlscan-key", default="", metavar="KEY", help="URLScan.io API key (env: URLSCAN_API_KEY)")
    g_api.add_argument("--shodan-key", default="", metavar="KEY", help="Shodan API key (env: SHODAN_API_KEY)")
    g_api.add_argument("--securitytrails-key", default="", metavar="KEY", help="SecurityTrails API key (env: SECURITYTRAILS_API_KEY)")
    g_api.add_argument("--virustotal-key", default="", metavar="KEY", help="VirusTotal v3 API key (env: VIRUSTOTAL_API_KEY)")
    g_api.add_argument("--fullhunt-key", default="", metavar="KEY", help="FullHunt.io API key (env: FULLHUNT_API_KEY)")
    g_api.add_argument("--binaryedge-key", default="", metavar="KEY", help="BinaryEdge API key (env: BINARYEDGE_API_KEY)")
    g_api.add_argument("--chaos-key", default="", metavar="KEY", help="ProjectDiscovery Chaos key (env: CHAOS_API_KEY)")
    g_api.add_argument("--censys-token", default="", metavar="PAT", help="Censys Platform v3 Personal Access Token (env: CENSYS_API_TOKEN / CENSYS_PAT)")
    g_api.add_argument("--censys-org-id", default="", metavar="UUID", help="Optional Censys Organization ID for Starter/Enterprise PAT credits (env: CENSYS_ORG_ID)")
    g_api.add_argument("--censys-id", default="", metavar="ID", help="Legacy Censys v2 API ID (deprecated; prefer --censys-token)")
    g_api.add_argument("--censys-secret", default="", metavar="SECRET", help="Legacy Censys v2 API secret (deprecated; prefer --censys-token)")
    g_api.add_argument("--zoomeye-key", default="", metavar="KEY", help="ZoomEye API key (env: ZOOMEYE_API_KEY)")
    g_api.add_argument("--leakix-key", default="", metavar="KEY", help="LeakIX API key (env: LEAKIX_API_KEY)")
    g_api.add_argument("--ipinfo-token", default="", metavar="TOKEN", help="IPinfo token for ASN lookup (env: IPINFO_TOKEN)")
    g_api.add_argument("--github-token", default="", metavar="TOKEN", help="GitHub Personal Access Token for GitHub Recon (env: GITHUB_TOKEN)")
    g_api.add_argument("--gitlab-token", default="", metavar="TOKEN", help="GitLab Personal Access Token for gitlab-subdomains (env: GITLAB_TOKEN)")
    g_api.add_argument("--hunter-key", default="", metavar="KEY", help="Hunter.io API key for surface-web email discovery (env: HUNTER_API_KEY)")

    # 9. Performance and Timeouts
    g_perf = parser.add_argument_group("9. Performance and Timeouts")
    g_perf.add_argument("--threads", type=int, default=THREADS_DEFAULT, metavar="N", help=f"HTTP endpoint probe concurrency (default: {THREADS_DEFAULT})")
    g_perf.add_argument("--domain-concurrency", type=int, default=DOMAIN_CONCURRENCY_DEFAULT, metavar="N", help=f"Host HTTP probe concurrency (default: {DOMAIN_CONCURRENCY_DEFAULT})")
    g_perf.add_argument("--timeout", type=float, default=HTTP_TIMEOUT_DEFAULT, metavar="SECS", help=f"HTTP timeout in seconds (default: {HTTP_TIMEOUT_DEFAULT})")
    g_perf.add_argument("--dns-timeout", type=float, default=DNS_TIMEOUT_DEFAULT, metavar="SECS", help=f"DNS query timeout in seconds (default: {DNS_TIMEOUT_DEFAULT})")
    g_perf.add_argument("--retries", type=int, default=RETRIES_DEFAULT, metavar="N", help=f"HTTP retry attempts on transient errors (default: {RETRIES_DEFAULT})")

    # 10. Output and Reporting
    g_out = parser.add_argument_group("10. Output and Reporting")
    g_out.add_argument("-o", "--output", default="", metavar="DIR", help="Output directory (default: ./<domain>)")
    g_out.add_argument("--json", action="store_true", help="Also write structured JSON report (report.json)")
    g_out.add_argument("--resume", action="store_true", help="Resume an interrupted scan from scan_state.json")

    # 11. Update and Version
    g_upd = parser.add_argument_group("11. Update and Version")
    g_upd.add_argument("--version", action="store_true", help="Show installed version and exit")
    g_upd.add_argument("--check-update", action="store_true", help="Check GitHub for newer stable releases")
    g_upd.add_argument("--update", action="store_true", help="Safely update EndpointGalaxy from GitHub")
    g_upd.add_argument("--check-tools", action="store_true", help="Verify external recon tools, versions, and archive APIs")
    g_upd.add_argument("--update-tools", action="store_true", help="Safely update optional tools into managed directory")
    g_upd.add_argument("--preflight", action="store_true", help="Validate configured API credentials safely and exit")
    g_upd.add_argument("--skip-preflight", action="store_true", help="Skip API credential validation before scanning")
    g_upd.add_argument("--doctor", action="store_true", help="Check dependencies, tools, API keys, and connectivity")

    # 12. Debugging
    g_dbg = parser.add_argument_group("12. Debugging")
    g_dbg.add_argument("-v", "--verbose", action="store_true", help="Enable verbose output")
    g_dbg.add_argument("--debug", action="store_true", help="Enable debug diagnostics (redacts API secrets)")
    g_dbg.add_argument("--log-file", default="", metavar="PATH", help="Write diagnostic logs to a file")
    g_dbg.add_argument("--offline", action="store_true", help="Skip live network checks during --doctor/--check-tools/--preflight")

    return parser


_SECTION_HEADER_RE = re.compile(r"^(?:\d+\.\s+[^:]+:|Examples:|Environment variables:)$")
_OPTION_LINE_RE = re.compile(r"^(\s{2})([^\s].*?)(\s{2,})(.*)$")


def colorize_help_text(raw_help: str) -> str:
    """
    Post-process plain aligned argparse help text with balanced terminal colors.
    Applying ANSI codes AFTER alignment preserves exact column padding everywhere.
    """
    if not COLORS.enabled:
        return raw_help

    c_hdr = COLORS.Style.BRIGHT + COLORS.Fore.CYAN
    c_opt = COLORS.Fore.GREEN
    c_meta = COLORS.Fore.YELLOW
    c_desc = COLORS.Fore.WHITE
    c_rst = COLORS.Style.RESET_ALL

    colored_lines: List[str] = []
    in_examples = False
    for line in raw_help.splitlines():
        if line.startswith("usage: "):
            rest = line[len("usage: "):]
            colored_lines.append(f"{c_hdr}usage:{c_rst} {c_opt}{rest}{c_rst}")
            continue
        if _SECTION_HEADER_RE.match(line.strip()):
            in_examples = line.strip() == "Examples:"
            colored_lines.append(f"{c_hdr}{line}{c_rst}")
            continue
        if in_examples and line.startswith("  "):
            colored_lines.append(f"{c_opt}{line}{c_rst}")
            continue
        m = _OPTION_LINE_RE.match(line)
        if m:
            indent, opt_part, spacing, desc_part = m.groups()
            # Highlight metavars/placeholders in yellow while flags stay green
            tokens = opt_part.split(" ")
            styled_tokens = []
            for tok in tokens:
                if tok.startswith("-") or tok.endswith(","):
                    styled_tokens.append(f"{c_opt}{tok}{c_rst}")
                elif tok.isupper() or tok == "domain":
                    styled_tokens.append(f"{c_meta}{tok}{c_rst}")
                else:
                    styled_tokens.append(f"{c_opt}{tok}{c_rst}")
            colored_lines.append(f"{indent}{' '.join(styled_tokens)}{spacing}{c_desc}{desc_part}{c_rst}")
            continue
        colored_lines.append(f"{c_desc}{line}{c_rst}" if line.strip() else "")
    return "\n".join(colored_lines) + ("\n" if raw_help.endswith("\n") else "")


def _print_banner(quiet: bool) -> None:
    if quiet or not (hasattr(sys.stdout, "isatty") and sys.stdout.isatty()):
        return
    cols = shutil.get_terminal_size(fallback=(100, 24)).columns
    if cols >= 118:
        safe_print(FULL_BANNER.format(version=__version__))
    else:
        safe_print(COMPACT_BANNER.format(version=__version__))


def _validate_numeric_args(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    if args.threads < 1:
        parser.error("--threads must be >= 1")
    if args.domain_concurrency < 1:
        parser.error("--domain-concurrency must be >= 1")
    if args.timeout <= 0:
        parser.error("--timeout must be > 0")
    if args.dns_timeout <= 0:
        parser.error("--dns-timeout must be > 0")
    if args.retries < 0:
        parser.error("--retries must be >= 0")
    if args.otx_limit < 0:
        parser.error("--otx-limit must be >= 0")
    if args.urlscan_limit < 0:
        parser.error("--urlscan-limit must be >= 0")
    if getattr(args, "js_max_files", 100) < 1:
        parser.error("--js-max-files must be >= 1")
    if getattr(args, "crawl_depth", 3) < 1:
        parser.error("--crawl-depth must be >= 1")
    if getattr(args, "crawl_max_pages", 120) < 1:
        parser.error("--crawl-max-pages must be >= 1")
    if getattr(args, "nmap_max_hosts", 5) < 1:
        parser.error("--nmap-max-hosts must be >= 1")
    nmap_t = getattr(args, "nmap_timeout", 0)
    if nmap_t < 0 or (0 < nmap_t < 5):
        parser.error("--nmap-timeout must be 0 (no timeout) or >= 5")
    if getattr(args, "dir_max_targets", 10) < 1:
        parser.error("--dir-max-targets must be >= 1")
    if getattr(args, "dir_timeout", 180) < 10:
        parser.error("--dir-timeout must be >= 10")


def _check_runtime_scan_dependencies() -> List[str]:
    missing: List[str] = []
    for dist_name, imp_name in (("httpx", "httpx"), ("tldextract", "tldextract")):
        try:
            importlib.import_module(imp_name)
        except ImportError:
            missing.append(dist_name)
    return missing


def _configure_stdio_utf8() -> None:
    """Ensure stdout/stderr emit UTF-8 on Windows non-UTF-8 pipes without crashing."""
    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace")
            except Exception:
                pass


def main(argv: Optional[Sequence[str]] = None) -> int:
    _configure_stdio_utf8()
    try:
        from .updater import cleanup_stale_launcher_backups
        cleanup_stale_launcher_backups()
    except Exception:
        pass

    # Intercept --help/-h cleanly after configuring colors so alignment stays exact
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    no_color_req = "--no-color" in raw_argv or bool(os.getenv("NO_COLOR", "").strip())
    if no_color_req:
        configure_colors(False)
    else:
        configure_colors(None)

    parser = build_parser()
    if "-h" in raw_argv or "--help" in raw_argv:
        safe_print(colorize_help_text(parser.format_help()), end="")
        return 0

    args = parser.parse_args(argv)

    if args.no_color:
        configure_colors(False)
    else:
        configure_colors(None)

    if args.version:
        safe_print(f"{COLORS.Fore.CYAN}{APP_NAME} {COLORS.Fore.GREEN}{__version__}{COLORS.Style.RESET_ALL}")
        return 0

    if args.check_tools:
        from .tool_health import run_tool_health_check
        code, _ = run_tool_health_check(offline=args.offline, json_output=args.json)
        return code

    if args.update_tools:
        from .tool_health import update_external_tools
        return update_external_tools()

    if args.preflight:
        from .preflight import print_preflight_summary, run_preflight
        api_keys = resolve_api_keys(args)
        results, _ = run_preflight(
            api_keys,
            offline=args.offline,
            timeout=min(float(args.timeout), 8.0),
        )
        print_preflight_summary(results, show_missing=True, json_output=args.json)
        return 0

    if args.doctor:
        from .doctor import run_doctor
        code, _ = run_doctor(
            output_dir=args.output or None,
            offline=args.offline,
            json_output=args.json,
        )
        return code

    if args.check_update:
        from .updater import check_for_updates
        return check_for_updates()

    if args.update:
        from .updater import run_update
        return run_update()

    _validate_numeric_args(parser, args)

    if not args.domain:
        parser.error("target domain is required unless using --version, --doctor, --check-tools, --preflight, --check-update, or --update")

    missing_deps = _check_runtime_scan_dependencies()
    if missing_deps:
        safe_print(
            COLORS.Fore.RED
            + f"[!] Missing required Python package(s): {', '.join(missing_deps)}\n"
            + f"    Install dependencies with: {sys.executable} -m pip install -r requirements.txt",
            stream=sys.stderr,
        )
        return 2

    target_outcome = extract_target_domain(args.domain)
    if not target_outcome.is_valid:
        parser.error(
            f"invalid target domain '{args.domain}' ({target_outcome.reason}). "
            "Provide a valid domain such as 'example.com'."
        )

    domain = target_outcome.normalized
    api_keys = resolve_api_keys(args)
    logger = DiagnosticLogger(
        verbose=args.verbose,
        debug=args.debug,
        quiet=args.quiet,
        log_file=args.log_file or None,
        secrets=[v for v in api_keys.values() if v],
    )

    _print_banner(args.quiet)
    if args.domain.strip().lower().rstrip(".") != domain:
        logger.info(f"[*] Normalized target '{args.domain.strip()}' -> '{domain}'", COLORS.Fore.CYAN)

    try:
        from .engine import execute_scan
        return execute_scan(domain, args, api_keys, logger)
    except KeyboardInterrupt:
        safe_print(COLORS.Fore.RED + "\n[!] Interrupted by user", stream=sys.stderr)
        return 130
