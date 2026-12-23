"""Extended passive red-team OSINT & attack-surface posture checks."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
import socket
import ssl
import struct
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import quote as url_quote

from .dns_engine import _DNSPYTHON_AVAILABLE
from .utils import COLORS, DiagnosticLogger, http_request_with_retry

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

_DKIM_SELECTORS = (
    "default", "google", "selector1", "selector2", "k1", "k2", "s1", "s2",
    "dkim", "mail", "mandrill", "sendgrid", "amazonses", "protonmail",
)

_TXT_SAAS_SIGNATURES: Tuple[Tuple[str, str], ...] = (
    ("google-site-verification=", "Google Workspace / Search Console"),
    ("ms=", "Microsoft 365 / Entra ID"),
    ("atlassian-domain-verification=", "Atlassian (Jira / Confluence)"),
    ("slack-domain-verification=", "Slack"),
    ("docusign=", "DocuSign"),
    ("hubspot-developer-verification=", "HubSpot"),
    ("zendeskverification=", "Zendesk"),
    ("salesforce-domain-verification=", "Salesforce"),
    ("apple-domain-verification=", "Apple Business Manager"),
    ("facebook-domain-verification=", "Meta / Facebook"),
    ("stripe-verification=", "Stripe"),
    ("github-domain-verification=", "GitHub"),
    ("github-challenge-", "GitHub Org Verification"),
    ("okta=", "Okta"),
    ("mailchimp", "Mailchimp"),
    ("sendgrid", "SendGrid"),
    ("amazonses", "Amazon SES"),
    ("postman-domain-verification=", "Postman"),
    ("notion-domain-verification=", "Notion"),
    ("miro-verification=", "Miro"),
    ("figma-domain-verification=", "Figma"),
    ("canva-domain-verification=", "Canva"),
    ("zoom-domain-verification=", "Zoom"),
    ("shopify-verification-code=", "Shopify"),
    ("adobe-idp-site-verification=", "Adobe Enterprise"),
    ("adobe-sign-verification=", "Adobe Sign"),
    ("knowbe4-site-verification=", "KnowBe4"),
    ("h1-domain-verification=", "HackerOne"),
    ("bugcrowd-verification=", "Bugcrowd"),
    ("dropbox-domain-verification=", "Dropbox"),
    ("cisco-ci-domain-verification=", "Cisco / Webex"),
    ("onelogin-verification=", "OneLogin"),
    ("pardot", "Salesforce Pardot"),
    ("jamf-site-verification=", "Jamf"),
    ("have-i-been-pwned-verification=", "Have I Been Pwned"),
    ("brevo-code:", "Brevo / Sendinblue"),
    ("docker-verification=", "Docker Hub"),
    ("openai-domain-verification=", "OpenAI"),
    ("anthropic-domain-verification-", "Anthropic"),
)

_MX_PROVIDER_SIGNATURES: Tuple[Tuple[str, str], ...] = (
    ("aspmx.l.google.com", "Google Workspace"),
    ("googlemail.com", "Google Workspace"),
    ("google.com", "Google Workspace"),
    ("mail.protection.outlook.com", "Microsoft 365 / Exchange Online"),
    ("pphosted.com", "Proofpoint"),
    ("mimecast.com", "Mimecast"),
    ("barracudanetworks.com", "Barracuda"),
    ("protonmail.ch", "Proton Mail"),
    ("zoho.com", "Zoho Mail"),
    ("zoho.eu", "Zoho Mail"),
    ("fastmail.com", "Fastmail"),
    ("messagingengine.com", "Fastmail"),
    ("sendgrid.net", "SendGrid"),
    ("mailgun.org", "Mailgun"),
    ("amazonses.com", "Amazon SES"),
    ("mx.cloudflare.net", "Cloudflare Email Routing"),
    ("iphmx.com", "Cisco IronPort / Secure Email"),
    ("messagelabs.com", "Broadcom / Symantec Email Security"),
)

_CLOUD_STORAGE_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("AWS S3", re.compile(r"(?:https?://)?([a-z0-9][a-z0-9.\-]{1,61}\.s3(?:[.\-][a-z0-9\-]+)?\.amazonaws\.com|s3\.amazonaws\.com/[a-z0-9.\-_]{3,63}|s3://[a-z0-9.\-_]{3,63})", re.I)),
    ("Azure Blob", re.compile(r"(?:https?://)?([a-z0-9]{3,24}\.blob\.core\.windows\.net(?:/[a-z0-9\-]{3,63})?)", re.I)),
    ("GCP Storage", re.compile(r"(?:https?://)?([a-z0-9.\-_]{3,63}\.storage\.googleapis\.com|storage\.googleapis\.com/[a-z0-9.\-_]{3,63}|gs://[a-z0-9.\-_]{3,63})", re.I)),
    ("DigitalOcean Spaces", re.compile(r"(?:https?://)?([a-z0-9.\-]{3,63}\.[a-z0-9]{2,6}\.digitaloceanspaces\.com)", re.I)),
    ("Firebase", re.compile(r"(?:https?://)?([a-z0-9\-]{3,63}\.(?:firebaseio\.com|firebasestorage\.app))", re.I)),
    ("Cloudflare R2", re.compile(r"(?:https?://)?([a-z0-9.\-]{3,63}\.r2\.dev)", re.I)),
    ("Backblaze B2", re.compile(r"(?:https?://)?([a-z0-9.\-]{3,63}\.backblazeb2\.com)", re.I)),
)

_EXTERNAL_COLLAB_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("Trello", re.compile(r"https?://trello\.com/(?:b|c)/[A-Za-z0-9_\-]+", re.I)),
    ("Notion", re.compile(r"https?://(?:www\.)?[A-Za-z0-9\-]+\.notion\.site/[A-Za-z0-9_\-/?=]+", re.I)),
    ("Atlassian", re.compile(r"https?://[A-Za-z0-9\-]+\.atlassian\.net(?:/[A-Za-z0-9_\-/]+)?", re.I)),
    ("Slack Invite/Hook", re.compile(r"https?://(?:join\.slack\.com/t/[A-Za-z0-9_\-]+|[A-Za-z0-9\-]+\.slack\.com)", re.I)),
    ("Discord Invite", re.compile(r"https?://(?:discord\.gg|discord\.com/invite)/[A-Za-z0-9_\-]+", re.I)),
    ("Zendesk", re.compile(r"https?://[A-Za-z0-9\-]+\.zendesk\.com", re.I)),
    ("Figma", re.compile(r"https?://(?:www\.)?figma\.com/(?:file|design)/[A-Za-z0-9_\-]+", re.I)),
    ("Airtable", re.compile(r"https?://airtable\.com/(?:shr|app)[A-Za-z0-9]+", re.I)),
    ("SharePoint", re.compile(r"https?://[A-Za-z0-9\-]+\.sharepoint\.com(?:/[A-Za-z0-9_\-/]+)?", re.I)),
    ("Google Docs/Drive", re.compile(r"https?://(?:docs|drive)\.google\.com/(?:document|spreadsheets|drive)/[A-Za-z0-9_\-/]+", re.I)),
    ("Postman", re.compile(r"https?://(?:www\.)?postman\.com/[A-Za-z0-9_\-/]+", re.I)),
)

_SOCIAL_LINK_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("LinkedIn", re.compile(r"https?://(?:[a-z]{2,3}\.)?linkedin\.com/(?:company|in|school)/[A-Za-z0-9_\-%]+", re.I)),
    ("X / Twitter", re.compile(r"https?://(?:www\.)?(?:twitter\.com|x\.com)/([A-Za-z0-9_]{2,30})(?=[/?\"'\s<]|$)", re.I)),
    ("Facebook", re.compile(r"https?://(?:www\.)?facebook\.com/[A-Za-z0-9.\-_]{3,60}", re.I)),
    ("Instagram", re.compile(r"https?://(?:www\.)?instagram\.com/[A-Za-z0-9._]{2,40}", re.I)),
    ("YouTube", re.compile(r"https?://(?:www\.)?youtube\.com/(?:@|c/|channel/|user/)[A-Za-z0-9_\-]+", re.I)),
    ("GitHub", re.compile(r"https?://(?:www\.)?github\.com/[A-Za-z0-9_\-]+", re.I)),
    ("GitLab", re.compile(r"https?://(?:www\.)?gitlab\.com/[A-Za-z0-9_\-]+", re.I)),
    ("Bitbucket", re.compile(r"https?://(?:www\.)?bitbucket\.org/[A-Za-z0-9_\-]+", re.I)),
    ("Docker Hub", re.compile(r"https?://hub\.docker\.com/(?:u|r)/[A-Za-z0-9_\-]+", re.I)),
    ("Medium", re.compile(r"https?://(?:www\.)?medium\.com/@?[A-Za-z0-9_\-.]+", re.I)),
    ("Reddit", re.compile(r"https?://(?:www\.)?reddit\.com/r/[A-Za-z0-9_]+", re.I)),
    ("Telegram", re.compile(r"https?://t\.me/[A-Za-z0-9_]{3,40}", re.I)),
    ("HackerOne", re.compile(r"https?://hackerone\.com/[A-Za-z0-9_\-]+", re.I)),
    ("Bugcrowd", re.compile(r"https?://bugcrowd\.com/[A-Za-z0-9_\-]+", re.I)),
)

_HIGH_VALUE_SUB_KEYWORDS = (
    "admin", "dev", "stage", "staging", "uat", "qa", "internal", "intranet", "corp",
    "vpn", "sso", "idp", "adfs", "okta", "jenkins", "gitlab", "git", "jira",
    "confluence", "kibana", "grafana", "prometheus", "splunk", "vault", "sonar",
    "swagger", "openapi", "graphql", "backup", "db", "sql", "redis", "mongo",
    "test", "sandbox", "beta", "bastion", "jump", "sftp", "owa", "mail", "portal",
    "console", "manage", "mgmt", "panel", "dashboard", "debug", "phpadmin", "pma",
    "nexus", "artifactory", "registry", "harbor", "k8s", "kube", "rancher",
)

_COMMON_SEC_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
)

_SENSITIVE_COOKIE_RE = re.compile(r"(?:sess|sid|auth|token|jwt|login|csrf|xsrf|user|admin)", re.I)

_TECH_BODY_SIGNATURES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("WordPress", re.compile(r"/wp-(?:content|includes)/", re.I)),
    ("Drupal", re.compile(r"Drupal\.settings|/sites/default/files/", re.I)),
    ("Next.js", re.compile(r"/_next/static/|__NEXT_DATA__", re.I)),
    ("Nuxt.js", re.compile(r"/_nuxt/|__NUXT__", re.I)),
    ("React", re.compile(r"data-reactroot|__REACT_DEVTOOLS_GLOBAL_HOOK__", re.I)),
    ("Angular", re.compile(r"ng-version=|ng-app=", re.I)),
    ("Vue.js", re.compile(r"data-v-[a-f0-9]{6,}", re.I)),
    ("Django", re.compile(r"csrfmiddlewaretoken", re.I)),
    ("Laravel", re.compile(r"laravel_session|XSRF-TOKEN", re.I)),
    ("ASP.NET", re.compile(r"__VIEWSTATE|__EVENTVALIDATION", re.I)),
    ("Swagger / OpenAPI", re.compile(r"swagger-ui|openapi\s*[\"']?\s*:", re.I)),
    ("GraphQL", re.compile(r"graphiql|__schema", re.I)),
    ("Google Analytics / GTM", re.compile(r"googletagmanager\.com/gtm\.js|gtag\(", re.I)),
    ("Sentry", re.compile(r"sentry\.io|__SENTRY__", re.I)),
    ("Intercom", re.compile(r"widget\.intercom\.io", re.I)),
    ("Zendesk Widget", re.compile(r"static\.zdassets\.com", re.I)),
    ("Cloudflare Turnstile/JS", re.compile(r"challenges\.cloudflare\.com|__cf_bm", re.I)),
    ("reCAPTCHA", re.compile(r"google\.com/recaptcha", re.I)),
)

_WAF_HEADER_SIGNATURES: Tuple[Tuple[str, str, str], ...] = (
    ("cf-ray", "", "Cloudflare CDN/WAF"),
    ("server", "cloudflare", "Cloudflare CDN/WAF"),
    ("server", "akamaighost", "Akamai CDN/WAF"),
    ("x-akamai-transformed", "", "Akamai CDN/WAF"),
    ("x-amz-cf-id", "", "AWS CloudFront"),
    ("via", "cloudfront", "AWS CloudFront"),
    ("x-served-by", "cache-", "Fastly CDN"),
    ("x-azure-ref", "", "Azure Front Door"),
    ("x-iinfo", "", "Imperva / Incapsula WAF"),
    ("x-sucuri-id", "", "Sucuri WAF"),
    ("server", "bigip", "F5 BIG-IP"),
    ("x-cdn", "incapsula", "Imperva / Incapsula WAF"),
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


def _default_dns_query(name: str, rtype: str, timeout: float = 4.0) -> List[str]:
    if not _DNSPYTHON_AVAILABLE:
        return []
    import dns.resolver

    r = dns.resolver.Resolver()
    r.timeout = min(timeout, 4.0)
    r.lifetime = min(timeout, 5.0)
    try:
        ans = r.resolve(name, rtype)
        vals: List[str] = []
        for rd in ans:
            if rtype == "TXT":
                parts = [
                    s.decode("utf-8", errors="replace") if isinstance(s, bytes) else str(s)
                    for s in getattr(rd, "strings", ())
                ]
                vals.append("".join(parts) if parts else rd.to_text().strip('"'))
            elif rtype == "SRV":
                vals.append(f"{rd.priority} {rd.weight} {rd.port} {str(rd.target).rstrip('.').lower()}")
            else:
                vals.append(rd.to_text().strip('"').rstrip("."))
        return vals
    except Exception:
        return []


def mmh3_32_signed(data: bytes, seed: int = 0) -> int:
    """Pure-Python 32-bit signed MurmurHash3 (matches Shodan `http.favicon.hash`)."""
    length = len(data)
    nblocks = length // 4
    h1 = seed & 0xFFFFFFFF
    c1 = 0xCC9E2D51
    c2 = 0x1B873593

    for i in range(nblocks):
        k1 = struct.unpack_from("<I", data, i * 4)[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF

    tail_index = nblocks * 4
    k1 = 0
    rem = length & 3
    if rem == 3:
        k1 ^= data[tail_index + 2] << 16
    if rem >= 2:
        k1 ^= data[tail_index + 1] << 8
    if rem >= 1:
        k1 ^= data[tail_index]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1

    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16
    return h1 - 0x100000000 if h1 >= 0x80000000 else h1


def compute_shodan_favicon_hash(raw_bytes: bytes) -> int:
    """Compute Shodan-compatible signed mmh3 hash over base64-encoded favicon bytes."""
    b64 = base64.encodebytes(raw_bytes)
    return mmh3_32_signed(b64)


def _x509_name_field(name_tuple: Any, key: str) -> str:
    for rdn in name_tuple or ():
        for attr in rdn:
            if len(attr) == 2 and attr[0] == key:
                return str(attr[1])
    return ""


def _parse_asn1_cert_time(raw: str) -> Optional[datetime]:
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
        try:
            return datetime.strptime((raw or "").strip(), fmt).replace(tzinfo=timezone.utc)
        except Exception:
            continue
    return None


def _default_fetch_tls_cert(host: str, port: int = 443, timeout: float = 6.0) -> Dict[str, Any]:
    """Read-only TLS handshake returning certificate fields, SANs, protocol, and trust check."""
    info: Dict[str, Any] = {
        "host": host,
        "port": port,
        "reachable": False,
        "verified": False,
        "verify_error": "",
        "tls_version": "",
        "cipher": "",
        "subject_cn": "",
        "issuer": "",
        "not_before": "",
        "not_after": "",
        "days_until_expiry": None,
        "sans": [],
    }
    ctx_verified = ssl.create_default_context()
    cert_dict: Dict[str, Any] = {}
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx_verified.wrap_socket(sock, server_hostname=host) as ssock:
                info["reachable"] = True
                info["verified"] = True
                info["tls_version"] = ssock.version() or ""
                c = ssock.cipher()
                info["cipher"] = c[0] if c else ""
                cert_dict = ssock.getpeercert() or {}
    except ssl.SSLCertVerificationError as exc:
        info["reachable"] = True
        info["verified"] = False
        info["verify_error"] = str(exc.verify_message or exc)[:140]
        # Second handshake without verification purely to inspect metadata/expiry/SANs
        try:
            ctx_unv = ssl._create_unverified_context()
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx_unv.wrap_socket(sock, server_hostname=host) as ssock:
                    info["tls_version"] = ssock.version() or ""
                    c = ssock.cipher()
                    info["cipher"] = c[0] if c else ""
                    # Note: getpeercert() returns {} when CERT_NONE; decode DER only via info fields
                    der = ssock.getpeercert(binary_form=True)
                    if der:
                        info["sha256_fingerprint"] = hashlib.sha256(der).hexdigest()[:24]
        except Exception:
            pass
    except Exception as exc:
        info["verify_error"] = type(exc).__name__
        return info

    if cert_dict:
        info["subject_cn"] = _x509_name_field(cert_dict.get("subject"), "commonName")
        iss_org = _x509_name_field(cert_dict.get("issuer"), "organizationName")
        iss_cn = _x509_name_field(cert_dict.get("issuer"), "commonName")
        info["issuer"] = iss_org or iss_cn
        info["not_before"] = str(cert_dict.get("notBefore") or "")
        info["not_after"] = str(cert_dict.get("notAfter") or "")
        exp_dt = _parse_asn1_cert_time(info["not_after"])
        if exp_dt is not None:
            info["days_until_expiry"] = (exp_dt - datetime.now(timezone.utc)).days
        info["sans"] = sorted({
            str(val).lower()
            for kind, val in (cert_dict.get("subjectAltName") or ())
            if kind == "DNS" and val
        })
    return info


# ── 1. TLS / SSL Certificate & Protocol Posture ──────────────────────────────

def inspect_tls_certificates(
    hosts: Sequence[str],
    *,
    max_hosts: int = 6,
    timeout: float = 6.0,
    cert_fetch_fn: Optional[Callable[[str, int, float], Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Passively inspect TLS certificates, SANs, expiry, and protocol versions."""
    fetcher = cert_fetch_fn or _default_fetch_tls_cert
    certs: List[Dict[str, Any]] = []
    issues: List[Dict[str, str]] = []
    san_hosts: Set[str] = set()

    for host in list(dict.fromkeys(hosts))[:max_hosts]:
        c = fetcher(host, 443, timeout)
        if not c or not c.get("reachable"):
            continue
        certs.append(c)
        for s in c.get("sans") or []:
            san_hosts.add(s)

        if not c.get("verified"):
            issues.append({
                "severity": "high",
                "host": host,
                "check": "TLS Certificate Trust / Hostname Failure",
                "detail": c.get("verify_error") or "certificate verification failed",
            })
        days = c.get("days_until_expiry")
        if isinstance(days, int):
            if days < 0:
                issues.append({
                    "severity": "critical",
                    "host": host,
                    "check": "Expired TLS Certificate",
                    "detail": f"Certificate expired {abs(days)} day(s) ago ({c.get('not_after', '')}).",
                })
            elif days <= 30:
                issues.append({
                    "severity": "high",
                    "host": host,
                    "check": "Imminent TLS Expiration",
                    "detail": f"Certificate expires in {days} day(s).",
                })
            elif days <= 60:
                issues.append({
                    "severity": "medium",
                    "host": host,
                    "check": "Upcoming TLS Expiration",
                    "detail": f"Certificate expires in {days} day(s).",
                })
        ver = str(c.get("tls_version") or "").upper()
        if ver in ("TLSV1", "TLSV1.0", "TLSV1.1", "SSLV2", "SSLV3"):
            issues.append({
                "severity": "high",
                "host": host,
                "check": "Deprecated TLS Protocol",
                "detail": f"Negotiated deprecated protocol version {c.get('tls_version')}.",
            })

    return {
        "certificates": certs,
        "san_hostnames": sorted(san_hosts),
        "issues": issues,
    }


# ── 2. HTTP Security Headers, CORS, Cookies & Tech/WAF Fingerprinting ────────

def _default_fetch_headers_and_body(url: str, timeout: float = 8.0) -> Tuple[Optional[int], Dict[str, str], List[str], str]:
    import httpx

    try:
        with httpx.Client(verify=False, timeout=timeout, follow_redirects=True) as client:
            resp = client.get(url, headers={"User-Agent": "EndpointGalaxy-PassiveAudit/4.7"})
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            cookies = resp.headers.get_list("set-cookie") if hasattr(resp.headers, "get_list") else []
            return resp.status_code, hdrs, cookies, (resp.text or "")[:150_000]
    except Exception:
        return None, {}, [], ""


def audit_http_security_and_tech(
    hosts: Sequence[str],
    *,
    crawled_bodies: Optional[Dict[str, Tuple[int, str, str]]] = None,
    max_hosts: int = 6,
    timeout: float = 8.0,
    fetch_fn: Optional[Callable[[str, float], Tuple[Optional[int], Dict[str, str], List[str], str]]] = None,
) -> Dict[str, Any]:
    """Audit security headers, CORS, cookies, banner leaks, WAF/CDN, and web stack."""
    fetcher = fetch_fn or _default_fetch_headers_and_body
    host_reports: List[Dict[str, Any]] = []
    issues: List[Dict[str, str]] = []
    technologies_all: Set[str] = set()
    wafs_all: Set[str] = set()

    for host in list(dict.fromkeys(hosts))[:max_hosts]:
        url = f"https://{host}/"
        status, hdrs, cookies, body = fetcher(url, timeout)
        if status is None:
            url = f"http://{host}/"
            status, hdrs, cookies, body = fetcher(url, timeout)
        if not body and crawled_bodies:
            for c_url in (f"https://{host}/", f"http://{host}/", f"https://{host}", f"http://{host}"):
                if c_url in crawled_bodies:
                    body = crawled_bodies[c_url][2][:150_000]
                    break
        if status is None and not hdrs and not body:
            continue

        hdr_low = {str(k).lower(): str(v) for k, v in (hdrs or {}).items()}
        missing = [h for h in _COMMON_SEC_HEADERS if h not in hdr_low]
        is_https = url.startswith("https://")
        if not is_https:
            missing = [h for h in missing if h != "strict-transport-security"]

        techs: Set[str] = set()
        wafs: Set[str] = set()
        for h_key, needle, label in _WAF_HEADER_SIGNATURES:
            hval = hdr_low.get(h_key, "").lower()
            if hval and (not needle or needle in hval):
                wafs.add(label)
        for tech_name, rx in _TECH_BODY_SIGNATURES:
            if body and rx.search(body):
                techs.add(tech_name)
        for leak_hdr in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"):
            val = hdr_low.get(leak_hdr, "").strip()
            if val:
                techs.add(f"{leak_hdr}: {val[:48]}")
                if re.search(r"\d+\.\d+", val):
                    issues.append({
                        "severity": "low",
                        "host": host,
                        "check": "Version Banner Disclosure",
                        "detail": f"Header '{leak_hdr}' discloses software/version: {val[:64]}",
                    })

        if is_https and "strict-transport-security" in missing:
            issues.append({
                "severity": "medium",
                "host": host,
                "check": "Missing HSTS Header",
                "detail": "Strict-Transport-Security is absent on HTTPS response.",
            })
        if "content-security-policy" in missing:
            issues.append({
                "severity": "medium",
                "host": host,
                "check": "Missing Content-Security-Policy",
                "detail": "Content-Security-Policy header is not set (XSS defense-in-depth gap).",
            })
        if "x-frame-options" in missing and "frame-ancestors" not in hdr_low.get("content-security-policy", "").lower():
            issues.append({
                "severity": "low",
                "host": host,
                "check": "Clickjacking Protection Missing",
                "detail": "Neither X-Frame-Options nor CSP frame-ancestors is configured.",
            })
        if "x-content-type-options" in missing:
            issues.append({
                "severity": "low",
                "host": host,
                "check": "Missing X-Content-Type-Options",
                "detail": "X-Content-Type-Options: nosniff header is absent.",
            })

        acao = hdr_low.get("access-control-allow-origin", "").strip()
        acac = hdr_low.get("access-control-allow-credentials", "").strip().lower()
        if acao == "*" and acac == "true":
            issues.append({
                "severity": "high",
                "host": host,
                "check": "Permissive CORS with Credentials",
                "detail": "Access-Control-Allow-Origin: * combined with Access-Control-Allow-Credentials: true.",
            })
        elif acao == "*":
            issues.append({
                "severity": "info",
                "host": host,
                "check": "Wildcard CORS Header",
                "detail": "Access-Control-Allow-Origin: * allows cross-origin reads of public responses.",
            })

        for raw_ck in cookies or ():
            ck_name = raw_ck.split("=", 1)[0].strip()
            low_ck = raw_ck.lower()
            if _SENSITIVE_COOKIE_RE.search(ck_name):
                flags_miss = []
                if is_https and "secure" not in low_ck:
                    flags_miss.append("Secure")
                if "httponly" not in low_ck:
                    flags_miss.append("HttpOnly")
                if "samesite" not in low_ck:
                    flags_miss.append("SameSite")
                if flags_miss:
                    issues.append({
                        "severity": "medium",
                        "host": host,
                        "check": f"Insecure Cookie Flags ({ck_name})",
                        "detail": f"Session-like cookie missing: {', '.join(flags_miss)}.",
                    })

        technologies_all.update(techs)
        wafs_all.update(wafs)
        host_reports.append({
            "host": host,
            "url": url,
            "http_status": status,
            "missing_headers": missing,
            "wafs": sorted(wafs),
            "technologies": sorted(techs),
        })

    return {
        "hosts": host_reports,
        "technologies": sorted(technologies_all),
        "wafs": sorted(wafs_all),
        "issues": issues,
    }


# ── 3. Extended Email Auth & Transport Security (MTA-STS, TLS-RPT, BIMI, DKIM) ─

def audit_email_auth_extended(
    domain: str,
    *,
    dns_txt_recs: Sequence[str] = (),
    dmarc_recs: Sequence[str] = (),
    query_fn: Optional[Callable[[str, str], List[str]]] = None,
    http_fn: Optional[Callable[..., Any]] = None,
    timeout: float = 5.0,
    logger: Optional[DiagnosticLogger] = None,
) -> Dict[str, Any]:
    """Audit MTA-STS, TLS-RPT, BIMI, common DKIM selectors, SPF lookup count, and DMARC policy depth."""
    q = query_fn or (lambda h, rt: _default_dns_query(h, rt, timeout=timeout))
    fetcher = http_fn or http_request_with_retry

    mta_sts_txt = q(f"_mta-sts.{domain}", "TXT")
    mta_sts_policy = ""
    if mta_sts_txt:
        try:
            r = fetcher(
                "GET",
                f"https://mta-sts.{domain}/.well-known/mta-sts.txt",
                timeout=min(timeout, 6.0),
                retries=0,
                logger=logger,
                source_name="MTA-STS",
            )
            if r is not None and getattr(r, "status_code", 0) == 200:
                mta_sts_policy = (r.text or "")[:500].strip()
        except Exception:
            pass

    tls_rpt_txt = q(f"_smtp._tls.{domain}", "TXT")
    bimi_txt = q(f"default._bimi.{domain}", "TXT")
    found_dkim: List[Dict[str, str]] = []
    for sel in _DKIM_SELECTORS:
        recs = q(f"{sel}._domainkey.{domain}", "TXT")
        if any("v=dkim1" in x.lower() or "p=" in x.lower() for x in recs):
            found_dkim.append({"selector": sel, "record": recs[0][:100]})

    issues: List[Dict[str, str]] = []
    if not mta_sts_txt:
        issues.append({
            "severity": "low",
            "check": "Missing MTA-STS",
            "detail": f"No _mta-sts.{domain} TXT record — SMTP downgrade/MitM protection not advertised.",
        })
    elif mta_sts_policy and "mode: testing" in mta_sts_policy.lower():
        issues.append({
            "severity": "info",
            "check": "MTA-STS in Testing Mode",
            "detail": "MTA-STS policy is set to 'testing' instead of 'enforce'.",
        })
    if not tls_rpt_txt:
        issues.append({
            "severity": "info",
            "check": "Missing TLS-RPT",
            "detail": f"No _smtp._tls.{domain} TXT record for SMTP TLS failure reporting.",
        })
    if not found_dkim:
        issues.append({
            "severity": "low",
            "check": "No Common DKIM Selectors Found",
            "detail": f"None of {len(_DKIM_SELECTORS)} standard DKIM selectors resolved on {domain} (custom selector may exist).",
        })

    # RFC 7208 SPF DNS-lookup count estimate
    txt_list = list(dns_txt_recs) or q(domain, "TXT")
    spf_lookup_count = 0
    for txt in txt_list:
        if txt.lower().lstrip().startswith("v=spf1"):
            tokens = txt.lower().split()
            for tok in tokens[1:]:
                clean = tok.lstrip("+-~?")
                if clean.startswith(("include:", "a:", "mx:", "ptr", "exists:", "redirect=")) or clean in ("a", "mx"):
                    spf_lookup_count += 1
            if spf_lookup_count > 10:
                issues.append({
                    "severity": "medium",
                    "check": "SPF Lookup Limit Exceeded (>10)",
                    "detail": f"SPF uses ~{spf_lookup_count} DNS-lookup mechanisms (RFC 7208 limit is 10 -> PermError).",
                })

    dm_list = list(dmarc_recs) or q(f"_dmarc.{domain}", "TXT")
    for dm in dm_list:
        if "v=dmarc1" in dm.lower():
            m_pct = re.search(r"\bpct\s*=\s*(\d+)", dm, re.I)
            if m_pct and int(m_pct.group(1)) < 100:
                issues.append({
                    "severity": "low",
                    "check": "Partial DMARC Enforcement (pct<100)",
                    "detail": f"DMARC pct={m_pct.group(1)} applies policy to only a subset of messages.",
                })
            if "rua=" not in dm.lower():
                issues.append({
                    "severity": "info",
                    "check": "DMARC Missing Aggregate Reporting (rua)",
                    "detail": "DMARC record lacks rua= destination for spoofing visibility.",
                })

    return {
        "mta_sts_present": bool(mta_sts_txt),
        "mta_sts_policy": mta_sts_policy,
        "tls_rpt_present": bool(tls_rpt_txt),
        "bimi_present": bool(bimi_txt),
        "dkim_selectors": found_dkim,
        "spf_lookup_count": spf_lookup_count,
        "issues": issues,
    }


# ── 4. SaaS, IdP & Cloud Tenant Fingerprinting ───────────────────────────────

def fingerprint_saas_and_idp(
    domain: str,
    *,
    dns_txt_recs: Sequence[str] = (),
    mx_exchanges: Sequence[str] = (),
    query_fn: Optional[Callable[[str, str], List[str]]] = None,
    http_fn: Optional[Callable[..., Any]] = None,
    timeout: float = 8.0,
    logger: Optional[DiagnosticLogger] = None,
) -> Dict[str, Any]:
    """Passively identify SaaS apps, mail providers, SRV services, and Entra ID / OIDC tenants."""
    q = query_fn or (lambda h, rt: _default_dns_query(h, rt, timeout=min(timeout, 4.0)))
    fetcher = http_fn or http_request_with_retry

    txt_list = list(dns_txt_recs) or q(domain, "TXT")
    saas_hits: List[Dict[str, str]] = []
    seen_saas: Set[str] = set()

    for rec in txt_list:
        low = rec.lower()
        for sig, label in _TXT_SAAS_SIGNATURES:
            if sig in low and label not in seen_saas:
                seen_saas.add(label)
                saas_hits.append({"service": label, "evidence": f"TXT: {rec[:64]}"})

    for mx in mx_exchanges:
        low_mx = mx.lower()
        for sig, label in _MX_PROVIDER_SIGNATURES:
            if sig in low_mx and label not in seen_saas:
                seen_saas.add(label)
                saas_hits.append({"service": label, "evidence": f"MX: {mx}"})

    srv_records: List[Dict[str, str]] = []
    for srv in (
        "_sip._tls",
        "_sipfederationtls._tcp",
        "_autodiscover._tcp",
        "_ldap._tcp",
        "_kerberos._tcp",
        "_xmpp-client._tcp",
    ):
        ans = q(f"{srv}.{domain}", "SRV")
        for item in ans:
            srv_records.append({"record": f"{srv}.{domain}", "target": item})

    idp_info: Dict[str, Any] = {
        "azure_tenant_id": "",
        "oidc_issuer": "",
        "federation_endpoint": "",
    }
    try:
        r = fetcher(
            "GET",
            f"https://login.microsoftonline.com/{url_quote(domain)}/.well-known/openid-configuration",
            timeout=min(timeout, 8.0),
            retries=0,
            logger=logger,
            source_name="EntraID-OIDC",
        )
        if r is not None and getattr(r, "status_code", 0) == 200:
            data = r.json()
            if isinstance(data, dict):
                iss = str(data.get("issuer") or "")
                m_tid = re.search(r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})", iss, re.I)
                if m_tid:
                    idp_info["azure_tenant_id"] = m_tid.group(1)
                    idp_info["federation_endpoint"] = str(data.get("authorization_endpoint") or "")
                    if "Microsoft 365 / Entra ID" not in seen_saas:
                        saas_hits.append({"service": "Microsoft Entra ID (Tenant)", "evidence": f"Tenant ID: {m_tid.group(1)}"})
    except Exception:
        pass

    try:
        r2 = fetcher(
            "GET",
            f"https://{domain}/.well-known/openid-configuration",
            timeout=min(timeout, 6.0),
            retries=0,
            logger=logger,
            source_name="Target-OIDC",
        )
        if r2 is not None and getattr(r2, "status_code", 0) == 200:
            d2 = r2.json()
            if isinstance(d2, dict) and d2.get("issuer"):
                idp_info["oidc_issuer"] = str(d2["issuer"])
    except Exception:
        pass

    return {
        "saas_services": saas_hits,
        "srv_records": srv_records,
        "idp": idp_info,
    }


# ── 5. BGP / ASN & Netblock Infrastructure Summary ───────────────────────────

def summarize_asn_and_netblocks(
    host_ips: Dict[str, List[str]],
    *,
    ipinfo_token: str = "",
    max_ips: int = 10,
    timeout: float = 8.0,
    http_fn: Optional[Callable[..., Any]] = None,
    logger: Optional[DiagnosticLogger] = None,
) -> List[Dict[str, Any]]:
    """Summarize ASN, ISP/Org, CIDR prefix, and country for resolved public IPs."""
    fetcher = http_fn or http_request_with_retry
    ip_hosts: Dict[str, Set[str]] = {}
    for host, ips in (host_ips or {}).items():
        for ip in ips:
            if _is_public_ip(ip):
                ip_hosts.setdefault(ip, set()).add(host)

    rows: List[Dict[str, Any]] = []
    for ip in sorted(ip_hosts.keys())[:max_ips]:
        asn = ""
        org = ""
        prefix = ""
        country = ""
        source = ""

        # 1. ipinfo.io JSON (optional token)
        try:
            params = {"token": ipinfo_token} if ipinfo_token else None
            r = fetcher(
                "GET",
                f"https://ipinfo.io/{url_quote(ip)}/json",
                params=params,
                timeout=min(timeout, 8.0),
                retries=0,
                logger=logger,
                source_name="ipinfo",
            )
            if r is not None and getattr(r, "status_code", 0) == 200:
                data = r.json()
                if isinstance(data, dict):
                    raw_org = str(data.get("org") or "")
                    m_asn = re.match(r"^(AS\d+)\s*(.*)$", raw_org)
                    if m_asn:
                        asn, org = m_asn.group(1), m_asn.group(2).strip()
                    else:
                        org = raw_org
                    country = str(data.get("country") or "")
                    source = "ipinfo.io"
        except Exception:
            pass

        # 2. BGPView fallback for prefix/CIDR & ASN
        if not prefix or not asn:
            try:
                rb = fetcher(
                    "GET",
                    f"https://api.bgpview.io/ip/{url_quote(ip)}",
                    timeout=min(timeout, 8.0),
                    retries=0,
                    logger=logger,
                    source_name="bgpview",
                )
                if rb is not None and getattr(rb, "status_code", 0) == 200:
                    bdata = (rb.json() or {}).get("data") or {}
                    prefixes = bdata.get("prefixes") or []
                    if prefixes and isinstance(prefixes[0], dict):
                        p0 = prefixes[0]
                        prefix = str(p0.get("prefix") or prefix)
                        as_obj = p0.get("asn") or {}
                        if not asn and as_obj.get("asn"):
                            asn = f"AS{as_obj['asn']}"
                        if not org:
                            org = str(as_obj.get("description") or as_obj.get("name") or "")
                        if not country:
                            country = str(as_obj.get("country_code") or "")
                        source = source + "+bgpview" if source else "bgpview.io"
            except Exception:
                pass

        if asn or org or prefix:
            rows.append({
                "ip": ip,
                "hosts": sorted(ip_hosts[ip]),
                "asn": asn or "-",
                "org": org or "-",
                "prefix": prefix or "-",
                "country": country or "-",
                "source": source,
            })
    return rows


# ── 6. Passive Cloud Storage & Third-Party Link References ───────────────────

def find_cloud_and_saas_references(
    urls: Iterable[str],
    crawled_bodies: Optional[Dict[str, Tuple[int, str, str]]] = None,
) -> Dict[str, List[Dict[str, str]]]:
    """Passively extract cloud bucket URLs and third-party workspace links (no active probing)."""
    buckets: List[Dict[str, str]] = []
    seen_buckets: Set[str] = set()
    ext_links: List[Dict[str, str]] = []
    seen_ext: Set[str] = set()

    def _scan_text(text: str, source_ref: str) -> None:
        if not text:
            return
        for provider, rx in _CLOUD_STORAGE_PATTERNS:
            for m in rx.finditer(text):
                val = m.group(1).strip().rstrip(".,;\"')")
                key = val.lower()
                if key not in seen_buckets:
                    seen_buckets.add(key)
                    buckets.append({"provider": provider, "reference": val, "source": source_ref})
        for svc, rx in _EXTERNAL_COLLAB_PATTERNS:
            for m in rx.finditer(text):
                val = m.group(0).strip().rstrip(".,;\"')")
                key = val.lower()
                if key not in seen_ext:
                    seen_ext.add(key)
                    ext_links.append({"service": svc, "url": val, "source": source_ref})

    for u in urls:
        _scan_text(str(u), "discovered_url")
    for src_url, (_, _, body) in (crawled_bodies or {}).items():
        _scan_text(body, src_url)

    return {
        "cloud_buckets": sorted(buckets, key=lambda x: (x["provider"], x["reference"]))[:100],
        "external_workspace_links": sorted(ext_links, key=lambda x: (x["service"], x["url"]))[:100],
    }


# ── 7. External Package Registries, Containers & Alternate Code Platforms ────

def check_external_dev_footprint(
    domain: str,
    company: str = "",
    *,
    timeout: float = 8.0,
    http_fn: Optional[Callable[..., Any]] = None,
    logger: Optional[DiagnosticLogger] = None,
) -> List[Dict[str, str]]:
    """Passively check npm, PyPI, Docker Hub, GitLab, and SwaggerHub for org artifacts."""
    fetcher = http_fn or http_request_with_retry
    base_slug = re.sub(r"[^a-z0-9\-]+", "", domain.split(".")[0].lower())
    search_term = (company or base_slug).strip()
    items: List[Dict[str, str]] = []
    if not base_slug:
        return items

    # npm Registry
    try:
        r = fetcher(
            "GET",
            "https://registry.npmjs.org/-/v1/search",
            params={"text": search_term, "size": 5},
            timeout=min(timeout, 8.0),
            retries=0,
            logger=logger,
            source_name="npm",
        )
        if r is not None and getattr(r, "status_code", 0) == 200:
            for obj in (r.json() or {}).get("objects") or []:
                pkg = (obj or {}).get("package") or {}
                name = str(pkg.get("name") or "")
                links = pkg.get("links") or {}
                if name and (base_slug in name.lower() or domain.lower() in json.dumps(links).lower()):
                    items.append({
                        "platform": "npm",
                        "name": name,
                        "url": str(links.get("npm") or f"https://www.npmjs.com/package/{name}"),
                        "detail": str(pkg.get("version") or ""),
                    })
    except Exception:
        pass

    # PyPI exact org/slug check
    try:
        r = fetcher(
            "GET",
            f"https://pypi.org/pypi/{url_quote(base_slug)}/json",
            timeout=min(timeout, 6.0),
            retries=0,
            logger=logger,
            source_name="PyPI",
        )
        if r is not None and getattr(r, "status_code", 0) == 200:
            info = (r.json() or {}).get("info") or {}
            home = str(info.get("home_page") or "")
            items.append({
                "platform": "PyPI",
                "name": str(info.get("name") or base_slug),
                "url": str(info.get("package_url") or f"https://pypi.org/project/{base_slug}/"),
                "detail": f"v{info.get('version', '')} {home}".strip(),
            })
    except Exception:
        pass

    # Docker Hub namespace repositories
    try:
        r = fetcher(
            "GET",
            f"https://hub.docker.com/v2/repositories/{url_quote(base_slug)}/",
            params={"page_size": 5},
            timeout=min(timeout, 8.0),
            retries=0,
            logger=logger,
            source_name="DockerHub",
        )
        if r is not None and getattr(r, "status_code", 0) == 200:
            for repo in (r.json() or {}).get("results") or []:
                rn = str((repo or {}).get("name") or "")
                ns = str((repo or {}).get("namespace") or base_slug)
                if rn:
                    items.append({
                        "platform": "Docker Hub",
                        "name": f"{ns}/{rn}",
                        "url": f"https://hub.docker.com/r/{ns}/{rn}",
                        "detail": f"pulls={repo.get('pull_count', 0)}",
                    })
    except Exception:
        pass

    # GitLab.com public projects
    try:
        r = fetcher(
            "GET",
            "https://gitlab.com/api/v4/projects",
            params={"search": domain, "per_page": 5},
            timeout=min(timeout, 8.0),
            retries=0,
            logger=logger,
            source_name="GitLab",
        )
        if r is not None and getattr(r, "status_code", 0) == 200:
            data = r.json()
            if isinstance(data, list):
                for proj in data:
                    pn = str((proj or {}).get("path_with_namespace") or "")
                    if pn:
                        items.append({
                            "platform": "GitLab",
                            "name": pn,
                            "url": str(proj.get("web_url") or f"https://gitlab.com/{pn}"),
                            "detail": str(proj.get("description") or "")[:60],
                        })
    except Exception:
        pass

    # SwaggerHub public API specs
    try:
        r = fetcher(
            "GET",
            "https://app.swaggerhub.com/apiproxy/specs",
            params={"query": base_slug, "limit": 5},
            timeout=min(timeout, 8.0),
            retries=0,
            logger=logger,
            source_name="SwaggerHub",
        )
        if r is not None and getattr(r, "status_code", 0) == 200:
            for api in (r.json() or {}).get("apis") or []:
                aname = str((api or {}).get("name") or "")
                props = api.get("properties") or []
                sw_url = next((str(p.get("url")) for p in props if isinstance(p, dict) and p.get("type") == "Swagger"), "")
                if aname:
                    items.append({
                        "platform": "SwaggerHub",
                        "name": aname,
                        "url": sw_url or "https://app.swaggerhub.com",
                        "detail": str(api.get("description") or "")[:60],
                    })
    except Exception:
        pass

    return items


# ── 8. Well-Known Files, Mobile App Links & Shodan Favicon Hash ──────────────

def check_well_known_and_favicon(
    domain: str,
    *,
    crawled_bodies: Optional[Dict[str, Tuple[int, str, str]]] = None,
    timeout: float = 8.0,
    http_fn: Optional[Callable[..., Any]] = None,
    logger: Optional[DiagnosticLogger] = None,
) -> Dict[str, Any]:
    """Check security.txt, mobile app-link files, crossdomain.xml, robots.txt, and favicon mmh3 hash."""
    fetcher = http_fn or http_request_with_retry
    findings: List[Dict[str, str]] = []
    issues: List[Dict[str, str]] = []
    mobile_apps: List[str] = []
    sensitive_robots_paths: List[str] = []

    def _get_text(path: str) -> Tuple[Optional[int], str]:
        full = f"https://{domain}{path}"
        if crawled_bodies and full in crawled_bodies:
            sc, _, body = crawled_bodies[full]
            return sc, body
        try:
            r = fetcher("GET", full, timeout=min(timeout, 6.0), retries=0, logger=logger, source_name="well-known")
            if r is not None:
                return getattr(r, "status_code", None), (getattr(r, "text", "") or "")[:32_000]
        except Exception:
            pass
        return None, ""

    # security.txt
    sc, sec_txt = _get_text("/.well-known/security.txt")
    if sc == 200 and sec_txt and "contact:" in sec_txt.lower():
        findings.append({"file": "/.well-known/security.txt", "status": "present", "detail": " ".join(sec_txt.splitlines()[:6])[:160]})
        m_exp = re.search(r"^Expires:\s*(.+)$", sec_txt, re.I | re.M)
        if m_exp:
            exp_raw = m_exp.group(1).strip().replace("Z", "+00:00")
            try:
                exp_dt = datetime.fromisoformat(exp_raw)
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                if exp_dt < datetime.now(timezone.utc):
                    issues.append({"severity": "low", "check": "Expired security.txt", "detail": f"security.txt expired on {m_exp.group(1).strip()}."})
            except Exception:
                pass
    else:
        issues.append({"severity": "info", "check": "Missing security.txt", "detail": "No RFC 9116 /.well-known/security.txt vulnerability disclosure file found."})

    # Android assetlinks.json
    sc, al_txt = _get_text("/.well-known/assetlinks.json")
    if sc == 200 and al_txt.lstrip().startswith("["):
        try:
            arr = json.loads(al_txt)
            pkgs = sorted({str((x.get("target") or {}).get("package_name") or "") for x in arr if isinstance(x, dict) and (x.get("target") or {}).get("package_name")})
            for p in pkgs:
                mobile_apps.append(f"Android: {p}")
            findings.append({"file": "/.well-known/assetlinks.json", "status": "present", "detail": f"packages={', '.join(pkgs[:6]) or 'none'}"})
        except Exception:
            pass

    # iOS apple-app-site-association
    sc, aasa_txt = _get_text("/.well-known/apple-app-site-association")
    if sc == 200 and aasa_txt.lstrip().startswith("{"):
        try:
            obj = json.loads(aasa_txt)
            ids = [str(d.get("appID") or "") for d in ((obj.get("applinks") or {}).get("details") or []) if isinstance(d, dict) and d.get("appID")]
            for aid in sorted(set(ids)):
                mobile_apps.append(f"iOS: {aid}")
            findings.append({"file": "/.well-known/apple-app-site-association", "status": "present", "detail": f"appIDs={', '.join(ids[:6]) or 'none'}"})
        except Exception:
            pass

    # robots.txt sensitive disallow entries
    sc, rob_txt = _get_text("/robots.txt")
    if sc == 200 and rob_txt:
        for m in re.finditer(r"^\s*Disallow:\s*(/\S+)", rob_txt, re.I | re.M):
            p = m.group(1).strip()
            if any(k in p.lower() for k in ("admin", "backup", "api", "internal", "config", "secret", "private", "debug", "staging", "dev", "portal", "login", "dashboard")):
                if p not in sensitive_robots_paths:
                    sensitive_robots_paths.append(p)
        findings.append({"file": "/robots.txt", "status": "present", "detail": f"interesting_disallows={len(sensitive_robots_paths)}"})

    # crossdomain.xml & clientaccesspolicy.xml wildcard check
    for pol_path in ("/crossdomain.xml", "/clientaccesspolicy.xml"):
        sc, p_txt = _get_text(pol_path)
        if sc == 200 and p_txt:
            findings.append({"file": pol_path, "status": "present", "detail": f"len={len(p_txt)}"})
            if re.search(r'domain\s*=\s*["\']\*["\']|uri\s*=\s*["\']\*["\']', p_txt, re.I):
                issues.append({
                    "severity": "medium",
                    "check": f"Wildcard Cross-Domain Policy ({pol_path})",
                    "detail": f"{pol_path} grants wildcard ('*') cross-domain access.",
                })

    # humans.txt & ads.txt presence
    for misc_path in ("/humans.txt", "/ads.txt", "/.well-known/change-password"):
        sc, m_txt = _get_text(misc_path)
        if sc == 200 and m_txt:
            findings.append({"file": misc_path, "status": "present", "detail": " ".join(m_txt.splitlines()[:3])[:100]})

    # Favicon Shodan mmh3 hash
    favicon_hash: Optional[int] = None
    favicon_sha256 = ""
    try:
        r_fav = fetcher(
            "GET",
            f"https://{domain}/favicon.ico",
            timeout=min(timeout, 6.0),
            retries=0,
            logger=logger,
            source_name="favicon",
        )
        if r_fav is not None and getattr(r_fav, "status_code", 0) == 200:
            raw_b = getattr(r_fav, "content", b"") or b""
            if raw_b:
                favicon_hash = compute_shodan_favicon_hash(raw_b)
                favicon_sha256 = hashlib.sha256(raw_b).hexdigest()
    except Exception:
        pass

    return {
        "files": findings,
        "mobile_apps": mobile_apps,
        "sensitive_robots_paths": sensitive_robots_paths[:30],
        "favicon_mmh3": favicon_hash,
        "favicon_sha256": favicon_sha256,
        "shodan_favicon_query": f"http.favicon.hash:{favicon_hash}" if favicon_hash is not None else "",
        "issues": issues,
    }


# ── 9. Official Social Links, High-Value Naming Patterns & OSINT Dork Pivots ─

def collect_public_osint_pivots(
    domain: str,
    company: str = "",
    *,
    crawled_bodies: Optional[Dict[str, Tuple[int, str, str]]] = None,
    subdomain_names: Sequence[str] = (),
    favicon_hash: Optional[int] = None,
) -> Dict[str, Any]:
    """Extract linked social media profiles, high-value host labels, and ready-to-use OSINT pivots."""
    socials: List[Dict[str, str]] = []
    seen_social: Set[str] = set()
    for src_url, (_, ct, body) in (crawled_bodies or {}).items():
        if not body:
            continue
        if ct and "html" not in ct.lower() and "text" not in ct.lower() and "json" not in ct.lower():
            continue
        for plat, rx in _SOCIAL_LINK_PATTERNS:
            for m in rx.finditer(body):
                u = m.group(0).strip().rstrip(".,;\"')")
                if any(bad in u.lower() for bad in ("/sharer", "/share", "/intent/tweet", "/privacy", "/terms", "/login", "/signup")):
                    continue
                if u.lower() not in seen_social:
                    seen_social.add(u.lower())
                    socials.append({"platform": plat, "url": u, "found_on": src_url})

    interesting_hosts: List[Dict[str, str]] = []
    for sub in sorted(set(subdomain_names)):
        prefix = sub.lower().removesuffix(f".{domain.lower()}")
        if prefix == sub.lower():
            continue
        matched = [kw for kw in _HIGH_VALUE_SUB_KEYWORDS if re.search(rf"(?:^|[.\-]){re.escape(kw)}(?:\d*|[.\-]|$)", prefix)]
        if matched:
            interesting_hosts.append({"subdomain": sub, "keywords": ", ".join(matched[:4])})

    org_q = company.strip() or domain.split(".")[0]
    dorks = [
        {"engine": "Shodan (Cert)", "query": f'ssl.cert.subject.cn:"{domain}"'},
        {"engine": "Shodan (Org)", "query": f'org:"{org_q}"'},
        {"engine": "Censys", "query": f'services.tls.certificates.leaf_data.names: "{domain}"'},
        {"engine": "Google (Docs/Conf)", "query": f'site:{domain} (ext:pdf OR ext:xlsx OR ext:docx OR ext:env OR ext:sql OR ext:bak OR ext:log)'},
        {"engine": "Google (Admin/Login)", "query": f'site:{domain} (inurl:admin OR inurl:login OR inurl:swagger OR inurl:graphql OR intitle:"index of")'},
        {"engine": "Google (LinkedIn Mgmt)", "query": f'site:linkedin.com/in "{org_q}" (CEO OR CTO OR CISO OR VP OR Director)'},
        {"engine": "GitHub Code", "query": f'"{domain}" (password OR api_key OR secret OR token OR AWS_ACCESS_KEY_ID)'},
        {"engine": "crt.sh CT Logs", "query": f"https://crt.sh/?q=%25.{domain}"},
    ]
    if favicon_hash is not None:
        dorks.insert(0, {"engine": "Shodan (Favicon)", "query": f"http.favicon.hash:{favicon_hash}"})

    return {
        "social_profiles": sorted(socials, key=lambda x: (x["platform"], x["url"]))[:40],
        "high_value_subdomains": interesting_hosts[:60],
        "osint_dorks": dorks,
    }


def run_extended_passive_redteam_checks(
    domain: str,
    *,
    company: str = "",
    host_ips: Optional[Dict[str, List[str]]] = None,
    dns_txt_recs: Sequence[str] = (),
    dmarc_recs: Sequence[str] = (),
    mx_exchanges: Sequence[str] = (),
    crawled_bodies: Optional[Dict[str, Tuple[int, str, str]]] = None,
    crawled_urls: Iterable[str] = (),
    subdomain_names: Sequence[str] = (),
    ipinfo_token: str = "",
    timeout: float = 8.0,
    logger: Optional[DiagnosticLogger] = None,
) -> Dict[str, Any]:
    """Run all extended passive red-team checks (called by default in --company and --mode both)."""
    resolved_hosts = sorted({domain} | set((host_ips or {}).keys()))

    if logger:
        logger.info("[Recon: Extended Passive] TLS certificates & protocol posture...", COLORS.Fore.MAGENTA)
    tls_res = inspect_tls_certificates(resolved_hosts, max_hosts=6, timeout=min(timeout, 6.0))

    if logger:
        logger.info("[Recon: Extended Passive] HTTP security headers, CORS, cookies & tech/WAF...", COLORS.Fore.MAGENTA)
    http_sec = audit_http_security_and_tech(resolved_hosts, crawled_bodies=crawled_bodies, max_hosts=6, timeout=min(timeout, 8.0))

    if logger:
        logger.info("[Recon: Extended Passive] MTA-STS, TLS-RPT, BIMI, DKIM & SPF depth...", COLORS.Fore.MAGENTA)
    email_ext = audit_email_auth_extended(domain, dns_txt_recs=dns_txt_recs, dmarc_recs=dmarc_recs, timeout=min(timeout, 5.0), logger=logger)

    if logger:
        logger.info("[Recon: Extended Passive] SaaS, IdP / Entra ID tenant & SRV fingerprinting...", COLORS.Fore.MAGENTA)
    saas_idp = fingerprint_saas_and_idp(domain, dns_txt_recs=dns_txt_recs, mx_exchanges=mx_exchanges, timeout=min(timeout, 8.0), logger=logger)

    if logger:
        logger.info("[Recon: Extended Passive] BGP / ASN & netblock summary...", COLORS.Fore.MAGENTA)
    asn_summary = summarize_asn_and_netblocks(host_ips or {}, ipinfo_token=ipinfo_token, max_ips=10, timeout=min(timeout, 8.0), logger=logger)

    if logger:
        logger.info("[Recon: Extended Passive] Cloud storage buckets & workspace links...", COLORS.Fore.MAGENTA)
    cloud_refs = find_cloud_and_saas_references(crawled_urls, crawled_bodies=crawled_bodies)

    if logger:
        logger.info("[Recon: Extended Passive] npm / PyPI / Docker Hub / GitLab / SwaggerHub...", COLORS.Fore.MAGENTA)
    dev_footprint = check_external_dev_footprint(domain, company=company, timeout=min(timeout, 8.0), logger=logger)

    if logger:
        logger.info("[Recon: Extended Passive] Well-known files, mobile app links & favicon hash...", COLORS.Fore.MAGENTA)
    well_known = check_well_known_and_favicon(domain, crawled_bodies=crawled_bodies, timeout=min(timeout, 8.0), logger=logger)

    all_subs = list(set(subdomain_names) | set(tls_res.get("san_hostnames") or []))
    pivots = collect_public_osint_pivots(
        domain,
        company=company,
        crawled_bodies=crawled_bodies,
        subdomain_names=all_subs,
        favicon_hash=well_known.get("favicon_mmh3"),
    )

    return {
        "tls_audit": tls_res,
        "http_security": http_sec,
        "email_auth_extended": email_ext,
        "saas_idp": saas_idp,
        "asn_netblocks": asn_summary,
        "cloud_references": cloud_refs,
        "external_dev_footprint": dev_footprint,
        "well_known": well_known,
        "osint_pivots": pivots,
    }
