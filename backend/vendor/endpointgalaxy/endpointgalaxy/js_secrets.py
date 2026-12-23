"""JavaScript static-asset fetcher and secret/key scanner with strict masking."""

from __future__ import annotations

import concurrent.futures
import math
import posixpath
import re
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse

from .models import EndpointRecord, ExtractedFilePathFinding, JsSecretFinding
from .utils import COLORS, DiagnosticLogger, mask_secret

_MAX_JS_BYTES = 2 * 1024 * 1024  # 2 MiB hard read cap per JS file

# Well-known public client libraries that add scan noise without custom app secrets
_BENIGN_VENDOR_RE = re.compile(
    r"^(?:jquery|bootstrap|popper|lodash|underscore|moment|chart|d3|react|react-dom|vue|angular|modernizr|fontawesome|polyfill)(?:[.\-_]v?\d[\d.]*)?(?:\.bundle|\.umd|\.esm|\.production)?\.min\.(?:m?js)$",
    re.I,
)

_PLACEHOLDER_HINTS = {
    "example",
    "placeholder",
    "changeme",
    "your_api_key",
    "your_key",
    "your_token",
    "your_secret",
    "dummy",
    "sample",
    "test_key",
    "testtoken",
    "undefined",
    "null",
    "false",
    "true",
    "localhost",
}


@dataclass(frozen=True)
class SecretPattern:
    name: str
    regex: re.Pattern[str]
    severity: str
    confidence: str
    min_entropy: float = 0.0
    check_placeholders: bool = True


_SECRET_PATTERNS: Tuple[SecretPattern, ...] = (
    # Cloud & infrastructure keys
    SecretPattern(
        "AWS Access Key ID",
        re.compile(r"\b((?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[0-9A-Z]{16})\b"),
        "critical",
        "high",
        min_entropy=2.5,
    ),
    SecretPattern(
        "AWS Secret Access Key",
        re.compile(r"(?i)(?:aws_secret_access_key|aws_secret|secretAccessKey)\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})[\"']?"),
        "critical",
        "high",
        min_entropy=3.4,
    ),
    SecretPattern(
        "AWS Session Token",
        re.compile(r"(?i)(?:aws_session_token|session_token|sessionToken)\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{160,})[\"']?"),
        "critical",
        "high",
        min_entropy=3.4,
    ),
    SecretPattern(
        "Heroku API Key",
        re.compile(r"(?i)heroku[^\n]{0,24}([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"),
        "high",
        "medium",
        min_entropy=3.0,
    ),
    SecretPattern(
        "Cloudflare API Token",
        re.compile(r"(?i)cloudflare[^\n]{0,24}([A-Za-z0-9_\-]{37,40})"),
        "high",
        "medium",
        min_entropy=3.3,
    ),
    SecretPattern(
        "Datadog API Key",
        re.compile(r"(?i)(?:datadog|dd_api_key)[^\n]{0,24}([a-f0-9]{32})"),
        "high",
        "medium",
        min_entropy=3.0,
    ),
    SecretPattern(
        "Artifactory Token",
        re.compile(r"(?i)artifactory[^\n]{0,24}([A-Za-z0-9]{64,80})"),
        "high",
        "medium",
        min_entropy=3.4,
    ),
    SecretPattern(
        "Firebase Database URL",
        re.compile(r"(https://[a-z0-9\-]+\.firebaseio\.com)"),
        "medium",
        "high",
        check_placeholders=False,
    ),
    SecretPattern(
        "Firebase Config API Key",
        re.compile(r'"apiKey"\s*:\s*"([A-Za-z0-9_\-]{30,50})"'),
        "high",
        "medium",
        min_entropy=3.2,
    ),
    SecretPattern(
        "Google API Key",
        re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"),
        "high",
        "high",
        min_entropy=3.0,
    ),
    SecretPattern(
        "Google OAuth Client ID",
        re.compile(r"\b([0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com)\b"),
        "medium",
        "high",
    ),
    SecretPattern(
        "Google OAuth Client Secret",
        re.compile(r"\b(GOCSPX-[0-9A-Za-z\-_]{24,})\b"),
        "critical",
        "high",
        min_entropy=3.2,
    ),
    SecretPattern(
        "GCP Service Account JSON",
        re.compile(r'("type"\s*:\s*"service_account")'),
        "critical",
        "high",
        check_placeholders=False,
    ),
    SecretPattern(
        "Azure Storage Account Key",
        re.compile(r"(?i)(AccountKey=[A-Za-z0-9+/]{40,}={0,2})"),
        "critical",
        "high",
        min_entropy=3.2,
    ),
    SecretPattern(
        "Azure SAS Signature Token",
        re.compile(r"(?i)\b(sig=[A-Za-z0-9%/+]{43,}={0,2})\b"),
        "high",
        "medium",
        min_entropy=3.2,
    ),
    SecretPattern(
        "Private Key Block",
        re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----[\s\S]{0,120})"),
        "critical",
        "high",
        check_placeholders=False,
    ),
    # Payments & SaaS tokens
    SecretPattern(
        "Stripe Secret / Restricted Key",
        re.compile(r"\b((?:sk|rk)_live_[0-9A-Za-z]{16,99})\b"),
        "critical",
        "high",
        min_entropy=3.0,
    ),
    SecretPattern(
        "Stripe Test Key",
        re.compile(r"\b((?:sk|rk)_test_[0-9A-Za-z]{16,99})\b"),
        "low",
        "high",
        min_entropy=2.8,
    ),
    SecretPattern(
        "GitHub Token",
        re.compile(r"\b(gh[pousr]_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{22,255})\b"),
        "critical",
        "high",
        min_entropy=3.2,
    ),
    SecretPattern(
        "GitLab Token",
        re.compile(r"\b(glpat-[0-9A-Za-z\-_]{20,})\b"),
        "critical",
        "high",
        min_entropy=3.0,
    ),
    SecretPattern(
        "Slack Token",
        re.compile(r"\b(xox[baprs]-[0-9A-Za-z\-]{10,128})\b"),
        "high",
        "high",
        min_entropy=2.8,
    ),
    SecretPattern(
        "Slack Webhook URL",
        re.compile(r"(https://hooks\.slack\.com/services/T[0-9A-Z]{8,}/B[0-9A-Z]{8,}/[0-9A-Za-z]{16,})"),
        "high",
        "high",
    ),
    SecretPattern(
        "Discord Webhook URL",
        re.compile(r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{17,22}/[A-Za-z0-9_\-]{32,100})"),
        "high",
        "high",
    ),
    SecretPattern(
        "Discord Bot Token",
        re.compile(r"\b(mfa\.[A-Za-z0-9\-_]{84}|[MN][A-Za-z0-9]{23}\.[A-Za-z0-9\-_]{6}\.[A-Za-z0-9\-_]{27})\b"),
        "critical",
        "high",
        min_entropy=3.4,
    ),
    SecretPattern(
        "Telegram Bot Token",
        re.compile(r"\b(\d{8,10}:AA[A-Za-z0-9_\-]{33})\b"),
        "high",
        "high",
        min_entropy=3.2,
    ),
    SecretPattern(
        "SendGrid API Key",
        re.compile(r"\b(SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43})\b"),
        "critical",
        "high",
        min_entropy=3.4,
    ),
    SecretPattern(
        "Mailgun API Key",
        re.compile(r"\b(key-[0-9a-f]{32})\b"),
        "high",
        "medium",
        min_entropy=3.0,
    ),
    SecretPattern(
        "Mailchimp API Key",
        re.compile(r"\b([0-9a-f]{32}-us\d{1,2})\b"),
        "high",
        "high",
        min_entropy=3.0,
    ),
    SecretPattern(
        "Twilio Account SID",
        re.compile(r"\b(AC[a-f0-9]{32})\b"),
        "medium",
        "medium",
        min_entropy=3.0,
    ),
    SecretPattern(
        "NPM Token",
        re.compile(r"\b(npm_[A-Za-z0-9]{36})\b"),
        "critical",
        "high",
        min_entropy=3.2,
    ),
    SecretPattern(
        "PyPI Token",
        re.compile(r"\b(pypi-[A-Za-z0-9\-_]{40,})\b"),
        "critical",
        "high",
        min_entropy=3.2,
    ),
    SecretPattern(
        "DigitalOcean Token",
        re.compile(r"\b(dop_v1_[a-f0-9]{64})\b"),
        "critical",
        "high",
        min_entropy=3.0,
    ),
    SecretPattern(
        "Shopify Token",
        re.compile(r"\b(shpat_[A-Za-z0-9]{32}|shpss_[A-Za-z0-9]{32}|shpca_[A-Za-z0-9]{32})\b"),
        "critical",
        "high",
        min_entropy=3.0,
    ),
    SecretPattern(
        "Square Access Token",
        re.compile(r"\b(sq0atp-[A-Za-z0-9\-_]{22}|sq0csp-[A-Za-z0-9\-_]{43})\b"),
        "critical",
        "high",
        min_entropy=3.2,
    ),
    SecretPattern(
        "AI / LLM Provider Key",
        re.compile(r"\b(sk-ant-api03-[A-Za-z0-9\-_]{20,}|sk-proj-[A-Za-z0-9\-_]{24,}|hf_[A-Za-z0-9]{30,})\b"),
        "critical",
        "high",
        min_entropy=3.2,
    ),
    SecretPattern(
        "Database URI with Credentials",
        re.compile(r"(?i)\b((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^:\s\"']+:[^@\s\"']+@[^/\s\"':]+[^\s\"']*)"),
        "critical",
        "high",
        check_placeholders=False,
    ),
    SecretPattern(
        "HTTP Basic Auth Credentials in URL",
        re.compile(r"(?i)\b(https?://[^:@/\s\"'<>]{2,40}:[^@/\s\"'<>]{4,64}@[A-Za-z0-9.\-]{3,120}(?::\d+)?[^\s\"'<>]*)"),
        "high",
        "high",
        check_placeholders=False,
    ),
    SecretPattern(
        "Hardcoded JWT Token",
        re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"),
        "medium",
        "medium",
        min_entropy=3.2,
    ),
    SecretPattern(
        "Bearer Token Literal",
        re.compile(r"(?i)[\"']Bearer\s+([A-Za-z0-9\-._~+/]{20,}=*)[\"']"),
        "high",
        "medium",
        min_entropy=3.3,
    ),
    # .env / YAML / properties / INI unquoted or quoted secret lines
    SecretPattern(
        "Env / Config Secret Assignment",
        re.compile(
            r"(?im)^[ \t]*(?:AWS_SECRET_ACCESS_KEY|DB_PASS(?:WORD)?|DATABASE_PASSWORD|"
            r"SECRET_KEY|JWT_SECRET|APP_SECRET|SIGNING_SECRET|PRIVATE_KEY|"
            r"STRIPE_SECRET_KEY|SMTP_PASS(?:WORD)?|AUTH_TOKEN|CLIENT_SECRET|"
            r"ADMIN_PASSWORD|ROOT_PASSWORD|API_SECRET)\s*[:=]\s*[\"']?([^\s\"'#]{12,160})[\"']?"
        ),
        "high",
        "high",
        min_entropy=3.1,
    ),
    # Generic high-entropy secret variable assignments in JS/JSON/TS/PHP/etc.
    SecretPattern(
        "Hardcoded Secret / API Key Assignment",
        re.compile(
            r"(?i)(?:api[_-]?key|apikey|client[_-]?secret|app[_-]?secret|auth[_-]?token|"
            r"access[_-]?token|refresh[_-]?token|private[_-]?key|secret[_-]?key|signing[_-]?secret|"
            r"webhook[_-]?secret|service[_-]?key)\s*[:=]\s*[\"']([A-Za-z0-9+/=._\-]{16,128})[\"']"
        ),
        "medium",
        "medium",
        min_entropy=3.2,
    ),
)

_NON_SCAN_BINARY_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp", ".tiff", ".tif", ".avif",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp4", ".mp3", ".avi", ".mov", ".mkv", ".webm", ".ogg", ".wav", ".flac",
    ".zip", ".tar", ".gz", ".bz2", ".xz", ".tgz", ".rar", ".7z", ".iso", ".pdf",
    ".exe", ".dll", ".bin", ".dmg", ".msi", ".apk", ".ipa", ".wasm",
}

_STRICT_TEXT_NO_HTML_EXTS = {
    ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".map",
    ".json", ".json5", ".yaml", ".yml", ".env", ".ini", ".cfg", ".conf", ".properties", ".toml",
    ".sql", ".dump", ".log", ".csv",
}

_PRIORITY_SECRET_EXTS = {
    ".env", ".config", ".conf", ".ini", ".cfg", ".properties", ".yml", ".yaml", ".toml",
    ".json", ".map", ".sql", ".bak", ".old", ".log", ".xml", ".js", ".mjs", ".cjs", ".txt",
}

_OS_UNIX_PATH_RE = re.compile(
    r'(?<![A-Za-z0-9_:])(/(?:var/www|var/log|var/lib|etc/nginx|etc/apache2|etc|home|opt|srv|usr/local|app|root|mnt|backup|backups|data)/[A-Za-z0-9_.\-/@]{2,180})'
)
_OS_WIN_PATH_RE = re.compile(
    r'\b([A-Za-z]:(?:\\{1,2})(?:[A-Za-z0-9_.\- ()]+(?:\\{1,2})){1,12}[A-Za-z0-9_.\-]{1,80})\b'
)
_SOURCEMAP_PATH_RE = re.compile(
    r'["\']((?:webpack:///|file:///|\.\.?/src/|\.\.?/app/)[^"\'\r\n<>]{3,180})["\']'
)
_QUOTED_FILE_REF_RE = re.compile(
    r'["\']([A-Za-z0-9_.\-/~]{1,180}\.(?:env|json|yaml|yml|xml|ini|cfg|conf|config|properties|toml|sql|bak|old|zip|tar\.gz|tgz|log|csv|pem|key|crt|php|asp|aspx|jsp|py|rb|go|ts|tsx|jsx|js|mjs|map))(?:\?[^"\'\s<>]*)?["\']',
    re.I,
)
_INTERNAL_ROUTE_RE = re.compile(
    r'["\'](/(?:api|v[1-9]|graphql|graphiql|internal|admin|auth|oauth|actuator|swagger|openapi|debug|metrics|healthz?)(?:/[A-Za-z0-9_.\-/{}:?=&#%]{1,160})?)["\']'
)


def shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy (bits per character) to separate real secrets from low-entropy placeholders."""
    if not text:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def _looks_like_placeholder(value: str) -> bool:
    v = (value or "").strip().lower()
    if len(set(v)) <= 3:
        return True
    if any(hint in v for hint in _PLACEHOLDER_HINTS):
        return True
    if v.startswith(("http://", "https://", "/", "./", "../")) or v.endswith((".js", ".css", ".png", ".svg", ".json")):
        return True
    # Repeated char placeholders like xxxxxxxxxxxxxxxx or 0000000000000000
    if re.search(r"(.)\1{6,}", v):
        return True
    return False


def _is_soft_html_response(content_type: str, body: str) -> bool:
    ct = (content_type or "").lower()
    head = (body or "").lstrip()[:256].lower()
    if "html" in ct:
        return True
    if head.startswith(("<!doctype html", "<html", "<?xml")) and "javascript" not in ct:
        return True
    return False


def _mask_found_secret(raw_value: str) -> str:
    """Mask raw credential cleanly (also handles URI passwords)."""
    if "://" in raw_value and "@" in raw_value:
        scheme, rest = raw_value.split("://", 1)
        creds, host_part = rest.split("@", 1)
        if ":" in creds:
            user, pwd = creds.split(":", 1)
            return f"{scheme}://{user}:{mask_secret(pwd)}@{host_part}"
    return mask_secret(raw_value)


def _line_number_at(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _redacted_snippet(
    text: str,
    start: int,
    end: int,
    replacements: Sequence[Tuple[str, str]],
) -> str:
    """Extract a short redacted surrounding context snippet that NEVER leaks raw credentials."""
    ctx_start = max(0, start - 36)
    ctx_end = min(len(text), end + 36)
    safe_window = text[ctx_start:ctx_end].replace("\r", " ").replace("\n", " ")
    # Mask longest secrets first so adjacent tokens on minified JS lines are all masked
    for raw_sec, masked_sec in sorted(replacements, key=lambda p: -len(p[0])):
        if raw_sec:
            safe_window = safe_window.replace(raw_sec, masked_sec)
    return " ".join(safe_window.split())[:140]


def infer_file_type(url: str, content_type: str = "") -> str:
    """Infer concise file type label from URL path or Content-Type header."""
    path = (urlparse(url).path or "").lower().rstrip("/")
    bname = posixpath.basename(path)
    if bname.startswith(".env"):
        return "env"
    if "." in bname:
        ext = bname.rsplit(".", 1)[-1]
        if ext and len(ext) <= 10:
            return ext
    ct = (content_type or "").lower()
    for token, label in (
        ("javascript", "js"),
        ("json", "json"),
        ("yaml", "yaml"),
        ("xml", "xml"),
        ("html", "html"),
        ("plain", "txt"),
    ):
        if token in ct:
            return label
    return "page"


def _url_ext_lower(url: str) -> str:
    path = (urlparse(url).path or "").lower().rstrip("/")
    bname = posixpath.basename(path)
    if bname == ".env" or bname.startswith(".env."):
        return ".env"
    if "." not in bname:
        return ""
    ext = "." + bname.rsplit(".", 1)[-1]
    return ext if len(ext) <= 10 else ""


def extract_file_paths(
    source_url: str,
    content: str,
    *,
    content_type: str = "",
    redacted_replacements: Sequence[Tuple[str, str]] = (),
    max_per_file: int = 50,
) -> List[ExtractedFilePathFinding]:
    """
    Extract leaked OS paths, source-map paths, config/backup file references,
    and internal API routes from any downloaded text file.
    """
    if not content:
        return []

    ftype = infer_file_type(source_url, content_type)
    findings: List[ExtractedFilePathFinding] = []
    seen: Set[str] = set()

    def _add(raw_path: str, category: str, start: int, end: int) -> None:
        if len(findings) >= max_per_file:
            return
        p = (raw_path or "").strip()
        if category == "os_path" and len(p) > 2 and p[1] == ":" and "\\\\" in p:
            p = p.replace("\\\\", "\\")
        if not p or len(p) < 3 or len(p) > 220:
            return
        low = p.lower()
        if low.startswith(("http://www.w3.org", "https://www.w3.org", "node_modules/", "./node_modules/")):
            return
        if "application/" in low or "text/" in low:
            # Skip MIME type strings such as text/plain or application/json
            if low.count("/") == 1 and not low.endswith((".json", ".js", ".xml", ".env")):
                return
        if p in seen:
            return
        seen.add(p)
        line_no = _line_number_at(content, start)
        snippet = _redacted_snippet(content, start, end, redacted_replacements)
        findings.append(
            ExtractedFilePathFinding(
                file_path=p,
                category=category,
                source_url=source_url,
                file_type=ftype,
                line_number=line_no,
                context_snippet=snippet,
            )
        )

    for m in _OS_UNIX_PATH_RE.finditer(content):
        _add(m.group(1), "os_path", m.start(), m.end())
    for m in _OS_WIN_PATH_RE.finditer(content):
        _add(m.group(1), "os_path", m.start(), m.end())
    for m in _SOURCEMAP_PATH_RE.finditer(content):
        _add(m.group(1), "source_map", m.start(), m.end())
    for m in _QUOTED_FILE_REF_RE.finditer(content):
        val = m.group(1)
        low = val.lower()
        cat = (
            "sensitive_or_backup_file"
            if any(ext in low for ext in (".env", ".sql", ".bak", ".old", ".pem", ".key", ".crt", ".zip", ".tar.gz", ".tgz", ".log"))
            else "config_or_data_file"
        )
        _add(val, cat, m.start(), m.end())
    for m in _INTERNAL_ROUTE_RE.finditer(content):
        _add(m.group(1), "internal_route", m.start(), m.end())

    return findings


def _scan_secrets_internal(
    url: str,
    content: str,
    *,
    http_status: Optional[int] = None,
    sources: Iterable[str] = (),
    content_type: str = "",
) -> Tuple[List[JsSecretFinding], List[Tuple[str, str]]]:
    """Scan downloaded text/JS/config content and return (findings, raw_to_masked_pairs)."""
    if not content:
        return [], []

    ftype = infer_file_type(url, content_type)
    raw_matches = []
    seen_keys = set()
    src_list = sorted({str(s) for s in sources if s})

    for pat in _SECRET_PATTERNS:
        for m in pat.regex.finditer(content):
            raw_val = m.group(1).strip() if m.lastindex else m.group(0).strip()
            min_len = 8 if not pat.check_placeholders else 12
            if not raw_val or len(raw_val) < min_len:
                continue
            if pat.check_placeholders and _looks_like_placeholder(raw_val):
                continue
            ent = round(shannon_entropy(raw_val), 2)
            if pat.min_entropy > 0.0 and ent < pat.min_entropy:
                continue

            masked = _mask_found_secret(raw_val)
            dedup_key = (url, pat.name, masked)
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)
            raw_matches.append((pat, m.start(), m.end(), raw_val, masked, ent))

    replacements = [(raw_val, masked) for _, _, _, raw_val, masked, _ in raw_matches]
    findings: List[JsSecretFinding] = []
    for pat, start, end, raw_val, masked, ent in raw_matches:
        line_no = _line_number_at(content, start)
        snippet = _redacted_snippet(content, start, end, replacements)
        findings.append(
            JsSecretFinding(
                url=url,
                secret_type=pat.name,
                severity=pat.severity,
                confidence=pat.confidence,
                masked_value=masked,
                line_number=line_no,
                context_snippet=snippet,
                entropy=ent,
                http_status=http_status,
                sources=src_list,
                file_type=ftype,
            )
        )

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (sev_rank.get(f.severity, 9), f.url, f.line_number))
    return findings, replacements


def scan_js_content(
    url: str,
    content: str,
    *,
    http_status: Optional[int] = None,
    sources: Iterable[str] = (),
    content_type: str = "",
) -> List[JsSecretFinding]:
    """Scan downloaded text/JS/config content for API keys and secrets, masking all found values."""
    findings, _ = _scan_secrets_internal(
        url,
        content,
        http_status=http_status,
        sources=sources,
        content_type=content_type,
    )
    return findings


def scan_file_content(
    url: str,
    content: str,
    *,
    http_status: Optional[int] = None,
    sources: Iterable[str] = (),
    content_type: str = "",
) -> Tuple[List[JsSecretFinding], List[ExtractedFilePathFinding]]:
    """Scan any potential fetched text payload for both secrets/keys and leaked file paths."""
    if not content:
        return [], []
    secret_findings, replacements = _scan_secrets_internal(
        url,
        content,
        http_status=http_status,
        sources=sources,
        content_type=content_type,
    )
    path_findings = extract_file_paths(
        url,
        content,
        content_type=content_type,
        redacted_replacements=replacements,
    )
    return secret_findings, path_findings


def _default_fetch_js(url: str, timeout: float = 10.0) -> Tuple[Optional[int], str, str]:
    """Stream up to _MAX_JS_BYTES of a JS URL cleanly without buffering massive payloads."""
    import httpx

    try:
        with httpx.Client(verify=False, timeout=timeout, follow_redirects=True) as client:
            with client.stream("GET", url, headers={"Accept": "*/*"}) as resp:
                ctype = resp.headers.get("Content-Type", "")
                if resp.status_code != 200:
                    return resp.status_code, ctype, ""
                chunks: List[bytes] = []
                total = 0
                for chunk in resp.iter_bytes():
                    if not chunk:
                        continue
                    remaining = _MAX_JS_BYTES - total
                    if remaining <= 0:
                        break
                    chunks.append(chunk[:remaining])
                    total += len(chunk[:remaining])
                    if total >= _MAX_JS_BYTES:
                        break
                text = b"".join(chunks).decode("utf-8", errors="replace")
                return resp.status_code, ctype, text
    except Exception:
        return None, "", ""


def is_vendor_library_js(url: str) -> bool:
    try:
        bname = posixpath.basename((urlparse(url).path or "").rstrip("/"))
        return bool(_BENIGN_VENDOR_RE.match(bname))
    except Exception:
        return False


def is_potential_scannable_file(rec: EndpointRecord) -> bool:
    """Return True if an endpoint may be a readable JS, config, JSON, XML, YAML, ENV, HTML, or text file."""
    if rec.scope_class not in ("in_scope", "company_candidate"):
        return False
    if rec.http_status is not None and rec.http_status >= 400:
        return False
    if is_vendor_library_js(rec.url):
        return False
    ext = _url_ext_lower(rec.url)
    if ext in _NON_SCAN_BINARY_EXTS or ext in (".css", ".less", ".scss", ".sass"):
        return False
    return True


def scan_potential_files(
    records: Sequence[EndpointRecord],
    *,
    max_files: int = 150,
    threads: int = 10,
    timeout: float = 10.0,
    fetch_fn: Optional[Callable[[str, float], Tuple[Optional[int], str, str]]] = None,
    prefetched_bodies: Optional[Dict[str, Tuple[int, str, str]]] = None,
    quiet: bool = False,
    logger: Optional[DiagnosticLogger] = None,
) -> Tuple[List[JsSecretFinding], List[ExtractedFilePathFinding]]:
    """
    Scan all potential readable files (JS, HTML, JSON, YAML, XML, ENV, configs, maps, txt, etc.)
    for exposed secrets/keys (masked) AND internal file paths, reusing crawler-cached bodies first.
    """
    candidates = [r for r in records if is_potential_scannable_file(r)]
    if not candidates and not prefetched_bodies:
        return [], []

    rec_by_url: Dict[str, EndpointRecord] = {r.url: r for r in candidates}
    for cached_url in (prefetched_bodies or {}):
        if cached_url not in rec_by_url:
            rec_by_url[cached_url] = EndpointRecord(
                url=cached_url,
                host=urlparse(cached_url).hostname or "",
                path=urlparse(cached_url).path or "/",
                sources={"live_crawler"},
                scope_class="in_scope",
                is_js=_url_ext_lower(cached_url) in (".js", ".mjs", ".cjs"),
                http_status=(prefetched_bodies[cached_url][0] if prefetched_bodies else None),
            )
            if is_potential_scannable_file(rec_by_url[cached_url]):
                candidates.append(rec_by_url[cached_url])

    if not candidates:
        return [], []

    cached = prefetched_bodies or {}

    def _priority(rec: EndpointRecord) -> Tuple[int, int, int, str]:
        ext = _url_ext_lower(rec.url)
        is_cached = 0 if rec.url in cached else 1
        is_live = 0 if rec.http_status == 200 else 1
        is_high_prio = 0 if ext in _PRIORITY_SECRET_EXTS else 1
        return (is_cached, is_live, is_high_prio, rec.url)

    candidates.sort(key=_priority)
    if max_files > 0:
        candidates = candidates[:max_files]

    if not quiet:
        print(COLORS.Fore.CYAN + f"[*] Scanning {len(candidates)} potential file(s) (JS/config/JSON/HTML/etc.) for secrets & file paths...")

    fetcher = fetch_fn or _default_fetch_js
    all_secrets: List[JsSecretFinding] = []
    all_paths: List[ExtractedFilePathFinding] = []
    seen_path_keys: Set[Tuple[str, str]] = set()
    workers = min(max(1, threads), max(1, len(candidates)), 10)

    def _scan_one(rec: EndpointRecord) -> Tuple[List[JsSecretFinding], List[ExtractedFilePathFinding]]:
        if rec.url in cached:
            status, ctype, body = cached[rec.url]
        else:
            status, ctype, body = fetcher(rec.url, timeout)
        if status is not None and rec.http_status is None:
            rec.http_status = status
            rec.probe_status = "tested"
        if status != 200 or not body:
            return [], []
        ct_low = (ctype or "").lower()
        if any(ct_low.startswith(p) for p in ("image/", "video/", "audio/", "font/", "application/pdf", "application/octet-stream")):
            return [], []
        ext = _url_ext_lower(rec.url)
        if ext in _STRICT_TEXT_NO_HTML_EXTS and _is_soft_html_response(ctype, body):
            return [], []
        return scan_file_content(
            rec.url,
            body,
            http_status=status,
            sources=rec.sources,
            content_type=ctype,
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        fmap = {pool.submit(_scan_one, rec): rec for rec in candidates}
        for fut in concurrent.futures.as_completed(fmap):
            rec = fmap[fut]
            try:
                sec_list, path_list = fut.result()
                all_secrets.extend(sec_list)
                for pf in path_list:
                    pk = (pf.file_path, pf.source_url)
                    if pk not in seen_path_keys:
                        seen_path_keys.add(pk)
                        all_paths.append(pf)
            except Exception as exc:
                if logger:
                    logger.debug(f"[file_secrets] error scanning {rec.url}: {exc}")

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    all_secrets.sort(key=lambda f: (sev_rank.get(f.severity, 9), f.url, f.line_number))
    all_paths.sort(key=lambda p: (p.category, p.file_path, p.source_url))

    if not quiet:
        if all_secrets:
            print(COLORS.Fore.RED + f"[!] Identified {len(all_secrets)} potential secret/key indicator(s) across scanned files (values masked)")
        else:
            print(COLORS.Fore.GREEN + "[+] No exposed keys or secrets detected across scanned files.")
        if all_paths:
            print(COLORS.Fore.CYAN + f"[+] Extracted {len(all_paths)} leaked/internal file path(s) across scanned files.")
    return all_secrets, all_paths


def scan_js_secrets(
    records: Sequence[EndpointRecord],
    *,
    max_files: int = 100,
    threads: int = 10,
    timeout: float = 10.0,
    fetch_js_fn: Optional[Callable[[str, float], Tuple[Optional[int], str, str]]] = None,
    prefetched_js: Optional[Dict[str, Tuple[int, str, str]]] = None,
    quiet: bool = False,
    logger: Optional[DiagnosticLogger] = None,
) -> List[JsSecretFinding]:
    """
    Fetch eligible discovered `.js` files concurrently and analyze them for exposed
    credentials/keys. Reuses any JS bodies already cached by live crawling.
    Never exposes raw secret values and skips non-JS/HTML error pages.
    """
    candidates = [
        r for r in records
        if r.is_js
        and r.scope_class in ("in_scope", "company_candidate")
        and (r.http_status is None or r.http_status == 200)
        and not is_vendor_library_js(r.url)
    ]
    if not candidates:
        return []

    # Prioritize confirmed 200 JS files, then alphabetical deterministic order
    candidates.sort(key=lambda r: (0 if r.http_status == 200 else 1, r.url))
    if max_files > 0:
        candidates = candidates[:max_files]

    if not quiet:
        print(COLORS.Fore.CYAN + f"[*] Scanning {len(candidates)} JavaScript file(s) for exposed keys & secrets...")

    fetcher = fetch_js_fn or _default_fetch_js
    cached = prefetched_js or {}
    all_findings: List[JsSecretFinding] = []
    workers = min(max(1, threads), max(1, len(candidates)), 10)

    def _scan_one(rec: EndpointRecord) -> List[JsSecretFinding]:
        if rec.url in cached:
            status, ctype, body = cached[rec.url]
        else:
            status, ctype, body = fetcher(rec.url, timeout)
        if status is not None and rec.http_status is None:
            rec.http_status = status
            rec.probe_status = "tested"
        if status != 200 or not body:
            return []
        if _is_soft_html_response(ctype, body):
            return []
        return scan_js_content(rec.url, body, http_status=status, sources=rec.sources)

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        fmap = {pool.submit(_scan_one, rec): rec for rec in candidates}
        for fut in concurrent.futures.as_completed(fmap):
            rec = fmap[fut]
            try:
                all_findings.extend(fut.result())
            except Exception as exc:
                if logger:
                    logger.debug(f"[js_secrets] error scanning {rec.url}: {exc}")

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    all_findings.sort(key=lambda f: (sev_rank.get(f.severity, 9), f.url, f.line_number))
    if not quiet:
        if all_findings:
            print(COLORS.Fore.RED + f"[!] Identified {len(all_findings)} potential secret/key indicator(s) in JS files (values masked)")
        else:
            print(COLORS.Fore.GREEN + "[+] No exposed keys or secrets detected in scanned JS files.")
    return all_findings
