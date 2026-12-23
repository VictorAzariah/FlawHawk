"""PathPlunderer-inspired queue-based live recursive crawler for right-page endpoint discovery."""

from __future__ import annotations

import hashlib
import html as html_lib
import queue
import re
import threading
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import urljoin, urlparse, urlunparse

from .models import SourceFetchResult
from .utils import COLORS, DiagnosticLogger
from .validation import is_in_scope, normalize_url, validate_and_normalize_domain

_MAX_CRAWL_BODY_BYTES = 1024 * 1024  # 1 MiB cap per crawled page
_DEFAULT_MAX_REDIRECTS = 5

# Static/media/asset extensions never queued as HTML/JS crawl targets
CRAWL_JUNK_EXTS = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp",
    ".tiff", ".tif", ".avif", ".heic", ".raw",
    ".css", ".less", ".scss", ".sass",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp4", ".mp3", ".avi", ".mov", ".mkv", ".webm", ".ogg", ".wav",
    ".flac", ".aac", ".m4a", ".m4v", ".swf", ".fla",
})

# Sensitive/archive/binary extensions recorded + optionally HEAD-checked, never HTML-crawled
CRAWL_SENSITIVE_EXTS = frozenset({
    ".zip", ".tar", ".gz", ".bz2", ".xz", ".tgz", ".rar", ".7z", ".iso",
    ".bak", ".bak2", ".backup", ".old", ".orig", ".save", ".swp", ".tmp",
    ".sql", ".dump", ".db", ".sqlite", ".sqlite3", ".mdb",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".rtf",
    ".pem", ".key", ".crt", ".cer", ".pfx", ".p12", ".der", ".pub",
    ".log", ".logs", ".map", ".csv", ".tsv", ".jar", ".war", ".apk", ".ipa",
})

# Directory segments avoided during deep HTML recursion (static media/i18n folders)
SMART_SKIP_DIRS = frozenset({
    "images", "img", "imgs", "image", "photos", "photo", "pictures", "pics",
    "gallery", "galleries", "thumbnails", "thumb", "thumbs", "avatars", "avatar",
    "screenshots", "banner", "banners", "css", "styles", "style", "fonts", "font",
    "icons", "icon", "sprites", "gfx", "graphics", "svg", "webp", "favicon",
    "video", "videos", "audio", "sounds", "media", "mp3", "mp4",
    "woff", "woff2", "eot", "ttf", "otf", "locale", "locales", "i18n", "lang", "languages",
})

_BINARY_MIME_PREFIXES = (
    "image/", "video/", "audio/", "font/", "application/octet-stream", "application/pdf", "text/css",
)

_DIR_LISTING_PHRASES = (
    "index of /",
    "<title>index of",
    "<h1>index of",
    "directory listing for",
    "<title>directory listing",
    "<h1>directory listing",
    "parent directory</a>",
    "[to parent directory]",
    "up to higher level directory",
)

_HTML_ATTR_RE = re.compile(
    r'\b(?:href|src|action|data-url|data-href|data-src|data-action|data-link|'
    r'poster|ping|formaction)\s*=\s*(?:"([^"<>]{1,500})"|\'([^\'<>]{1,500})\')',
    re.IGNORECASE,
)
_SRCSET_RE = re.compile(r'\bsrcset\s*=\s*(?:"([^"<>]+)"|\'([^\'<>]+)\')', re.IGNORECASE)
_META_REFRESH_RE = re.compile(r'\burl\s*=\s*["\']?([^"\'<>\s;,]{2,400})', re.IGNORECASE)
_CSS_URL_RE = re.compile(r'url\(\s*["\']?([^"\'()\s]{2,400})["\']?\s*\)', re.IGNORECASE)
_JS_CALL_RE = re.compile(
    r'(?:fetch|axios\.(?:get|post|put|delete|patch|head)|'
    r'\$\.(?:get|post|ajax)|open)\s*\(\s*["\']([^"\'<>\s]{2,400})["\']'
)
_JS_KV_RE = re.compile(
    r'(?:url|path|endpoint|href|src|action|route)\s*[:=]\s*["\']([^"\'<>\s]{2,400})["\']'
)
_JS_IMPORT_RE = re.compile(r'(?:require\s*\(\s*|from\s+)["\']([^"\'<>\s]{2,400})["\']')
_ABS_PATH_LITERAL_RE = re.compile(r'["\'](/[a-zA-Z0-9_\-./?=&%]{2,250})["\']')
_ROBOTS_DIRECTIVE_RE = re.compile(r'^\s*(?:Allow|Disallow|Sitemap)\s*:\s*([^\s#]+)', re.IGNORECASE | re.MULTILINE)
_SITEMAP_LOC_RE = re.compile(r'<loc>\s*([^<\s]+)\s*</loc>', re.IGNORECASE)
_ANCHOR_RE = re.compile(r'<a\b[^>]*\bhref\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s>]+))[^>]*>(.*?)</a>', re.I | re.S)
_INVALID_SCHEMES = ("mailto:", "tel:", "javascript:", "data:", "blob:", "void:", "about:", "sms:")


@dataclass
class CrawlTask:
    """Single item in the live recursive crawl work queue."""

    url: str
    depth: int
    source_page: str
    discovery_source: str = "live_crawler"
    redirect_hops: int = 0


def _url_extension(url: str) -> str:
    try:
        path = (urlparse(url).path or "").lower().rstrip("/")
        if not path or "." not in path.rsplit("/", 1)[-1]:
            return ""
        ext = "." + path.rsplit("/", 1)[-1].rsplit(".", 1)[-1]
        return ext if len(ext) <= 10 else ""
    except Exception:
        return ""


def _canonical_crawl_url(url: str) -> Optional[str]:
    norm = normalize_url(url)
    if not norm:
        return None
    try:
        raw_path = urlparse(url.strip()).path or ""
        if raw_path.endswith("/") and raw_path != "/":
            pn = urlparse(norm)
            if not pn.path.endswith("/"):
                norm = urlunparse((pn.scheme, pn.netloc, pn.path + "/", pn.params, pn.query, ""))
    except Exception:
        pass
    return norm


def _resolve_candidate(base_url: str, raw_ref: str) -> Optional[str]:
    if not raw_ref:
        return None
    ref = html_lib.unescape(raw_ref.strip())
    if not ref or ref.startswith("#") or ref.lower().startswith(_INVALID_SCHEMES):
        return None
    if any(ch in ref for ch in ("\r", "\n", "\t", "<", ">", "{", "}", " ")):
        return None
    if "#" in ref:
        ref = ref.split("#", 1)[0].strip()
        if not ref:
            return None
    try:
        joined = urljoin(base_url, ref)
        norm = _canonical_crawl_url(joined)
        if not norm:
            return None
        parsed = urlparse(norm)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return None
        # Reject bogus MIME-like or single-slash noise
        return norm
    except Exception:
        return None


def _is_eligible_target(url: str, base_url: str, scope_root: str, same_origin_only: bool) -> bool:
    parsed_u = urlparse(url)
    host = (parsed_u.hostname or "").lower()
    if not host:
        return False
    if same_origin_only:
        parsed_b = urlparse(base_url)
        return parsed_u.scheme == parsed_b.scheme and host == (parsed_b.hostname or "").lower() and parsed_u.port == parsed_b.port
    return validate_and_normalize_domain(host).is_valid and is_in_scope(host, scope_root)


def is_directory_listing(body: str, status_code: int = 200, content_type: str = "") -> bool:
    """Detect server-generated open directory listing HTML pages."""
    if status_code != 200 or not body:
        return False
    ct = (content_type or "").lower()
    if ct and not any(tok in ct for tok in ("text/html", "application/xhtml", "text/plain")):
        return False
    head = body[:8192].lower()
    if any(phrase in head for phrase in _DIR_LISTING_PHRASES):
        return True
    if "<table" in head and ("last modified" in head or "size</th>" in head) and "<a " in head:
        return True
    if "<pre>" in head and ('href="../"' in head or "href='../'" in head):
        return True
    return False


def parse_directory_listing(listing_url: str, body: str) -> List[Tuple[str, bool]]:
    """Extract child (url, is_dir) entries from an open directory index page."""
    base_dir = listing_url if listing_url.endswith("/") else listing_url + "/"
    base_path = (urlparse(base_dir).path or "/").rstrip("/")
    parsed_base = urlparse(base_dir)
    entries: List[Tuple[str, bool]] = []
    seen: Set[str] = set()

    for match in _ANCHOR_RE.finditer(body):
        raw_href = (match.group(1) or match.group(2) or match.group(3) or "").strip()
        label = re.sub(r"<[^>]+>", "", html_lib.unescape(match.group(4) or "")).strip()
        if not raw_href or raw_href.startswith(("?", "#")) or raw_href in ("/", "./", "../", "..", "."):
            continue
        if raw_href.lower().startswith(_INVALID_SCHEMES):
            continue
        if label.lower() in ("parent directory", "parent directory/", "[to parent directory]", ".."):
            continue
        resolved = _resolve_candidate(base_dir, raw_href)
        if not resolved:
            continue
        rp = urlparse(resolved)
        if (rp.scheme, rp.hostname, rp.port) != (parsed_base.scheme, parsed_base.hostname, parsed_base.port):
            continue
        if base_path and (not rp.path.startswith(base_path + "/") or rp.path.rstrip("/") == base_path):
            continue
        if rp.path.rstrip("/") == base_path and rp.query:
            continue
        if resolved not in seen:
            seen.add(resolved)
            is_dir = raw_href.endswith("/") or label.endswith("/") or rp.path.endswith("/")
            entries.append((resolved, is_dir))
    return entries


def extract_link_references(
    base_url: str,
    body: str,
    *,
    scope_root: str = "",
    same_origin_only: bool = True,
    content_type: str = "",
) -> List[str]:
    """Extract resolved in-scope URLs from HTML, JS, CSS, robots.txt, and XML sitemaps."""
    if not body:
        return []

    eff_root = scope_root or (urlparse(base_url).hostname or "")
    seen: Set[str] = set()
    urls: List[str] = []

    def _add(raw_ref: str) -> None:
        resolved = _resolve_candidate(base_url, raw_ref)
        if not resolved:
            return
        if not _is_eligible_target(resolved, base_url, eff_root, same_origin_only):
            return
        if resolved not in seen:
            seen.add(resolved)
            urls.append(resolved)

    ct_low = (content_type or "").lower()
    path_low = (urlparse(base_url).path or "").lower()

    if path_low.endswith("/robots.txt") or ("text/plain" in ct_low and "disallow:" in body.lower()):
        for m in _ROBOTS_DIRECTIVE_RE.finditer(body):
            val = m.group(1).strip()
            if "*" in val:
                val = val.split("*", 1)[0]
            if val and val != "/":
                _add(val)

    if path_low.endswith(".xml") or "xml" in ct_low or "<urlset" in body[:512].lower() or "<sitemapindex" in body[:512].lower():
        for m in _SITEMAP_LOC_RE.finditer(body):
            _add(m.group(1))

    for m in _HTML_ATTR_RE.finditer(body):
        _add(m.group(1) or m.group(2) or "")

    for m in _SRCSET_RE.finditer(body):
        raw_set = m.group(1) or m.group(2) or ""
        for entry in raw_set.split(","):
            part = entry.strip().split(" ", 1)[0]
            if part:
                _add(part)

    for m in _META_REFRESH_RE.finditer(body):
        _add(m.group(1))

    for m in _CSS_URL_RE.finditer(body):
        _add(m.group(1))

    for m in _JS_CALL_RE.finditer(body):
        _add(m.group(1))
    for m in _JS_KV_RE.finditer(body):
        _add(m.group(1))
    for m in _JS_IMPORT_RE.finditer(body):
        _add(m.group(1))
    for m in _ABS_PATH_LITERAL_RE.finditer(body):
        val = m.group(1)
        # Skip protocol-relative garbage or multi-slash comments unless looks like path
        if val.startswith("//"):
            continue
        _add(val)

    return urls


def should_smart_skip_dir(url: str) -> bool:
    """Avoid recursing into pure static asset directories (images, css, fonts, locale)."""
    segs = [s.lower() for s in (urlparse(url).path or "").strip("/").split("/") if s]
    if not segs:
        return False
    ext = _url_extension(url)
    if ext and ext not in (".html", ".htm", ".php", ".asp", ".aspx"):
        return segs[-1] in SMART_SKIP_DIRS
    return any(s in SMART_SKIP_DIRS for s in segs)


def _default_crawl_fetch(method: str, url: str, timeout: float = 8.0) -> Tuple[Optional[int], Dict[str, str], str]:
    import httpx

    try:
        with httpx.Client(verify=False, timeout=timeout, follow_redirects=False) as client:
            if method.upper() == "HEAD":
                resp = client.head(url)
                return resp.status_code, {k.lower(): v for k, v in resp.headers.items()}, ""
            with client.stream("GET", url) as resp:
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                ctype = hdrs.get("content-type", "").lower()
                if resp.status_code != 200 and resp.status_code not in (301, 302, 303, 307, 308):
                    return resp.status_code, hdrs, ""
                if any(ctype.startswith(p) for p in _BINARY_MIME_PREFIXES):
                    return resp.status_code, hdrs, ""
                chunks: List[bytes] = []
                total = 0
                for chunk in resp.iter_bytes():
                    if not chunk:
                        continue
                    rem = _MAX_CRAWL_BODY_BYTES - total
                    if rem <= 0:
                        break
                    chunks.append(chunk[:rem])
                    total += len(chunk[:rem])
                    if total >= _MAX_CRAWL_BODY_BYTES:
                        break
                text = b"".join(chunks).decode("utf-8", errors="replace")
                return resp.status_code, hdrs, text
    except Exception:
        return None, {}, ""


class LivePageCrawler:
    """
    Queue-based, concurrency-bounded live crawler modeled on PathPlunderer:
    crawls HTML, JS, sitemaps, and open directory listings to discover deeper endpoints
    while avoiding static junk, redirect cycles, 404/SPA clones, and out-of-scope domains.
    """

    def __init__(
        self,
        *,
        base_url: str,
        scope_root: str = "",
        same_origin_only: bool = True,
        max_depth: int = 3,
        max_pages: int = 120,
        max_requests: int = 360,
        threads: int = 8,
        timeout: float = 8.0,
        fetch_fn: Optional[Callable[[str, str, float], Tuple[Optional[int], Dict[str, str], str]]] = None,
    ) -> None:
        self.base_url = base_url if base_url.endswith("/") else base_url + "/"
        self.scope_root = (scope_root or (urlparse(self.base_url).hostname or "")).lower()
        self.same_origin_only = same_origin_only
        self.max_depth = max(1, int(max_depth))
        self.max_pages = max(1, int(max_pages))
        self.max_requests = max(self.max_pages, int(max_requests))
        self.threads = max(1, min(int(threads), 12))
        self.timeout = float(timeout)
        self.fetch_fn = fetch_fn or _default_crawl_fetch

        self._lock = threading.Lock()
        self._work_queue: queue.Queue[CrawlTask] = queue.Queue()
        self._seen_urls: Set[str] = set()
        self._requested_urls: Set[str] = set()
        self._parsed_urls: Set[str] = set()
        self._redirect_edges: Set[Tuple[str, str]] = set()
        self._body_hash_counts: Dict[Tuple[int, str], int] = {}
        self._pages_crawled = 0
        self._requests_issued = 0

        self.discovered_urls: Dict[str, str] = {}  # url -> discovery_source
        self.http_statuses: Dict[str, int] = {}
        self.fetched_js_bodies: Dict[str, Tuple[int, str, str]] = {}
        self.fetched_text_bodies: Dict[str, Tuple[int, str, str]] = {}

    def _record_discovery(self, url: str, source: str) -> None:
        with self._lock:
            self.discovered_urls.setdefault(url, source)

    def _enqueue(self, task: CrawlTask) -> bool:
        norm = _canonical_crawl_url(task.url)
        if not norm:
            return False
        if self.max_depth > 0 and task.depth > self.max_depth:
            return False
        if not _is_eligible_target(norm, self.base_url, self.scope_root, self.same_origin_only):
            return False
        ext = _url_extension(norm)
        if ext in CRAWL_JUNK_EXTS:
            return False

        self._record_discovery(norm, task.discovery_source)

        with self._lock:
            if norm in self._seen_urls:
                return False
            if self._pages_crawled >= self.max_pages or self._requests_issued >= self.max_requests:
                return False
            self._seen_urls.add(norm)

        self._work_queue.put(CrawlTask(url=norm, depth=task.depth, source_page=task.source_page, discovery_source=task.discovery_source, redirect_hops=task.redirect_hops))
        return True

    def _claim_request(self, url: str) -> bool:
        with self._lock:
            if url in self._requested_urls:
                return False
            if self._requests_issued >= self.max_requests:
                return False
            self._requested_urls.add(url)
            self._requests_issued += 1
            return True

    def _handle_sensitive_ext(self, task: CrawlTask) -> None:
        if not self._claim_request(task.url):
            return
        sc, _, _ = self.fetch_fn("HEAD", task.url, self.timeout)
        if sc == 405:
            sc, _, _ = self.fetch_fn("GET", task.url, self.timeout)
        if sc is not None and sc != 404:
            with self._lock:
                self.http_statuses[task.url] = sc

    def _process_task(self, task: CrawlTask) -> None:
        ext = _url_extension(task.url)
        if ext in CRAWL_SENSITIVE_EXTS:
            self._handle_sensitive_ext(task)
            return

        if task.depth > 0 and should_smart_skip_dir(task.url) and ext not in (".js", ".mjs", ".cjs"):
            return

        if not self._claim_request(task.url):
            return

        sc, hdrs, body = self.fetch_fn("GET", task.url, self.timeout)
        if sc is None or sc == 404:
            return

        with self._lock:
            self.http_statuses[task.url] = sc
            self._pages_crawled += 1

        ct = (hdrs.get("content-type", "") or "").lower()

        # Respect access controls: never try to bypass 401/403
        if sc in (401, 403):
            return

        # Follow bounded same-origin / in-scope redirects
        if sc in (301, 302, 303, 307, 308):
            loc = hdrs.get("location", "")
            if loc and task.redirect_hops < _DEFAULT_MAX_REDIRECTS:
                target = _resolve_candidate(task.url, loc)
                if target and (task.url, target) not in self._redirect_edges:
                    with self._lock:
                        self._redirect_edges.add((task.url, target))
                    self._enqueue(
                        CrawlTask(
                            url=target,
                            depth=task.depth,
                            source_page=task.url,
                            discovery_source="live_crawler:redirect",
                            redirect_hops=task.redirect_hops + 1,
                        )
                    )
            return

        if sc >= 400 or not body:
            return

        if any(ct.startswith(p) for p in _BINARY_MIME_PREFIXES):
            return

        # Cache fetched text/JS contents (up to 150 readable payloads <= 512 KiB) so multi-file secret & path scanners reuse them
        if ext in (".js", ".mjs", ".cjs"):
            with self._lock:
                self.fetched_js_bodies[task.url] = (sc, ct, body)
        with self._lock:
            if len(self.fetched_text_bodies) < 150 and len(body) <= 512 * 1024:
                self.fetched_text_bodies[task.url] = (sc, ct, body)

        with self._lock:
            if task.url in self._parsed_urls:
                return
            self._parsed_urls.add(task.url)
            # Collapse identical non-root SPA fallback bodies after 2 occurrences
            body_sig = (sc, hashlib.sha256(body.encode("utf-8", errors="replace")).hexdigest())
            seen_sig_count = self._body_hash_counts.get(body_sig, 0) + 1
            self._body_hash_counts[body_sig] = seen_sig_count
            if task.depth > 0 and seen_sig_count > 2:
                return

        if is_directory_listing(body, status_code=sc, content_type=ct):
            for child_url, is_dir in parse_directory_listing(task.url, body):
                self._record_discovery(child_url, "live_crawler:dir_listing")
                if not is_dir or not should_smart_skip_dir(child_url):
                    self._enqueue(
                        CrawlTask(
                            url=child_url,
                            depth=task.depth + 1,
                            source_page=task.url,
                            discovery_source="live_crawler:dir_listing",
                        )
                    )
            return

        next_depth = task.depth + 1
        src_tag = "live_crawler:js" if ext in (".js", ".mjs", ".cjs") else "live_crawler"
        links = extract_link_references(
            task.url,
            body,
            scope_root=self.scope_root,
            same_origin_only=self.same_origin_only,
            content_type=ct,
        )
        for lnk in links:
            self._enqueue(CrawlTask(url=lnk, depth=next_depth, source_page=task.url, discovery_source=src_tag))

    def crawl(self, seed_urls: Sequence[str] = ()) -> SourceFetchResult:
        seeds = list(seed_urls) or [self.base_url]
        for s in seeds:
            self._enqueue(CrawlTask(url=s, depth=0, source_page=self.base_url, discovery_source="live_crawler"))

        if self._work_queue.empty():
            return SourceFetchResult(source="live_crawler", ok=True, items=[])

        active_lock = threading.Lock()
        active_workers = 0

        def _worker() -> None:
            nonlocal active_workers
            while True:
                try:
                    task = self._work_queue.get(timeout=0.05)
                except queue.Empty:
                    with active_lock:
                        if active_workers == 0 and self._work_queue.empty():
                            return
                    continue
                with active_lock:
                    active_workers += 1
                try:
                    self._process_task(task)
                finally:
                    with active_lock:
                        active_workers -= 1
                    self._work_queue.task_done()

        workers = [threading.Thread(target=_worker, daemon=True) for _ in range(min(self.threads, 12))]
        for t in workers:
            t.start()
        for t in workers:
            t.join()

        all_found = sorted(self.discovered_urls.keys())
        return SourceFetchResult(
            source="live_crawler",
            ok=True,
            items=all_found,
            metadata={
                "pages_crawled": self._pages_crawled,
                "requests_issued": self._requests_issued,
                "http_statuses": dict(self.http_statuses),
                "fetched_js_bodies": dict(self.fetched_js_bodies),
                "fetched_text_bodies": dict(self.fetched_text_bodies),
            },
        )


def crawl_live_host(
    host: str,
    *,
    scope_root: str,
    seed_urls: Sequence[str] = (),
    max_depth: int = 3,
    max_pages: int = 120,
    threads: int = 8,
    timeout: float = 8.0,
    prefer_http: bool = False,
    fetch_fn: Optional[Callable[[str, str, float], Tuple[Optional[int], Dict[str, str], str]]] = None,
    logger: Optional[DiagnosticLogger] = None,
) -> SourceFetchResult:
    """Run live PathPlunderer-style crawling across a live reachable host."""
    scheme = "http://" if prefer_http else "https://"
    base = host if host.startswith(("http://", "https://")) else f"{scheme}{host}/"
    crawler = LivePageCrawler(
        base_url=base,
        scope_root=scope_root,
        same_origin_only=True,
        max_depth=max_depth,
        max_pages=max_pages,
        max_requests=max_pages * 3,
        threads=threads,
        timeout=timeout,
        fetch_fn=fetch_fn,
    )
    res = crawler.crawl(seed_urls=seed_urls)
    # Fallback to plain http:// if default https:// homepage could not connect
    if not host.startswith(("http://", "https://")) and not prefer_http and not res.metadata.get("http_statuses"):
        alt_crawler = LivePageCrawler(
            base_url=f"http://{host}/",
            scope_root=scope_root,
            same_origin_only=True,
            max_depth=max_depth,
            max_pages=max_pages,
            max_requests=max_pages * 3,
            threads=threads,
            timeout=timeout,
            fetch_fn=fetch_fn,
        )
        res = alt_crawler.crawl(seed_urls=seed_urls)

    if res.items and logger:
        logger.detail(
            f"    [LiveCrawler] {host}: crawled {res.metadata.get('pages_crawled', 0)} page(s), found {len(res.items)} URL(s)",
            COLORS.Fore.CYAN,
        )
    return res
