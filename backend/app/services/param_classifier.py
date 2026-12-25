"""
Pure-Python endpoint parameter extraction and defensive review-hint classifier.
Tags discovered URL/form/Arjun parameters by manual review category (SQLi, XSS, SSRF/Redirect,
Path/LFI, IDOR/AuthZ, Command Injection review) without generating exploit payloads.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List
from urllib.parse import parse_qsl, urlparse

CATEGORY_LABELS: Dict[str, str] = {
    "sqli": "SQLi Review",
    "xss": "XSS Review",
    "ssrf_redirect": "SSRF / Redirect Review",
    "path_lfi": "Path / LFI Review",
    "idor_authz": "IDOR / AuthZ Review",
    "cmd_review": "Command Exec Review",
}

_CATEGORY_TOKENS: Dict[str, set[str]] = {
    "sqli": {
        "id", "uid", "userid", "pid", "itemid", "cat", "category", "order", "orderby", "sort",
        "sortby", "filter", "where", "select", "table", "column", "col", "group", "groupby",
        "having", "limit", "offset", "sku", "product", "productid", "report", "reportid",
        "record", "row", "key", "query", "search", "dir",
    },
    "xss": {
        "q", "query", "search", "keyword", "keywords", "term", "msg", "message", "comment",
        "comments", "text", "body", "content", "name", "title", "label", "desc", "description",
        "html", "input", "value", "error", "err", "note", "notes", "bio", "username", "user",
        "ref", "referer", "callback", "jsonp", "preview", "subject", "reply", "tag", "email",
    },
    "ssrf_redirect": {
        "url", "uri", "redirect", "redirecturl", "redirecturi", "next", "return", "returnurl",
        "returnuri", "dest", "destination", "goto", "target", "out", "continue", "link",
        "webhook", "fetch", "proxy", "imageurl", "imgurl", "feed", "endpoint", "callbackurl",
        "site", "domain", "host", "origin", "rurl",
    },
    "path_lfi": {
        "file", "filename", "path", "filepath", "dir", "folder", "doc", "document", "template",
        "tpl", "view", "page", "include", "inc", "load", "download", "export", "read", "lang",
        "language", "locale", "theme", "resource", "src", "source", "attachment", "pdf",
    },
    "idor_authz": {
        "user", "userid", "account", "accountid", "org", "orgid", "tenant", "tenantid",
        "team", "teamid", "member", "memberid", "role", "admin", "owner", "profile", "profileid",
        "invoice", "invoiceid", "orderid", "ticket", "ticketid", "projectid", "docid", "fileid",
        "customer", "customerid", "companyid", "group_id", "groupid",
    },
    "cmd_review": {
        "cmd", "command", "exec", "execute", "run", "shell", "ping", "ip", "host", "arg",
        "args", "cli", "script", "code", "eval", "daemon", "bin", "binary",
    },
}


def _normalize_param_name(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (name or "").lower())


def extract_url_params(url: str) -> List[str]:
    """Extract unique query parameter names from a URL string."""
    if not url or "?" not in url:
        return []
    try:
        parsed = urlparse(url)
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        return sorted({k.strip() for k, _v in pairs if k.strip()})
    except Exception:
        return []


def classify_parameters(params: Iterable[str]) -> Dict[str, Any]:
    """
    Heuristically classify parameter names into manual security review categories.
    Returns suspected category keys and per-parameter category hints.
    """
    clean_params = sorted({str(p).strip() for p in params if str(p).strip()})
    param_hints: Dict[str, List[str]] = {}
    all_cats: set[str] = set()

    for p in clean_params:
        norm = _normalize_param_name(p)
        if not norm:
            continue
        matched: List[str] = []
        tokens = [t for t in re.split(r"[^a-z0-9]+", p.lower()) if t]
        for cat, vocab in _CATEGORY_TOKENS.items():
            if norm in vocab or any(t in vocab for t in tokens):
                matched.append(cat)
            elif cat == "sqli" and (norm.endswith("id") or norm.endswith("num")):
                matched.append(cat)
            elif cat == "ssrf_redirect" and ("url" in norm or "redirect" in norm):
                matched.append(cat)
            elif cat == "path_lfi" and ("file" in norm or "path" in norm):
                matched.append(cat)
            elif cat == "idor_authz" and (norm.endswith("id") and any(t in norm for t in ("user", "acct", "account", "org", "tenant", "order", "invoice", "doc", "file", "project"))):
                matched.append(cat)
        if matched:
            uniq = sorted(set(matched))
            param_hints[p] = uniq
            all_cats.update(uniq)

    return {
        "parameters": clean_params,
        "suspected_categories": sorted(all_cats),
        "param_hints": param_hints,
    }
