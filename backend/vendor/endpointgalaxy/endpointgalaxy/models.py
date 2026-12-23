"""Structured domain validation, DNS classification, and reporting data models."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set


class ValidationCategory:
    VALID_RESOLVED = "valid_resolved"
    VALID_UNRESOLVED = "valid_unresolved"
    POTENTIAL_WILDCARD = "potential_wildcard"
    REJECTED = "rejected"


class DnsStatus:
    RESOLVED = "RESOLVED"
    NXDOMAIN = "NXDOMAIN"
    NO_DATA = "NO_DATA"
    DNS_ERROR = "DNS_ERROR"
    NOT_CHECKED = "NOT_CHECKED"


class ScopeType:
    TARGET_ROOT = "target_root"
    TARGET_SUBDOMAIN = "target_subdomain"
    COMPANY_ASSET = "company_asset"
    OUT_OF_SCOPE = "out_of_scope"


@dataclass
class ValidationOutcome:
    """Result of syntax validation and normalization for a candidate domain string."""

    raw: str
    normalized: str
    is_valid: bool
    reason: str = ""
    had_wildcard_prefix: bool = False
    is_idn: bool = False


@dataclass
class DnsCheckResult:
    """Result of multi-resolver DNS verification for a single hostname."""

    domain: str
    status: str  # DnsStatus
    ips: List[str] = field(default_factory=list)
    ipv6: List[str] = field(default_factory=list)
    cnames: List[str] = field(default_factory=list)
    resolver_used: str = ""
    error: str = ""


@dataclass
class DomainRecord:
    """Rich metadata record for any discovered or rejected domain candidate."""

    domain: str
    raw_inputs: Set[str] = field(default_factory=set)
    sources: Set[str] = field(default_factory=set)
    scope: str = ScopeType.TARGET_SUBDOMAIN
    validation_status: str = "valid"
    category: str = ValidationCategory.VALID_UNRESOLVED
    rejection_reason: str = ""
    dns_status: str = DnsStatus.NOT_CHECKED
    resolved_ips: List[str] = field(default_factory=list)
    cname_targets: List[str] = field(default_factory=list)
    is_wildcard: bool = False
    wildcard_reason: str = ""
    first_seen: str = ""
    http_status: Optional[int] = None
    confidence: str = "low"

    def compute_confidence(self) -> str:
        """Classify confidence transparently from validation, DNS, wildcard, and sources."""
        if self.validation_status != "valid" or self.category == ValidationCategory.REJECTED:
            self.confidence = "rejected"
            return self.confidence
        src_count = len(self.sources)
        if self.dns_status == DnsStatus.RESOLVED and not self.is_wildcard:
            self.confidence = "high" if (src_count >= 2 or self.http_status is not None) else "medium"
        elif self.is_wildcard:
            self.confidence = "low" if src_count == 1 else "medium"
        elif self.dns_status == DnsStatus.NO_DATA:
            self.confidence = "medium" if src_count >= 2 else "low"
        else:
            self.confidence = "medium" if src_count >= 2 else "low"
        return self.confidence

    def to_dict(self) -> Dict[str, Any]:
        self.compute_confidence()
        return {
            "domain": self.domain,
            "sources": sorted(self.sources),
            "raw_inputs": sorted(self.raw_inputs),
            "scope": self.scope,
            "validation_status": self.validation_status,
            "category": self.category,
            "rejection_reason": self.rejection_reason,
            "dns_status": self.dns_status,
            "resolved_ips": list(self.resolved_ips),
            "cname_targets": list(self.cname_targets),
            "is_wildcard": self.is_wildcard,
            "wildcard_reason": self.wildcard_reason,
            "first_seen": self.first_seen,
            "http_status": self.http_status,
            "confidence": self.confidence,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DomainRecord":
        return cls(
            domain=data["domain"],
            raw_inputs=set(data.get("raw_inputs") or []),
            sources=set(data.get("sources") or []),
            scope=data.get("scope", ScopeType.TARGET_SUBDOMAIN),
            validation_status=data.get("validation_status", "valid"),
            category=data.get("category", ValidationCategory.VALID_UNRESOLVED),
            rejection_reason=data.get("rejection_reason", ""),
            dns_status=data.get("dns_status", DnsStatus.NOT_CHECKED),
            resolved_ips=list(data.get("resolved_ips") or []),
            cname_targets=list(data.get("cname_targets") or []),
            is_wildcard=bool(data.get("is_wildcard", False)),
            wildcard_reason=data.get("wildcard_reason", ""),
            first_seen=data.get("first_seen", ""),
            http_status=data.get("http_status"),
            confidence=data.get("confidence", "low"),
        )


@dataclass
class RejectedCandidate:
    """Represents a raw candidate string rejected during validation or scope checks."""

    raw: str
    source: str
    reason: str
    normalized_candidate: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "raw": self.raw,
            "source": self.source,
            "reason": self.reason,
            "normalized_candidate": self.normalized_candidate,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RejectedCandidate":
        return cls(
            raw=data["raw"],
            source=data["source"],
            reason=data["reason"],
            normalized_candidate=data.get("normalized_candidate", ""),
        )


@dataclass
class SourceFetchResult:
    """Normalized execution result from an endpoint or archive discovery source."""

    source: str
    ok: bool
    items: List[str] = field(default_factory=list)
    error: str = ""
    status_code: Optional[int] = None
    timed_out: bool = False
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class EndpointRecord:
    """Rich metadata record for an aggregated endpoint URL."""

    url: str
    host: str
    path: str = "/"
    query_params: List[str] = field(default_factory=list)
    sources: Set[str] = field(default_factory=set)
    scope_class: str = "in_scope"  # "in_scope", "company_candidate", "out_of_scope"
    is_js: bool = False
    first_seen: str = ""
    http_status: Optional[int] = None
    probe_status: str = "not_tested"  # "tested", "not_tested", "timeout", "tls_error", "connection_error"
    probe_error: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "url": self.url,
            "host": self.host,
            "path": self.path,
            "query_params": list(self.query_params),
            "sources": sorted(self.sources),
            "scope_class": self.scope_class,
            "is_js": self.is_js,
            "first_seen": self.first_seen,
            "http_status": self.http_status,
            "probe_status": self.probe_status,
            "probe_error": self.probe_error,
        }


@dataclass
class SensitiveFinding:
    """Context-aware sensitive URL classification with transparent scoring."""

    url: str
    category: str
    score: int
    confidence: str  # "informational", "low", "medium", "high"
    reason: str
    matched_indicators: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)
    http_status: Optional[int] = None
    note: str = "Contextual indicator for review; not automatic confirmation of a vulnerability."

    def to_dict(self) -> Dict[str, Any]:
        return {
            "url": self.url,
            "category": self.category,
            "score": self.score,
            "confidence": self.confidence,
            "reason": self.reason,
            "matched_indicators": list(self.matched_indicators),
            "sources": list(self.sources),
            "http_status": self.http_status,
            "note": self.note,
        }


@dataclass
class TakeoverFinding:
    """Non-destructive subdomain takeover candidate classification."""

    subdomain: str
    parent_domain: str
    dns_records: Dict[str, Any]
    cname_target: str = ""
    provider: str = ""
    http_status: Optional[int] = None
    http_evidence: str = ""
    detection_source: str = "dns+http"
    confidence: str = "potential"  # "potential", "low", "medium", "high", "manually_verified"
    reason: str = ""
    remediation: str = "Remove stale DNS records or reclaim/verify ownership of the referenced external resource."

    def to_dict(self) -> Dict[str, Any]:
        return {
            "subdomain": self.subdomain,
            "parent_domain": self.parent_domain,
            "dns_records": dict(self.dns_records),
            "cname_target": self.cname_target,
            "provider": self.provider,
            "http_status": self.http_status,
            "http_evidence": self.http_evidence,
            "detection_source": self.detection_source,
            "confidence": self.confidence,
            "reason": self.reason,
            "remediation": self.remediation,
        }


@dataclass
class ToolHealthResult:
    """Health & compatibility status for an external binary or integrated archive API."""

    name: str
    installed: str  # "Yes", "No", "API available", "API unavailable"
    version: str = "N/A"
    latest_version: str = "N/A"
    status: str = "Missing"
    executable_path: str = ""
    cli_compatible: Optional[bool] = None
    detail: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "installed": self.installed,
            "version": self.version,
            "latest_version": self.latest_version,
            "status": self.status,
            "executable_path": self.executable_path,
            "cli_compatible": self.cli_compatible,
            "detail": self.detail,
        }


@dataclass
class ApiPreflightResult:
    """Safe authentication & availability status for a configured API integration."""

    key_name: str
    service: str
    env_var: str
    masked_key: str
    status: str
    detail: str = ""
    enabled_for_scan: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "key_name": self.key_name,
            "service": self.service,
            "env_var": self.env_var,
            "masked_key": self.masked_key,
            "status": self.status,
            "detail": self.detail,
            "enabled_for_scan": self.enabled_for_scan,
        }


@dataclass
class JsSecretFinding:
    """Credential or key indicator discovered inside an in-scope file (strictly masked)."""

    url: str
    secret_type: str
    severity: str  # "critical", "high", "medium", "low"
    confidence: str  # "high", "medium", "low"
    masked_value: str
    line_number: int = 1
    context_snippet: str = ""
    entropy: float = 0.0
    http_status: Optional[int] = None
    sources: List[str] = field(default_factory=list)
    file_type: str = "js"
    note: str = "Value masked for safety; verify authorization and rotate/revoke exposed credentials."

    def to_dict(self) -> Dict[str, Any]:
        return {
            "url": self.url,
            "secret_type": self.secret_type,
            "severity": self.severity,
            "confidence": self.confidence,
            "masked_value": self.masked_value,
            "line_number": self.line_number,
            "context_snippet": self.context_snippet,
            "entropy": self.entropy,
            "http_status": self.http_status,
            "sources": list(self.sources),
            "file_type": self.file_type,
            "note": self.note,
        }


@dataclass
class ExtractedFilePathFinding:
    """Internal OS path, source-map file, config reference, or route leaked inside a fetched file."""

    file_path: str
    category: str  # "os_path", "source_map", "config_or_data_file", "sensitive_or_backup_file", "internal_route"
    source_url: str
    file_type: str = "txt"
    line_number: int = 1
    context_snippet: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "file_path": self.file_path,
            "category": self.category,
            "source_url": self.source_url,
            "file_type": self.file_type,
            "line_number": self.line_number,
            "context_snippet": self.context_snippet,
        }

