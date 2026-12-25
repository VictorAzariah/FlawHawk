"""Pydantic schemas for FlawHawk API, scan profiles, checklists, AI, and evidence."""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field


SeverityLevel = Literal["critical", "high", "medium", "low", "informational"]
RiskLevel = Literal["low", "medium", "high"]
FindingStatus = Literal[
    "new",
    "open",
    "confirmed",
    "needs_verification",
    "false_positive",
    "accepted_risk",
    "remediated",
]
TaskStatus = Literal[
    "queued",
    "validating",
    "running",
    "paused",
    "completed",
    "failed",
    "cancelled",
    "waiting_for_approval",
]
VerificationStatus = Literal["verified", "unverified", "excluded"]


class ScopePolicy(BaseModel):
    authorized_ips: List[str] = Field(default_factory=list)
    authorized_cidrs: List[str] = Field(default_factory=list)
    authorized_domains: List[str] = Field(default_factory=list)
    excluded_ips: List[str] = Field(default_factory=list)
    excluded_domains: List[str] = Field(default_factory=list)
    permitted_categories: List[str] = Field(
        default_factory=lambda: [
            "port_scan",
            "service_enum",
            "web_assessment",
            "directory_discovery",
            "subdomain_passive",
            "cloud_passive",
            "container_scan",
            "auth_posture",
            "network_audit",
            "dns_tls_audit",
        ]
    )
    testing_window_enabled: bool = False
    testing_window_start: str = "00:00"
    testing_window_end: str = "23:59"
    rate_limit_rps: float = Field(default=2.0, ge=0.1, le=50.0)
    max_concurrent_targets: int = Field(default=1, ge=1, le=10)
    authorization_notes: str = ""
    contact_info: str = ""


class ProjectCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    description: str = ""
    notes: str = ""
    scope: ScopePolicy = Field(default_factory=ScopePolicy)


class ProjectUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    description: Optional[str] = None
    notes: Optional[str] = None


class IPValidationRequest(BaseModel):
    project_id: Optional[str] = None
    raw_input: str


class PortListValidationRequest(BaseModel):
    project_id: Optional[str] = None
    raw_input: str


class URLValidationRequest(BaseModel):
    project_id: Optional[str] = None
    raw_input: str


class Mode1ScanRequest(BaseModel):
    project_id: str
    raw_ips: str
    confirm_ignore_invalid: bool = False
    nmap_profile: Literal["default_ports", "all_ports"] = "default_ports"
    rate_pps: float = Field(default=10.0, ge=0.5, le=100.0)
    acknowledge_elevated_rate: bool = False
    run_udp: bool = True
    udp_ports: List[int] = Field(default_factory=lambda: [53, 67, 68, 69, 123, 137, 138, 161, 162, 500, 1900, 5353])
    run_service_enum: bool = True
    run_network_audit: bool = True
    run_web_discovery: bool = True
    run_dir_discovery: bool = True
    run_nuclei: bool = True
    run_katana: bool = True
    run_wapiti: bool = False
    risk_level: RiskLevel = "medium"
    approve_high_risk_intrusive: bool = False
    custom_wordlist: Optional[str] = None
    custom_nmap_flags: List[str] = Field(default_factory=list)
    specific_cve: str = ""
    custom_tool_args: Dict[str, str] = Field(default_factory=dict)


class Mode2ScanRequest(BaseModel):
    project_id: str
    raw_records: str
    confirm_ignore_invalid: bool = False
    run_service_enum: bool = True
    run_network_audit: bool = True
    run_web_discovery: bool = True
    run_dir_discovery: bool = True
    run_nuclei: bool = True
    run_katana: bool = True
    run_wapiti: bool = False
    repeat_full_port_scan: bool = False
    risk_level: RiskLevel = "medium"
    approve_high_risk_intrusive: bool = False
    custom_wordlist: Optional[str] = None
    specific_cve: str = ""
    custom_tool_args: Dict[str, str] = Field(default_factory=dict)


class Mode3ScanRequest(BaseModel):
    project_id: str
    raw_urls: str
    confirm_ignore_invalid: bool = False
    run_dir_discovery: bool = True
    run_nuclei: bool = True
    run_katana: bool = True
    run_wapiti: bool = False
    run_whatweb: bool = False
    run_nikto: bool = False
    run_offat_spec: bool = True
    run_auth_posture: bool = True
    run_dns_tls_audit: bool = True
    run_zap_baseline: bool = False
    run_js_analysis: bool = True
    run_param_mining: bool = False
    run_passive_archive: bool = True
    run_sqli_check: bool = False
    sqli_engine: Literal["auto", "sqlmap", "ghauri"] = "auto"
    risk_level: RiskLevel = "medium"
    approve_high_risk_intrusive: bool = False
    burp_proxy_url: str = ""
    dir_tool_preference: Literal["auto", "builtin", "pathplunderer", "gobuster", "feroxbuster"] = "auto"
    custom_wordlist: Optional[str] = None
    custom_tool_args: Dict[str, str] = Field(default_factory=dict)


class ApiAssessmentRequest(BaseModel):
    project_id: str
    target_url: str
    spec_text: str = ""
    spec_format: Literal["auto", "openapi", "postman", "wsdl"] = "auto"
    auth_header: str = ""
    secondary_auth_header: str = ""
    run_kiterunner: bool = True
    run_js_discovery: bool = True
    run_nuclei: bool = True
    run_schemathesis: bool = True
    run_pynt: bool = True
    run_sqli_check: bool = False
    sqli_engine: Literal["auto", "sqlmap", "ghauri"] = "auto"
    risk_level: RiskLevel = "medium"
    approve_high_risk_intrusive: bool = False
    custom_wordlist: Optional[str] = None
    custom_tool_args: Dict[str, str] = Field(default_factory=dict)


class BloodHoundCollectionRequest(BaseModel):
    project_id: str
    domain: str
    nameserver: str = ""
    username: str = ""
    password: str = ""
    collection_methods: str = "DCOnly"
    explicit_authorization: bool = False


class ScheduleCreateRequest(BaseModel):
    project_id: str
    name: str = Field(min_length=2, max_length=120)
    module: Literal["mode1_ip", "mode3_web", "network_audit", "api_assessment", "redteam", "cloud"] = "mode3_web"
    interval_minutes: int = Field(default=1440, ge=15, le=43200)
    risk_level: RiskLevel = "medium"
    config: Dict[str, Any] = Field(default_factory=dict)


class OffatScanRequest(BaseModel):
    project_id: str
    target_url: str
    spec_url: str = ""
    openapi_spec_json: str = ""
    source_dir: str = ""
    explicit_live_approval: bool = False
    rate_limit_rps: float = Field(default=2.0, ge=0.5, le=10.0)
    custom_tool_args: Dict[str, str] = Field(default_factory=dict)


class WapitiScanRequest(BaseModel):
    project_id: str
    target_url: str
    modules: List[str] = Field(default_factory=lambda: ["http_headers", "cookieflags", "csp", "htaccess", "backup"])
    approve_intrusive_modules: bool = False
    scope: Literal["url", "page", "folder", "subdomain", "domain"] = "folder"
    custom_tool_args: Dict[str, str] = Field(default_factory=dict)


class KatanaCrawlRequest(BaseModel):
    project_id: str
    target_url: str
    depth: int = Field(default=2, ge=1, le=4)
    rate_limit_rps: float = Field(default=2.0, ge=0.5, le=15.0)
    custom_tool_args: Dict[str, str] = Field(default_factory=dict)


class PortWebVerifyRequest(BaseModel):
    is_web: bool = True
    scheme: Literal["http", "https"] = "http"
    run_web_pipeline: bool = True


class BurpConfigUpdate(BaseModel):
    enabled: bool = False
    proxy_host: str = "127.0.0.1"
    proxy_port: int = Field(default=8080, ge=1, le=65535)
    rest_api_url: str = "http://127.0.0.1:1337"
    api_key: Optional[str] = None
    clear_api_key: bool = False
    install_path: str = ""
    ca_cert_path: str = ""
    route_web_scans: bool = True
    route_crawlers: bool = True
    verify_proxy_tls: bool = True


class BurpForwardRequest(BaseModel):
    project_id: str
    url: str
    method: str = "GET"
    headers: Dict[str, str] = Field(default_factory=dict)
    body: str = ""


class BurpSyncRequest(BaseModel):
    project_id: str
    scan_task_id: str = "1"


class NetworkAuditRequest(BaseModel):
    project_id: str
    targets: List[str]
    ports: List[int] = Field(default_factory=lambda: [21, 22, 25, 53, 80, 111, 139, 161, 389, 443, 445, 636, 2049, 8080, 8443])
    explicit_snmp_communities: List[str] = Field(default_factory=list)
    checks: List[str] = Field(default_factory=lambda: ["ssh", "smb", "netbios", "ldap", "kerberos", "snmp", "ftp", "ftps", "nfs", "rpc", "rdp", "winrm", "telnet", "vnc", "databases", "oracle", "messaging", "infra_apis", "tls", "dns", "tftp", "vpn", "http_methods"])
    risk_level: RiskLevel = "medium"
    approve_high_risk_intrusive: bool = False
    specific_cve: str = ""
    custom_tool_args: Dict[str, str] = Field(default_factory=dict)


class ImportScanPreviewRequest(BaseModel):
    project_id: str
    raw_content: str
    format: Literal["auto", "nmap_on", "nmap_xml", "nmap_gnmap", "nessus_csv", "nessus_xml"] = "auto"


class ImportScanLaunchRequest(BaseModel):
    project_id: str
    raw_content: str
    format: Literal["auto", "nmap_on", "nmap_xml", "nmap_gnmap", "nessus_csv", "nessus_xml"] = "auto"
    confirm_ignore_out_of_scope: bool = False
    run_service_enum: bool = False
    run_network_audit: bool = True
    run_web_discovery: bool = True
    run_dir_discovery: bool = True
    run_nuclei: bool = True
    run_katana: bool = True
    run_wapiti: bool = False
    risk_level: RiskLevel = "medium"
    approve_high_risk_intrusive: bool = False
    specific_cve: str = ""
    custom_wordlist: Optional[str] = None
    custom_tool_args: Dict[str, str] = Field(default_factory=dict)


class GCloudConfigUpdate(BaseModel):
    enabled: bool = False
    bucket_uri: str = ""
    prefix: str = "flawhawk-results"
    gcp_project: str = ""


class GCloudExportRequest(BaseModel):
    project_id: str
    format: Literal["html", "docx", "pdf", "json"] = "html"
    bucket_uri: str = ""
    run_id: Optional[str] = None
    module: Optional[str] = None


class BruteForceModuleRequest(BaseModel):
    project_id: str
    target_url: str
    operation: Literal["directory_discovery", "subdomain_wordlist", "xmlrpc_posture", "auth_posture"] = "directory_discovery"
    tool_preference: Literal["auto", "pathplunderer", "gobuster", "feroxbuster", "builtin"] = "auto"
    wordlist_name: str = "common.txt"
    custom_wordlist: Optional[str] = None
    rate_limit_rps: float = Field(default=2.0, ge=0.2, le=20.0)
    concurrency: int = Field(default=2, ge=1, le=8)
    explicit_approval: bool = False
    custom_tool_args: Dict[str, str] = Field(default_factory=dict)


class SubdomainScanRequest(BaseModel):
    project_id: str
    domain: str
    use_passive_ct: bool = True
    use_dns_records: bool = True
    use_endpoint_galaxy: bool = True
    active_wordlist_scan: bool = False
    approval_confirmed: bool = False
    custom_wordlist: Optional[str] = None
    run_dir_discovery: bool = False
    custom_tool_args: Dict[str, str] = Field(default_factory=dict)


class CloudScanRequest(BaseModel):
    project_id: str
    domains: List[str] = Field(default_factory=list)
    scoped_storage_urls: List[str] = Field(default_factory=list)
    local_trivy_targets: List[str] = Field(default_factory=list)
    trivy_target_type: Literal["fs", "image", "config"] = "fs"
    run_prowler: bool = False
    prowler_provider: Literal["iac", "aws", "azure", "gcp", "kubernetes"] = "iac"
    prowler_target: str = ""
    prowler_services: List[str] = Field(default_factory=list)
    prowler_compliance: str = ""
    prowler_aws_profile: str = ""
    prowler_gcp_project: str = ""
    approve_live_cloud_prowler: bool = False
    notify_email: str = ""
    risk_level: RiskLevel = "medium"
    approve_high_risk_intrusive: bool = False
    custom_tool_args: Dict[str, str] = Field(default_factory=dict)


class RedTeamReconRequest(BaseModel):
    project_id: str
    primary_domain: str
    company_name: str = ""
    additional_domains: List[str] = Field(default_factory=list)
    company_ip_ranges: List[str] = Field(default_factory=list)
    cloud_scope_notes: str = ""
    use_endpoint_galaxy: bool = True
    use_breach_metadata_check: bool = False
    approve_active_recon: bool = False
    nmap_profile: Literal["default_ports", "all_ports"] = "default_ports"
    rate_pps: float = Field(default=10.0, ge=0.5, le=100.0)
    run_service_enum: bool = True
    run_network_audit: bool = False
    run_web_discovery: bool = True
    run_web_assessment: bool = False
    run_dir_discovery: bool = False
    run_nuclei: bool = True
    run_katana: bool = False
    run_wapiti: bool = False
    custom_wordlist: Optional[str] = None
    risk_level: RiskLevel = "medium"
    approve_high_risk_intrusive: bool = False
    custom_tool_args: Dict[str, str] = Field(default_factory=dict)


class AuthPostureRequest(BaseModel):
    project_id: str
    target_urls: List[str]
    check_xmlrpc_config: bool = True
    explicit_approval: bool = False


class ParamMiningRequest(BaseModel):
    project_id: str
    raw_urls: str
    use_arjun: bool = True
    rate_limit_rps: float = Field(default=3.0, ge=0.5, le=10.0)
    custom_tool_args: Dict[str, str] = Field(default_factory=dict)


class SurfaceIpInventoryRequest(BaseModel):
    project_id: str
    query: str
    providers: List[str] = Field(default_factory=lambda: ["urlscan", "crtsh", "hackertarget", "certspotter"])
    scope_domains: List[str] = Field(default_factory=list)
    scope_cidrs: List[str] = Field(default_factory=list)
    max_results: int = Field(default=100, ge=10, le=500)
    explicit_authorization: bool = False
    shodan_api_key: str = ""
    fofa_key: str = ""
    fofa_email: str = ""
    censys_api_token: str = ""
    censys_api_id: str = ""
    censys_api_secret: str = ""
    zoomeye_api_key: str = ""


class FindingUpdate(BaseModel):
    verification_status: Optional[FindingStatus] = None
    assigned_to: Optional[str] = None
    notes: Optional[str] = None
    severity: Optional[SeverityLevel] = None


class AssetApprovalRequest(BaseModel):
    asset_ids: List[str]
    action: Literal["approve", "exclude"]
    add_to_scope: bool = True


class ScanProfileCreate(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    description: str = ""
    profile_type: str = "custom"
    config: Dict[str, Any] = Field(default_factory=dict)


class CustomCommandPreviewRequest(BaseModel):
    tool: Literal[
        "nmap", "nuclei", "pathplunderer", "endpointgalaxy", "endpoint_galaxy", "trivy", "prowler",
        "gobuster", "feroxbuster", "httpx", "zap", "katana", "wapiti",
        "offat", "ssh_audit", "sslscan", "subfinder", "dnsx", "whatweb",
        "sqlmap", "ghauri", "kiterunner", "arjun", "schemathesis", "pynt",
        "nikto", "testssl", "gcloud", "bloodhound_python",
        "amass", "smbclient", "rpcclient", "ldapsearch", "snmpwalk",
        "showmount", "rpcinfo", "netexec", "enum4linux_ng", "cloud_enum", "lazys3", "wpscan",
    ]
    project_id: Optional[str] = None
    target: str
    preset: Literal["light", "normal", "aggressive", "wayback", "cve_lookup", "full_ports", "iac", "custom"] = "normal"
    custom_args: str = ""
    options: Dict[str, Any] = Field(default_factory=dict)


class AIConfigUpdate(BaseModel):
    master_ai_disabled: bool = False
    local_ai_only: bool = True
    provider: Literal["none", "openrouter", "ollama", "builtin_qwen"] = "none"
    openrouter_api_key: Optional[str] = None
    openrouter_model: str = "openai/gpt-4o-mini"
    openrouter_custom_model: str = ""
    openrouter_disclosure_accepted: bool = False
    ollama_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "llama3.1"
    builtin_qwen_model: str = "qwen3.5:2b"
    builtin_qwen_endpoint: str = "http://127.0.0.1:11434"


class AIAnalyzeRequest(BaseModel):
    task_type: Literal[
        "explain_finding",
        "summarize_nmap",
        "correlate_project",
        "remediation_plan",
        "dedup_review",
        "executive_summary",
        "explain_error",
        "owasp_cwe_map",
        "analyze_http",
        "analyze_js",
        "suggest_next_steps",
        "false_positive_check",
        "chat",
    ]
    project_id: Optional[str] = None
    finding_id: Optional[str] = None
    task_id: Optional[str] = None
    raw_text: Optional[str] = None
    question: Optional[str] = None
    session_id: Optional[str] = None
    confirm_external_transmission: bool = False


class AIChatSessionCreate(BaseModel):
    title: str = Field(default="New Chat", max_length=120)
    project_id: Optional[str] = ""
    task_type: str = "chat"


class GlobalSettingsUpdate(BaseModel):
    global_rate_limit_rps: float = Field(default=5.0, ge=0.2, le=50.0)
    max_concurrent_tasks: int = Field(default=2, ge=1, le=10)
    max_ram_percent_threshold: float = Field(default=94.0, ge=50.0, le=98.0)
    request_timeout_sec: float = Field(default=10.0, ge=2.0, le=120.0)
    max_retries: int = Field(default=2, ge=0, le=5)
    default_scan_profile: Literal["conservative", "balanced", "lightweight"] = "conservative"
    custom_wordlist_path: str = ""
    burp_proxy_url: str = ""
    tool_paths: Dict[str, str] = Field(default_factory=dict)
    report_organization: str = "FlawHawk Security Team"
    github_repo: str = "VictorAzariah/FlawHawk"


class EmailConfigUpdate(BaseModel):
    enabled: bool = False
    smtp_host: str = ""
    smtp_port: int = Field(default=587, ge=1, le=65535)
    security_mode: Literal["starttls", "ssl", "none"] = "starttls"
    smtp_username: str = ""
    smtp_password: Optional[str] = None
    from_address: str = ""
    default_recipient: str = ""
    auto_send_on_scan_complete: bool = False
    default_format: Literal["html", "docx", "pdf", "json"] = "html"


class EmailSendRequest(BaseModel):
    project_id: str
    recipients: str = ""
    format: Literal["html", "docx", "pdf", "json"] = "html"
    run_id: Optional[str] = None
    module: Optional[str] = None
    subject: str = ""
    note: str = ""
