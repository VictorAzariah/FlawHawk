export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'informational'
export type RiskLevel = 'low' | 'medium' | 'high'
export type FindingStatus =
  | 'new'
  | 'open'
  | 'confirmed'
  | 'needs_verification'
  | 'false_positive'
  | 'accepted_risk'
  | 'remediated'
export type TaskStatus =
  | 'queued'
  | 'validating'
  | 'running'
  | 'paused'
  | 'completed'
  | 'failed'
  | 'cancelled'
  | 'waiting_for_approval'

export interface ScopePolicy {
  authorized_ips: string[]
  authorized_cidrs: string[]
  authorized_domains: string[]
  excluded_ips: string[]
  excluded_domains: string[]
  permitted_categories: string[]
  testing_window_enabled: boolean
  testing_window_start: string
  testing_window_end: string
  rate_limit_rps: number
  max_concurrent_targets: number
  authorization_notes: string
  contact_info: string
}

export interface Project {
  id: string
  name: string
  description: string
  notes: string
  created_at: string
  updated_at: string
  assets_count?: number
  findings_count?: number
  unverified_count?: number
  scope?: ScopePolicy
  runs?: AssessmentRun[]
  activity?: Array<{ id: number; event_type: string; detail: string; created_at: string }>
}

export interface AssessmentRun {
  id: string
  project_id: string
  project_name?: string
  mode: string
  summary: string
  status: string
  targets_count: number
  findings_count: number
  started_at: string
  finished_at?: string | null
}

export interface Asset {
  id: string
  project_id: string
  asset_type: 'ip' | 'domain' | 'subdomain' | 'service' | 'cloud_resource' | 'web_app'
  value: string
  ip_address: string
  domain: string
  port?: number | null
  protocol: string
  service_name: string
  service_version: string
  url: string
  verification_status: 'verified' | 'unverified' | 'excluded'
  discovery_source: string
  metadata: Record<string, unknown>
  created_at: string
}

export interface Finding {
  id: string
  project_id: string
  asset: string
  ip_address: string
  domain: string
  port?: number | null
  service: string
  title: string
  description: string
  technical_impact?: string
  likelihood?: string
  reproduction_summary?: string
  evidence_source_type?: string
  http_request_excerpt?: string
  http_response_excerpt?: string
  finding_category?: string
  severity: Severity
  confidence: string
  cve: string
  cwe: string
  owasp_category?: string
  cvss?: number | null
  evidence: string
  raw_output?: string
  affected_endpoint: string
  detection_tool: string
  tool_version?: string
  detection_timestamp: string
  assessment_method: string
  recommended_fix: string
  references: string[]
  verification_status: FindingStatus
  assigned_to: string
  notes: string
  assessment_run_id: string
  created_at: string
}

export interface ScanTask {
  id: string
  project_id: string
  mode: string
  phase: string
  target: string
  tool: string
  operation: string
  status: TaskStatus
  progress: number | null
  progress_indeterminate: number
  current_rate: number
  ports_discovered: number
  urls_discovered: number
  findings_discovered: number
  executed_command: string
  working_directory: string
  tool_version: string
  exit_code?: number | null
  stdout_tail: string
  stderr_tail: string
  error_message: string
  created_at: string
  started_at?: string | null
  finished_at?: string | null
  risk_level?: RiskLevel
  module?: string
  pid?: number | null
  memory_mb?: number
  cpu_percent?: number
  active_tool?: string
  active_remote_task_id?: string
  active_step_started_at?: string
  active_step_elapsed_sec?: number
  can_cancel_process?: boolean
}

export interface OverviewData {
  kpis: {
    total_projects: number
    total_scans: number
    running_jobs: number
    completed_jobs: number
    failed_jobs: number
    total_assets: number
    ips_assessed: number
    domains_discovered: number
    open_ports: number
    web_servers: number
    total_findings: number
    critical_findings: number
    high_findings: number
    medium_findings: number
    low_findings: number
    informational_findings: number
    active_tasks_count: number
  }
  charts: {
    findings_by_severity: Array<{ name: string; value: number; key: string }>
    assets_by_type: Array<{ name: string; value: number }>
    open_ports_by_service: Array<{ name: string; value: number }>
    assessment_history: Array<{ date: string; findings: number; targets: number; mode: string; project: string }>
  }
  active_tasks: ScanTask[]
  recent_assessments: AssessmentRun[]
  recent_findings: Array<{ id: string; project_id: string; title: string; severity: string; asset: string; detection_tool: string; created_at: string }>
  recent_activity?: Array<{ id: number; project_id: string; event_type: string; actor: string; detail: string; created_at: string }>
  tool_health?: { installed: number; total: number; wordlists_count: number }
  docker_health?: { available: boolean; containers_running: number; containers_total: number; resources: Record<string, number> }
  latest_updates?: { installed_version: string; repo: string; backups_count: number }
  burp_status?: { enabled: boolean; proxy_url: string; installed: boolean; version: string }
  global_paused: boolean
  emergency_stopped: boolean
}

export interface EvidenceData {
  artifacts: Array<{
    id: string
    project_id: string
    task_id: string
    artifact_type: string
    tool: string
    tool_version: string
    target: string
    executed_command: string
    summary: string
    created_at: string
  }>
  command_executions: Array<{
    id: string
    project_id: string
    mode: string
    target: string
    tool: string
    tool_version: string
    executed_command: string
    exit_code: number | null
    status: string
    stdout_tail: string
    stderr_tail: string
    created_at: string
    finished_at: string | null
  }>
  screenshots: Array<{
    id: string
    project_id: string
    title: string
    asset: string
    screenshot_path: string
    detection_tool: string
    created_at: string
  }>
}

export interface ToolStatus {
  name: string
  display_name: string
  category?: string
  categories?: string[]
  mandatory: boolean
  installed: boolean
  enabled?: boolean
  executable_path: string | null
  version: string | null
  latest_known_version: string
  pinned_verified_version?: string
  install_method?: string
  dependency_status?: string
  health_status?: string
  docker_available?: boolean
  docker_image_service?: string | null
  kali_wsl_available?: boolean | null
  update_available: boolean
  compatible: boolean
  compatibility_note: string
  description: string
  install_instructions: Record<string, string>
  last_execution?: string
  last_status?: string
  last_error?: string
  subcommands?: string[]
  help_flags?: string[]
  risk_classification?: string
  default_rate_limit?: string
  timeout_sec?: number
  supported_profiles?: string[]
  official_repo?: string
}

export interface ToolHelpResponse {
  tool: string
  display_name: string
  category: string
  categories: string[]
  installed: boolean
  kali_wsl_available?: boolean | null
  docker_available?: boolean
  version: string
  executable_path: string
  help_source: string
  help_command_str?: string
  raw_output: string
  subcommands: string[]
  active_subcommand: string
  usage_examples: string[]
  official_repo: string
  docs_url: string
  license: string
  supported_os: string[]
  supported_install_modes: string[]
  input_formats: string[]
  output_formats: string[]
  default_rate_limit: string
  timeout_sec: number
  risk_classification: string
  supported_profiles: string[]
  install_instructions: Record<string, string>
  cached?: boolean
  cached_at?: string
}

export interface BurpConfig {
  enabled: boolean
  proxy_host: string
  proxy_port: number
  proxy_url: string
  rest_api_url: string
  install_path: string
  ca_cert_path: string
  route_web_scans: boolean
  route_crawlers: boolean
  verify_proxy_tls: boolean
  has_api_key: boolean
  api_key_preview: string
  detected_install: { installed: boolean; install_path: string; version: string; edition: string }
  capabilities?: { edition: string; community_mode?: boolean; active_scan_supported?: boolean; rest_api_supported?: boolean; proxy_supported?: boolean; limitations_notice?: string; notes?: string[] }
}

export interface DiscoveredPortRecord {
  id: string
  project_id: string
  assessment_run_id: string
  ip_address: string
  port: number
  protocol: string
  state: string
  nmap_service: string
  nmap_version: string
  web_status: 'yes' | 'no' | 'pending' | 'error'
  web_scheme: string
  web_url: string
  web_server: string
  web_title: string
  web_confidence: string
  manual_verified: number
  error_detail: string
  updated_at: string
}

export interface DiscoveredEndpointRecord {
  id: string
  project_id: string
  assessment_run_id: string
  url: string
  method: string
  source: string
  status_code?: number | null
  parameters: string[]
  suspected_categories: string[]
  param_hints: Record<string, string[]>
  notes: string
  created_at: string
  updated_at: string
}

export interface ToolsSummary {
  platform: string
  tools: ToolStatus[]
  wordlist: { path: string | null; source: string | null; exists: string }
  wordlists_count?: number
  wordlists?: Array<{ name: string; source: string; path: string; size_bytes: number }>
  builtin_modules: Array<{ name: string; status: string; description: string }>
}

export interface ChecklistItem {
  id: string
  tool: string
  name: string
  purpose: string
  available: boolean
  installed_version: string
  latest_known_version: string
  expected_impact: string
  execution_mode: string
  default_enabled: boolean
  requires_separate_approval: boolean
}

export interface ScanProfile {
  id: string
  name: string
  description: string
  profile_type: string
  config: Record<string, unknown>
}

export interface DockerContainerInfo {
  id: string
  name: string
  service: string
  status: string
  health: string
  image: string
}

export interface DockerStatus {
  docker_available: boolean
  docker_mode: boolean
  containers: DockerContainerInfo[]
  resources: { cpu_percent: number; memory_percent: number; memory_used_gb: number; memory_total_gb: number }
  error: string | null
}

export interface AIConfigPublic {
  master_ai_disabled: boolean
  local_ai_only?: boolean
  privacy_mode?: string
  ollama_binary_detected?: boolean
  provider: 'none' | 'openrouter' | 'ollama' | 'builtin_qwen'
  openrouter_has_key: boolean
  openrouter_key_masked: string | null
  openrouter_model: string
  openrouter_custom_model: string
  openrouter_disclosure_accepted: boolean
  openrouter_disclosure_text: string
  ollama_url: string
  ollama_model: string
  builtin_qwen_model: string
  builtin_qwen_endpoint: string
  builtin_qwen_meta?: { model_id: string; quantization: string; estimated_ram_gb: number; gguf_sources: string[]; note: string }
}

export interface AIChatMessage {
  id: number
  session_id: string
  role: 'user' | 'assistant'
  content: string
  provider: string
  model: string
  task_type: string
  created_at: string
}

export interface AIChatSession {
  id: string
  project_id: string
  title: string
  task_type: string
  created_at: string
  updated_at: string
  message_count: number
  messages?: AIChatMessage[]
}

export interface GlobalSettings {
  global_rate_limit_rps: number
  max_concurrent_tasks: number
  max_ram_percent_threshold: number
  request_timeout_sec: number
  max_retries: number
  default_scan_profile: 'conservative' | 'balanced' | 'lightweight'
  custom_wordlist_path: string
  burp_proxy_url: string
  tool_paths: Record<string, string>
  report_organization: string
  github_repo: string
}

export interface RiskPlanSummary {
  level: RiskLevel
  label: string
  module: string
  description: string
  operational_impact: string
  nmap_timing: string
  nmap_rate_pps: number
  nuclei_mode: string
  nuclei_tags: string[]
  nuclei_exclude_tags: string[]
  nuclei_rate_limit: number | null
  max_target_concurrency: number
  requires_explicit_confirmation: boolean
  tools_activated: string[]
}

export interface ScheduledScan {
  id: string
  project_id: string
  name: string
  module: string
  interval_minutes: number
  risk_level: RiskLevel
  config: Record<string, unknown>
  enabled: boolean
  last_run_at: string
  next_run_at: string
  created_at: string
}

export interface ApiAssessmentRecord {
  id: string
  project_id: string
  assessment_run_id: string
  spec_type: string
  base_url: string
  auth_mode: string
  endpoints_count: number
  endpoints: Array<{ method: string; path: string; url: string; parameters?: string[]; requires_auth?: boolean; source?: string }>
  findings_count: number
  created_at: string
}

export interface ToolPresetItem {
  id: string
  label: string
  description: string
  options: Record<string, unknown>
  extra_args: string[]
}

export interface ImportScanPortItem {
  port: number
  protocol: string
  state: string
  service: string
  version: string
}

export interface ImportScanHostRecord {
  host: string
  hostname: string
  ports: ImportScanPortItem[]
  imported_findings: Array<Record<string, unknown>>
}

export interface ImportScanOutOfScopeRecord {
  host: string
  reason: string
  ports_count: number
}

export interface ImportScanPreview {
  detected_format: string
  total_hosts: number
  in_scope_hosts: ImportScanHostRecord[]
  out_of_scope_hosts: ImportScanOutOfScopeRecord[]
  valid_records_text: string
  total_open_ports: number
  total_imported_findings: number
  requires_confirmation: boolean
}

export interface GCloudConfig {
  enabled: boolean
  bucket_uri: string
  prefix: string
  gcp_project: string
  last_sync_at: string
  last_sync_uri: string
}

export interface GCloudStatus {
  installed: boolean
  executable_path?: string
  authenticated: boolean
  active_account: string | null
  active_project: string | null
  config: GCloudConfig
  install_hint: string | null
}

export interface EmailConfigPublic {
  enabled: boolean
  smtp_host: string
  smtp_port: number
  security_mode: 'starttls' | 'ssl' | 'none'
  smtp_username: string
  password_configured: boolean
  masked_password: string | null
  from_address: string
  default_recipient: string
  auto_send_on_scan_complete: boolean
  default_format: 'html' | 'docx' | 'pdf' | 'json'
  last_sent_at: string
  last_status: string
}
