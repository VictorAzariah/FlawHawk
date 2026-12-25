import type {
  AIChatSession,
  AIConfigPublic,
  ApiAssessmentRecord,
  Asset,
  BurpConfig,
  ChecklistItem,
  DiscoveredEndpointRecord,
  DiscoveredPortRecord,
  DockerStatus,
  EvidenceData,
  EmailConfigPublic,
  Finding,
  GCloudConfig,
  GCloudStatus,
  GlobalSettings,
  ImportScanPreview,
  OverviewData,
  Project,
  RiskPlanSummary,
  ScanProfile,
  ScanTask,
  ScheduledScan,
  ScopePolicy,
  ToolHelpResponse,
  ToolPresetItem,
  ToolsSummary,
} from '../types'

async function request<T>(url: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...(init?.headers || {}) },
    ...init,
  })
  if (!resp.ok) {
    let detail = `HTTP ${resp.status}`
    try {
      const data = await resp.json()
      if (data?.detail) detail = typeof data.detail === 'string' ? data.detail : JSON.stringify(data.detail)
    } catch {
      // ignore non-json
    }
    throw new Error(detail)
  }
  return resp.json() as Promise<T>
}

export const api = {
  getOverview: () => request<OverviewData>('/api/overview'),
  listProjects: () => request<Project[]>('/api/projects'),
  createProject: (body: { name: string; description: string; notes: string; scope: ScopePolicy }) =>
    request<Project>('/api/projects', { method: 'POST', body: JSON.stringify(body) }),
  getProject: (id: string) => request<Project>(`/api/projects/${id}`),
  updateProject: (id: string, body: { name?: string; description?: string; notes?: string }) =>
    request<Project>(`/api/projects/${id}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deleteProject: (id: string) => request<{ status: string }>(`/api/projects/${id}`, { method: 'DELETE' }),
  getScope: (id: string) => request<ScopePolicy>(`/api/projects/${id}/scope`),
  updateScope: (id: string, scope: ScopePolicy) =>
    request<ScopePolicy>(`/api/projects/${id}/scope`, { method: 'PUT', body: JSON.stringify(scope) }),

  listProfiles: () => request<ScanProfile[]>('/api/profiles'),
  createProfile: (body: { name: string; description: string; profile_type: string; config: Record<string, unknown> }) =>
    request<ScanProfile>('/api/profiles', { method: 'POST', body: JSON.stringify(body) }),
  getChecklist: () => request<{ checklist: ChecklistItem[] }>('/api/checklist'),

  validateIps: (project_id: string, raw_input: string) =>
    request<Record<string, unknown>>('/api/validate/ips', { method: 'POST', body: JSON.stringify({ project_id, raw_input }) }),
  validatePorts: (project_id: string, raw_input: string) =>
    request<Record<string, unknown>>('/api/validate/ports', { method: 'POST', body: JSON.stringify({ project_id, raw_input }) }),
  validateUrls: (project_id: string, raw_input: string) =>
    request<Record<string, unknown>>('/api/validate/urls', { method: 'POST', body: JSON.stringify({ project_id, raw_input }) }),
  previewImportedScan: (body: { project_id: string; raw_content: string; format?: string }) =>
    request<ImportScanPreview>('/api/scans/import/preview', { method: 'POST', body: JSON.stringify(body) }),
  launchImportedScan: (body: Record<string, unknown>) =>
    request<{ run_id: string; task_ids: string[]; parsed_summary: ImportScanPreview }>('/api/scans/import/launch', {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  launchMode1: (body: Record<string, unknown>) =>
    request<{ run_id: string; task_ids: string[] }>('/api/scans/mode1', { method: 'POST', body: JSON.stringify(body) }),
  launchMode2: (body: Record<string, unknown>) =>
    request<{ run_id: string; task_ids: string[] }>('/api/scans/mode2', { method: 'POST', body: JSON.stringify(body) }),
  launchMode3: (body: Record<string, unknown>) =>
    request<{ run_id: string; task_ids: string[] }>('/api/scans/mode3', { method: 'POST', body: JSON.stringify(body) }),
  launchNetworkAudit: (body: Record<string, unknown>) =>
    request<{ run_id: string; task_ids: string[] }>('/api/scans/network-audit', { method: 'POST', body: JSON.stringify(body) }),
  launchBruteForceModule: (body: Record<string, unknown>) =>
    request<{ run_id: string; task_ids: string[] }>('/api/scans/bruteforce', { method: 'POST', body: JSON.stringify(body) }),
  launchSubdomain: (body: Record<string, unknown>) =>
    request<{ run_id: string; task_ids: string[] }>('/api/scans/subdomain', { method: 'POST', body: JSON.stringify(body) }),
  launchCloud: (body: Record<string, unknown>) =>
    request<{ run_id: string; task_ids: string[] }>('/api/scans/cloud', { method: 'POST', body: JSON.stringify(body) }),
  launchRedTeam: (body: Record<string, unknown>) =>
    request<{ run_id: string; task_ids: string[] }>('/api/scans/redteam', { method: 'POST', body: JSON.stringify(body) }),
  launchAuthPosture: (body: Record<string, unknown>) =>
    request<{ run_id: string; task_ids: string[] }>('/api/scans/auth-posture', { method: 'POST', body: JSON.stringify(body) }),
  launchOffat: (body: Record<string, unknown>) =>
    request<{ run_id: string; task_ids: string[] }>('/api/scans/offat', { method: 'POST', body: JSON.stringify(body) }),
  launchWapiti: (body: Record<string, unknown>) =>
    request<{ run_id: string; task_ids: string[] }>('/api/scans/wapiti', { method: 'POST', body: JSON.stringify(body) }),
  launchKatana: (body: Record<string, unknown>) =>
    request<{ run_id: string; task_ids: string[] }>('/api/scans/katana', { method: 'POST', body: JSON.stringify(body) }),
  launchApiAssessment: (body: Record<string, unknown>) =>
    request<{ run_id: string; task_ids: string[] }>('/api/scans/api-assessment', { method: 'POST', body: JSON.stringify(body) }),
  listApiAssessments: (projectId: string) =>
    request<ApiAssessmentRecord[]>(`/api/projects/${encodeURIComponent(projectId)}/api-assessments`),
  getRiskPlan: (module: string, riskLevel: string) =>
    request<RiskPlanSummary>(`/api/risk-profiles/${encodeURIComponent(module)}?risk_level=${encodeURIComponent(riskLevel)}`),
  launchBloodHound: (body: Record<string, unknown>) =>
    request<{ run_id: string; task_ids: string[] }>('/api/scans/bloodhound', { method: 'POST', body: JSON.stringify(body) }),
  getBloodHoundStatus: () => request<Record<string, unknown>>('/api/tools/bloodhound/status'),
  importBloodHoundFile: async (projectId: string, file: File) => {
    const fd = new FormData()
    fd.append('file', file)
    const resp = await fetch(`/api/projects/${encodeURIComponent(projectId)}/bloodhound/import`, { method: 'POST', body: fd })
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`)
    return resp.json()
  },
  getProjectDiff: (projectId: string, runA: string, runB: string) =>
    request<Record<string, unknown>>(`/api/projects/${encodeURIComponent(projectId)}/diff?run_a=${encodeURIComponent(runA)}&run_b=${encodeURIComponent(runB)}`),
  listSchedules: (projectId?: string) =>
    request<ScheduledScan[]>(projectId ? `/api/schedules?project_id=${encodeURIComponent(projectId)}` : '/api/schedules'),
  createSchedule: (body: Record<string, unknown>) =>
    request<ScheduledScan>('/api/schedules', { method: 'POST', body: JSON.stringify(body) }),
  toggleSchedule: (id: string, enabled: boolean) =>
    request<ScheduledScan>(`/api/schedules/${encodeURIComponent(id)}/toggle`, { method: 'POST', body: JSON.stringify({ enabled }) }),
  runScheduleNow: (id: string) =>
    request<{ schedule: ScheduledScan; launched: Record<string, unknown> }>(`/api/schedules/${encodeURIComponent(id)}/run-now`, { method: 'POST' }),
  deleteSchedule: (id: string) =>
    request<{ status: string }>(`/api/schedules/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  getSqliVersions: () => request<Record<string, { installed: boolean; path?: string; version?: string | null }>>('/api/tools/sqli/versions'),
  cveLookup: (body: { product: string; version: string; cpe?: string; extrainfo?: string }) =>
    request<Record<string, unknown>>('/api/intel/cve-lookup', { method: 'POST', body: JSON.stringify(body) }),

  listDiscoveredPorts: (projectId: string, filter = 'all') =>
    request<DiscoveredPortRecord[]>(`/api/projects/${encodeURIComponent(projectId)}/ports?filter=${encodeURIComponent(filter)}`),
  listDiscoveredEndpoints: (projectId: string, params?: { source?: string; category?: string; q?: string }) => {
    const qs = new URLSearchParams()
    if (params?.source) qs.set('source', params.source)
    if (params?.category) qs.set('category', params.category)
    if (params?.q) qs.set('q', params.q)
    const s = qs.toString()
    return request<DiscoveredEndpointRecord[]>(`/api/projects/${encodeURIComponent(projectId)}/endpoints${s ? `?${s}` : ''}`)
  },
  clearDiscoveredEndpoints: (projectId: string) =>
    request<{ deleted_count: number }>(`/api/projects/${encodeURIComponent(projectId)}/endpoints`, { method: 'DELETE' }),
  launchParamMining: (body: { project_id: string; raw_urls: string; use_arjun?: boolean; rate_limit_rps?: number; custom_tool_args?: Record<string, string> }) =>
    request<{ run_id: string; task_ids: string[] }>('/api/scans/param-mine', { method: 'POST', body: JSON.stringify(body) }),
  getSurfaceIpStatus: () =>
    request<{ installed: boolean; path?: string | null; version?: string | null; free_providers?: string[]; supported_providers?: string[] }>('/api/tools/surface-ip-inventory/status'),
  launchSurfaceIpInventory: (body: Record<string, unknown>) =>
    request<{ run_id: string; task_ids: string[] }>('/api/scans/surface-ip-inventory', { method: 'POST', body: JSON.stringify(body) }),
  verifyPortAsWeb: (projectId: string, portId: string, body: { is_web: boolean; scheme: 'http' | 'https'; run_web_pipeline: boolean }) =>
    request<{ port_id: string; web_url: string; manual_verified: boolean }>(`/api/projects/${encodeURIComponent(projectId)}/ports/${encodeURIComponent(portId)}/verify-web`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  listTasks: (projectId?: string) =>
    request<ScanTask[]>(projectId ? `/api/tasks?project_id=${encodeURIComponent(projectId)}` : '/api/tasks'),
  getTaskLogs: (taskId: string) => request<Array<{ id: number; timestamp: string; level: string; message: string }>>(`/api/tasks/${taskId}/logs`),
  pauseTask: (id: string) => request(`/api/tasks/${id}/pause`, { method: 'POST' }),
  resumeTask: (id: string) => request(`/api/tasks/${id}/resume`, { method: 'POST' }),
  cancelTask: (id: string) => request(`/api/tasks/${id}/cancel`, { method: 'POST' }),
  cancelTaskProcess: (id: string) =>
    request<{ task_id: string; cancelled_process: boolean; tool?: string; detail?: string }>(`/api/tasks/${id}/cancel-process`, { method: 'POST' }),
  restartTask: (id: string) =>
    request<{ restarted_from: string; mode: string; new_task_id: string; run_id: string; task_ids: string[] }>(`/api/tasks/${id}/restart`, {
      method: 'POST',
    }),
  globalPause: () => request('/api/tasks/global/pause', { method: 'POST' }),
  globalResume: () => request('/api/tasks/global/resume', { method: 'POST' }),
  emergencyStop: () => request('/api/tasks/global/emergency-stop', { method: 'POST' }),

  listAssets: (params?: { project_id?: string; asset_type?: string; verification_status?: string }) => {
    const q = new URLSearchParams()
    if (params?.project_id) q.set('project_id', params.project_id)
    if (params?.asset_type) q.set('asset_type', params.asset_type)
    if (params?.verification_status) q.set('verification_status', params.verification_status)
    const qs = q.toString()
    return request<Asset[]>(qs ? `/api/assets?${qs}` : '/api/assets')
  },
  getAssetGraph: (projectId: string) =>
    request<{
      nodes: Array<{ id: string; label: string; type: string; verification_status: string; severity?: string }>
      edges: Array<{ id: string; source: string; target: string; relation: string }>
    }>(`/api/projects/${projectId}/graph`),
  reviewAssets: (projectId: string, asset_ids: string[], action: 'approve' | 'exclude', add_to_scope = true) =>
    request(`/api/projects/${projectId}/assets/review`, {
      method: 'POST',
      body: JSON.stringify({ asset_ids, action, add_to_scope }),
    }),

  listFindings: (filters: Record<string, string>) => {
    const q = new URLSearchParams()
    Object.entries(filters).forEach(([k, v]) => {
      if (v.trim()) q.set(k, v.trim())
    })
    const qs = q.toString()
    return request<Finding[]>(qs ? `/api/findings?${qs}` : '/api/findings')
  },
  updateFinding: (id: string, body: Record<string, unknown>) =>
    request<Finding>(`/api/findings/${id}`, { method: 'PATCH', body: JSON.stringify(body) }),

  getEvidence: (projectId?: string) =>
    request<EvidenceData>(projectId ? `/api/evidence?project_id=${encodeURIComponent(projectId)}` : '/api/evidence'),
  checkTools: (includeEnvProbes = true) =>
    request<ToolsSummary>(`/api/tools?include_env_probes=${includeEnvProbes ? 'true' : 'false'}`),
  updateTools: (tools?: string[], docker = false) =>
    request<{ mode: string; results: Array<{ tool: string; status: string; detail: string }>; log_file: string }>('/api/tools/update', {
      method: 'POST',
      body: JSON.stringify({ tools, docker }),
    }),
  installTool: (toolName: string) =>
    request<{ tool: string; action: string; mode: string; status: string; version?: string | null; container?: string; detail: string; log_file?: string }>(
      `/api/tools/${encodeURIComponent(toolName)}/install`,
      { method: 'POST' },
    ),
  updateTool: (toolName: string) =>
    request<{ tool: string; action: string; mode: string; status: string; version?: string | null; container?: string; detail: string; log_file?: string }>(
      `/api/tools/${encodeURIComponent(toolName)}/update`,
      { method: 'POST' },
    ),
  getToolPresets: () => request<{ presets: Record<string, ToolPresetItem[]> }>('/api/tools/presets'),
  previewCommand: (body: { tool: string; project_id?: string; target: string; preset?: string; custom_args?: string; options?: Record<string, unknown> }) =>
    request<{ tool: string; argv: string[]; command_preview: string; safety_enforced: boolean }>('/api/tools/preview-command', {
      method: 'POST',
      body: JSON.stringify({ options: {}, ...body }),
    }),

  getDockerStatus: () => request<DockerStatus>('/api/docker/status'),
  getDockerLogs: (name: string) => request<{ container: string; logs: string; error?: string }>(`/api/docker/logs/${encodeURIComponent(name)}`),
  restartDockerContainer: (name: string) => request<{ restarted: string; status: string; error?: string }>(`/api/docker/restart/${encodeURIComponent(name)}`, { method: 'POST' }),

  getAIConfig: () => request<AIConfigPublic>('/api/ai/config'),
  getAIPrivacyStatus: () =>
    request<{ local_ai_only: boolean; master_ai_disabled: boolean; privacy_mode: string; provider: string; ollama_binary_detected: boolean; ollama_running: boolean; ollama_models: string[]; cloud_ai_blocked: boolean }>('/api/ai/status'),
  updateAIConfig: (body: Record<string, unknown>) =>
    request<AIConfigPublic>('/api/ai/config', { method: 'PUT', body: JSON.stringify(body) }),
  clearAICredentials: () => request<AIConfigPublic>('/api/ai/credentials', { method: 'DELETE' }),
  testOllama: (url = '') =>
    request<{ connected: boolean; models: string[]; qwen_2b_ready?: boolean; error: string | null }>(
      `/api/ai/test/ollama?url=${encodeURIComponent(url)}`,
      { method: 'POST' },
    ),
  pullBuiltinQwen: (endpoint = '') =>
    request<{ pulled: boolean; model: string; error?: string }>(`/api/ai/builtin-qwen/pull?endpoint=${encodeURIComponent(endpoint)}`, {
      method: 'POST',
    }),
  testOpenRouter: () =>
    request<{ connected: boolean; error: string | null; usage?: number; limit?: number }>('/api/ai/test/openrouter', { method: 'POST' }),
  listAISessions: (projectId = '') =>
    request<AIChatSession[]>(projectId ? `/api/ai/sessions?project_id=${encodeURIComponent(projectId)}` : '/api/ai/sessions'),
  createAISession: (body: { title?: string; project_id?: string; task_type?: string }) =>
    request<AIChatSession>('/api/ai/sessions', { method: 'POST', body: JSON.stringify(body) }),
  getAISession: (sessionId: string) =>
    request<AIChatSession>(`/api/ai/sessions/${encodeURIComponent(sessionId)}`),
  deleteAISession: (sessionId: string) =>
    request<{ deleted: boolean; id: string }>(`/api/ai/sessions/${encodeURIComponent(sessionId)}`, { method: 'DELETE' }),
  clearAISessions: (projectId = '') =>
    request<{ deleted_count: number }>(
      projectId ? `/api/ai/sessions?project_id=${encodeURIComponent(projectId)}` : '/api/ai/sessions',
      { method: 'DELETE' },
    ),
  analyzeWithAI: (body: Record<string, unknown>) =>
    request<{ provider: string; model: string; response: string; session_id?: string; session_title?: string; message_count?: number }>(
      '/api/ai/analyze',
      { method: 'POST', body: JSON.stringify(body) },
    ),

  getSettings: () => request<GlobalSettings>('/api/settings'),
  updateSettings: (body: GlobalSettings) =>
    request<GlobalSettings>('/api/settings', { method: 'PUT', body: JSON.stringify(body) }),
  checkUpdates: (repo = '') =>
    request<{
      installed_version: string
      latest_version: string
      update_available: boolean
      configured: boolean
      release_notes: string
      html_url?: string
      error: string | null
    }>(`/api/updater/check?repo=${encodeURIComponent(repo)}`),
  applyUpdates: () => request<{ updated: boolean; error?: string; output?: string }>('/api/updater/apply', { method: 'POST' }),
  createBackup: () => request<{ filename: string; size_bytes: number; sha256: string }>('/api/updater/backup', { method: 'POST' }),
  listBackups: () => request<Array<{ filename: string; size_bytes: number }>>('/api/updater/backups'),
  restoreBackup: (filename: string) =>
    request<{ restored: string }>(`/api/updater/restore?filename=${encodeURIComponent(filename)}`, { method: 'POST' }),

  listHelpCatalog: () =>
    request<{ tools: Array<{ name: string; display_name: string; category: string; categories: string[]; description: string; subcommands: string[]; risk_classification: string; official_repo: string }> }>('/api/tools/help'),
  getToolHelp: (toolName: string, subcommand = '', refresh = false) =>
    request<ToolHelpResponse>(`/api/tools/${encodeURIComponent(toolName)}/help?subcommand=${encodeURIComponent(subcommand)}&refresh=${refresh ? 'true' : 'false'}`),
  toggleTool: (toolName: string, enabled: boolean) =>
    request<{ tool: string; enabled: boolean }>(`/api/tools/${encodeURIComponent(toolName)}/toggle`, {
      method: 'POST',
      body: JSON.stringify({ enabled }),
    }),

  getBurpConfig: () => request<BurpConfig>('/api/burp/config'),
  updateBurpConfig: (body: Record<string, unknown>) =>
    request<BurpConfig>('/api/burp/config', { method: 'PUT', body: JSON.stringify(body) }),
  testBurpConnection: () =>
    request<{
      enabled: boolean
      status: string
      proxy_url: string
      proxy_reachable: boolean
      burp_ca_detectable: boolean
      proxy_error: string | null
      rest_api_url: string
      rest_reachable: boolean
      rest_mode: string
      rest_error: string | null
      detected_install?: { installed: boolean; install_path: string; version: string; edition: string }
    }>('/api/burp/test', { method: 'POST' }),
  forwardBurpRequest: (body: { project_id: string; url: string; method: string; headers?: Record<string, string>; body?: string }) =>
    request<{ forwarded: boolean; proxy_url: string; status_code: number; response_preview: string }>('/api/burp/forward', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  syncBurpIssues: (body: { project_id: string; scan_task_id: string }) =>
    request<{ synced: number; scan_status: string }>('/api/burp/sync-issues', { method: 'POST', body: JSON.stringify(body) }),
  getBurpLogs: () => request<Array<{ id: number; detail: string; created_at: string }>>('/api/burp/logs'),
  listBurpHistory: (projectId = '') =>
    request<Array<{ id: string; project_id: string; method: string; url: string; status_code: number; request_raw: string; response_raw: string; created_at: string }>>(
      projectId ? `/api/burp/history?project_id=${encodeURIComponent(projectId)}` : '/api/burp/history',
    ),
  startBurpScan: (body: { project_id: string; urls: string[] }) =>
    request<{ started: boolean; task_id?: string; detail?: string }>('/api/burp/scan/start', { method: 'POST', body: JSON.stringify(body) }),
  stopBurpScan: (taskId: string) =>
    request<{ stopped: boolean }>(`/api/burp/scan/${encodeURIComponent(taskId)}/stop`, { method: 'POST' }),
  getWpscanKeyStatus: () => request<{ configured: boolean; key_preview: string; valid?: boolean; error?: string }>('/api/tools/wpscan/key'),
  setWpscanKey: (api_key: string) => request<{ configured: boolean; key_preview: string }>('/api/tools/wpscan/key', { method: 'PUT', body: JSON.stringify({ api_key }) }),
  deleteWpscanKey: () => request<{ configured: boolean }>('/api/tools/wpscan/key', { method: 'DELETE' }),
  testWpscanKey: () => request<{ configured: boolean; key_preview: string; valid?: boolean; error?: string }>('/api/tools/wpscan/key/test', { method: 'POST' }),

  getGCloudStatus: () => request<GCloudStatus>('/api/integrations/gcloud/status'),
  updateGCloudConfig: (body: { enabled: boolean; bucket_uri: string; prefix: string; gcp_project: string }) =>
    request<GCloudConfig>('/api/integrations/gcloud/config', { method: 'PUT', body: JSON.stringify(body) }),
  exportGCloud: (body: { project_id: string; format: 'html' | 'docx' | 'pdf' | 'json'; bucket_uri?: string; run_id?: string; module?: string }) =>
    request<{ uploaded: boolean; destination_uri: string; command: string }>('/api/integrations/gcloud/export', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  listGCloudObjects: (bucketUri = '') =>
    request<{ installed: boolean; uri?: string; objects: string[]; error?: string }>(`/api/integrations/gcloud/objects?bucket_uri=${encodeURIComponent(bucketUri)}`),
  fetchGCloudObject: (gsUri: string) =>
    request<{ downloaded: boolean; source_uri: string; local_path: string; filename: string }>(`/api/integrations/gcloud/fetch?gs_uri=${encodeURIComponent(gsUri)}`, {
      method: 'POST',
    }),

  getEmailStatus: () => request<EmailConfigPublic>('/api/integrations/email/status'),
  updateEmailConfig: (body: Record<string, unknown>) =>
    request<EmailConfigPublic>('/api/integrations/email/config', { method: 'PUT', body: JSON.stringify(body) }),
  clearEmailPassword: () => request<EmailConfigPublic>('/api/integrations/email/password', { method: 'DELETE' }),
  testEmailConnection: () =>
    request<{ ok: boolean; response?: string; error?: string }>('/api/integrations/email/test', { method: 'POST' }),
  sendEmailReport: (body: { project_id: string; recipients?: string; format: 'html' | 'docx' | 'pdf' | 'json'; run_id?: string; module?: string; subject?: string; note?: string }) =>
    request<{ sent: boolean; recipients: string[]; filename: string; bytes: number; sent_at: string }>('/api/integrations/email/send', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
}
