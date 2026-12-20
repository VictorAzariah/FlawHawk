import { useEffect, useState } from 'react'
import { ArchiveRestore, CalendarClock, Check, Cpu, Download, KeyRound, Mail, Play, RefreshCw, Save, Trash2 } from 'lucide-react'
import { api } from '../api/client'
import type { AIConfigPublic, EmailConfigPublic, GlobalSettings, Project, ScheduledScan } from '../types'

export function SettingsPage() {
  const [settings, setSettings] = useState<GlobalSettings | null>(null)
  const [aiCfg, setAiCfg] = useState<AIConfigPublic | null>(null)
  const [openrouterKeyInput, setOpenrouterKeyInput] = useState('')
  const [ollamaModels, setOllamaModels] = useState<string[]>([])
  const [testResult, setTestResult] = useState('')
  const [projects, setProjects] = useState<Project[]>([])
  const [schedules, setSchedules] = useState<ScheduledScan[]>([])
  const [schedProjectId, setSchedProjectId] = useState('')
  const [schedName, setSchedName] = useState('')
  const [schedModule, setSchedModule] = useState('mode3_web')
  const [schedInterval, setSchedInterval] = useState(1440)
  const [schedTarget, setSchedTarget] = useState('http://127.0.0.1:8080')
  const [updateStatus, setUpdateStatus] = useState<{
    installed_version: string
    latest_version: string
    update_available: boolean
    configured: boolean
    release_notes: string
    error: string | null
  } | null>(null)
  const [backups, setBackups] = useState<Array<{ filename: string; size_bytes: number }>>([])
  const [emailCfg, setEmailCfg] = useState<EmailConfigPublic | null>(null)
  const [smtpPasswordInput, setSmtpPasswordInput] = useState('')
  const [emailTestOut, setEmailTestOut] = useState('')
  const [msg, setMsg] = useState('')
  const [err, setErr] = useState('')

  const loadAll = async () => {
    const [s, a, b, ps, sch, em] = await Promise.all([
      api.getSettings(),
      api.getAIConfig(),
      api.listBackups(),
      api.listProjects().catch(() => []),
      api.listSchedules().catch(() => []),
      api.getEmailStatus().catch(() => null),
    ])
    setSettings(s)
    setAiCfg(a)
    setBackups(b)
    setProjects(ps)
    if (ps[0] && !schedProjectId) setSchedProjectId(ps[0].id)
    setSchedules(sch)
    setEmailCfg(em)
  }

  useEffect(() => {
    loadAll()
  }, [])

  const handleSaveSettings = async () => {
    if (!settings) return
    setErr('')
    const saved = await api.updateSettings(settings)
    setSettings(saved)
    setMsg('Global scanning, proxy, RAM threshold, and update settings saved.')
  }

  const handleSaveAI = async () => {
    if (!aiCfg) return
    setErr('')
    const updated = await api.updateAIConfig({
      master_ai_disabled: aiCfg.master_ai_disabled,
      local_ai_only: Boolean(aiCfg.local_ai_only ?? true),
      provider: aiCfg.provider,
      openrouter_api_key: openrouterKeyInput || null,
      openrouter_model: aiCfg.openrouter_model,
      openrouter_custom_model: aiCfg.openrouter_custom_model,
      openrouter_disclosure_accepted: aiCfg.openrouter_disclosure_accepted,
      ollama_url: aiCfg.ollama_url,
      ollama_model: aiCfg.ollama_model,
      builtin_qwen_model: aiCfg.builtin_qwen_model,
      builtin_qwen_endpoint: aiCfg.builtin_qwen_endpoint,
    })
    setAiCfg(updated)
    setOpenrouterKeyInput('')
    setMsg('AI settings saved cleanly.')
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-zinc-100">FlawHawk Settings, AI & Release Updates</h1>
        <p className="text-xs text-zinc-400">Configure low-resource limits, Burp Suite proxy, 3 optional AI engines, and verified GitHub updates/backups.</p>
      </div>

      {msg && <div className="p-3 rounded border border-emerald-800 bg-emerald-950/40 text-emerald-300 text-xs">{msg}</div>}
      {err && <div className="p-3 rounded border border-red-800 bg-red-950/40 text-red-300 text-xs">{err}</div>}

      {settings && (
        <div className="bg-[#0A0A0A] border border-zinc-800 rounded-lg p-5 space-y-4 text-xs">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-zinc-100">Resource Management, Limits & Burp Proxy</h2>
            <button onClick={handleSaveSettings} className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-semibold">
              <Save className="w-3.5 h-3.5" /> Save Settings
            </button>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <div>
              <label className="block text-zinc-400 mb-1">Global Rate Limit (req/s)</label>
              <input type="number" step="0.5" value={settings.global_rate_limit_rps} onChange={(e) => setSettings({ ...settings, global_rate_limit_rps: parseFloat(e.target.value) || 5 })} className="w-full p-2 rounded bg-[#050505] border border-zinc-700 text-zinc-100" />
            </div>
            <div>
              <label className="block text-zinc-400 mb-1">Max Concurrent Tasks (Low-Resource Default: 2)</label>
              <input type="number" min={1} max={10} value={settings.max_concurrent_tasks} onChange={(e) => setSettings({ ...settings, max_concurrent_tasks: parseInt(e.target.value, 10) || 2 })} className="w-full p-2 rounded bg-[#050505] border border-zinc-700 text-zinc-100" />
            </div>
            <div>
              <label className="block text-zinc-400 mb-1">RAM Pressure Backoff Threshold (%)</label>
              <input type="number" min={50} max={98} value={settings.max_ram_percent_threshold} onChange={(e) => setSettings({ ...settings, max_ram_percent_threshold: parseFloat(e.target.value) || 88 })} className="w-full p-2 rounded bg-[#050505] border border-zinc-700 text-zinc-100" />
            </div>
            <div>
              <label className="block text-zinc-400 mb-1">Burp Suite Proxy URL (Optional)</label>
              <input value={settings.burp_proxy_url} onChange={(e) => setSettings({ ...settings, burp_proxy_url: e.target.value })} placeholder="http://127.0.0.1:8080" className="w-full p-2 rounded bg-[#050505] border border-zinc-700 font-mono text-zinc-100" />
            </div>
            <div>
              <label className="block text-zinc-400 mb-1">Custom Wordlist Path</label>
              <input value={settings.custom_wordlist_path} onChange={(e) => setSettings({ ...settings, custom_wordlist_path: e.target.value })} placeholder="Defaults to PathPlunderer common.txt" className="w-full p-2 rounded bg-[#050505] border border-zinc-700 font-mono text-zinc-100" />
            </div>
            <div>
              <label className="block text-zinc-400 mb-1">GitHub Repository (owner/repo)</label>
              <input value={settings.github_repo} onChange={(e) => setSettings({ ...settings, github_repo: e.target.value })} className="w-full p-2 rounded bg-[#050505] border border-zinc-700 font-mono text-zinc-100" />
            </div>
          </div>
        </div>
      )}

      {aiCfg && (
        <div className="bg-[#0A0A0A] border border-zinc-800 rounded-lg p-5 space-y-4 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">Optional AI Assistant (3 Configurable Options)</h2>
              <p className="text-zinc-400">FlawHawk scanning & rule-based severity operate fully with AI disabled.</p>
            </div>
            <div className="flex flex-wrap items-center gap-3">
              <label className="flex items-center gap-1.5 text-emerald-300 font-medium">
                <input
                  type="checkbox"
                  checked={Boolean(aiCfg.local_ai_only ?? true)}
                  onChange={(e) => setAiCfg({ ...aiCfg, local_ai_only: e.target.checked })}
                />
                Local AI Only Privacy Mode (Blocks Cloud APIs)
              </label>
              <label className="flex items-center gap-1.5 text-amber-300 font-medium">
                <input type="checkbox" checked={aiCfg.master_ai_disabled} onChange={(e) => setAiCfg({ ...aiCfg, master_ai_disabled: e.target.checked })} />
                Master Disable All AI (Low-Resource Mode)
              </label>
              <button onClick={handleSaveAI} className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded bg-violet-600 hover:bg-violet-500 text-white font-semibold">
                <Check className="w-3.5 h-3.5" /> Save AI Config
              </button>
            </div>
          </div>

          <div className="text-[11px] text-zinc-400">
            Ollama Local Binary Detected: <strong className={aiCfg.ollama_binary_detected ? 'text-emerald-300' : 'text-zinc-500'}>{aiCfg.ollama_binary_detected ? 'Yes (PATH)' : 'Not detected (HTTP endpoint supported)'}</strong>
            {' '}&bull; Privacy State: <strong className="text-cyan-300">{aiCfg.privacy_mode || 'local_only'}</strong>
          </div>

          <div className="flex flex-wrap gap-3">
            {([
              ['none', 'Disabled'],
              ['openrouter', 'Option 1: OpenRouter'],
              ['ollama', 'Option 2: Ollama'],
              ['builtin_qwen', 'Option 3: Built-in Qwen 3.5 2B'],
            ] as const).map(([prov, lbl]) => (
              <label key={prov} className={`px-3 py-1.5 rounded border cursor-pointer ${aiCfg.provider === prov && !aiCfg.master_ai_disabled ? 'border-violet-500 bg-violet-950/50 text-violet-200' : 'border-zinc-800 bg-[#050505] text-zinc-400'}`}>
                <input type="radio" className="mr-1.5" checked={aiCfg.provider === prov} disabled={aiCfg.master_ai_disabled} onChange={() => setAiCfg({ ...aiCfg, provider: prov })} />
                {lbl}
              </label>
            ))}
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            {/* Option 1: OpenRouter */}
            <div className="bg-[#050505] border border-zinc-800 rounded p-3.5 space-y-2.5">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-zinc-200 flex items-center gap-1.5"><KeyRound className="w-3.5 h-3.5 text-amber-400" /> Option 1: OpenRouter</span>
                {aiCfg.openrouter_has_key && (
                  <button onClick={async () => { setAiCfg(await api.clearAICredentials()); setMsg('OpenRouter key deleted.') }} className="inline-flex items-center gap-1 text-red-400 hover:underline">
                    <Trash2 className="w-3 h-3" /> Clear ({aiCfg.openrouter_key_masked})
                  </button>
                )}
              </div>
              <input type="password" value={openrouterKeyInput} onChange={(e) => setOpenrouterKeyInput(e.target.value)} placeholder={aiCfg.openrouter_has_key ? 'Stored in OS vault (enter to replace)' : 'sk-or-v1-...'} className="w-full p-2 rounded bg-[#0A0A0A] border border-zinc-700 font-mono text-zinc-100" />
              <div className="flex gap-2">
                <input value={aiCfg.openrouter_model} onChange={(e) => setAiCfg({ ...aiCfg, openrouter_model: e.target.value })} placeholder="openai/gpt-4o-mini" className="flex-1 p-2 rounded bg-[#0A0A0A] border border-zinc-700 font-mono text-zinc-100" />
                <button onClick={async () => { const r = await api.testOpenRouter(); setTestResult(r.connected ? 'OpenRouter connected' : `OpenRouter error: ${r.error}`) }} className="px-2.5 py-1.5 rounded bg-zinc-800 text-zinc-200">Test</button>
              </div>
              <label className="flex items-start gap-2 text-[11px] text-amber-300/90">
                <input type="checkbox" checked={aiCfg.openrouter_disclosure_accepted} onChange={(e) => setAiCfg({ ...aiCfg, openrouter_disclosure_accepted: e.target.checked })} />
                <span>{aiCfg.openrouter_disclosure_text}</span>
              </label>
            </div>

            {/* Option 2: Ollama */}
            <div className="bg-[#050505] border border-zinc-800 rounded p-3.5 space-y-2.5">
              <div className="font-semibold text-zinc-200">Option 2: Ollama (Local / Custom)</div>
              <input value={aiCfg.ollama_url} onChange={(e) => setAiCfg({ ...aiCfg, ollama_url: e.target.value })} placeholder="http://127.0.0.1:11434" className="w-full p-2 rounded bg-[#0A0A0A] border border-zinc-700 font-mono text-zinc-100" />
              <div className="flex gap-2">
                <input value={aiCfg.ollama_model} onChange={(e) => setAiCfg({ ...aiCfg, ollama_model: e.target.value })} placeholder="llama3.1" className="flex-1 p-2 rounded bg-[#0A0A0A] border border-zinc-700 font-mono text-zinc-100" />
                <button onClick={async () => { const r = await api.testOllama(aiCfg.ollama_url); setOllamaModels(r.models || []); setTestResult(r.connected ? `Ollama connected (${r.models.length} models)` : `Ollama error: ${r.error}`) }} className="px-2.5 py-1.5 rounded bg-zinc-800 text-zinc-200">Test</button>
              </div>
              {ollamaModels.length > 0 && (
                <div className="flex flex-wrap gap-1">{ollamaModels.map((m) => <button key={m} onClick={() => setAiCfg({ ...aiCfg, ollama_model: m })} className="px-2 py-0.5 rounded bg-zinc-800 text-cyan-300 font-mono">{m}</button>)}</div>
              )}
            </div>

            {/* Option 3: Built-in Lightweight Qwen 3.5 2B */}
            <div className="bg-[#050505] border border-zinc-800 rounded p-3.5 space-y-2.5">
              <div className="font-semibold text-zinc-200 flex items-center gap-1.5"><Cpu className="w-3.5 h-3.5 text-emerald-400" /> Option 3: Built-in Qwen 3.5 2B</div>
              <div className="text-[11px] text-zinc-400">
                Model ID: <code className="text-cyan-300">{aiCfg.builtin_qwen_meta?.model_id}</code> ({aiCfg.builtin_qwen_meta?.quantization}, ~{aiCfg.builtin_qwen_meta?.estimated_ram_gb} GB RAM). Pre-pulled in Docker (<code>ollama-init</code>, host port <code>11435</code>) or auto-detected on <code>11434</code>.
              </div>
              <input value={aiCfg.builtin_qwen_endpoint} onChange={(e) => setAiCfg({ ...aiCfg, builtin_qwen_endpoint: e.target.value })} placeholder="Auto-detect (http://ollama:11434 / 127.0.0.1:11434 / 11435)" className="w-full p-2 rounded bg-[#0A0A0A] border border-zinc-700 font-mono text-zinc-100" />
              <div className="flex gap-2">
                <button
                  onClick={async () => {
                    setTestResult('Checking / pulling qwen3.5:2b via local Ollama endpoint...')
                    const r = await api.pullBuiltinQwen(aiCfg.builtin_qwen_endpoint === 'http://127.0.0.1:11434' ? '' : aiCfg.builtin_qwen_endpoint)
                    setTestResult(r.pulled ? `Model ${r.model} ready.` : `Pull failed: ${r.error}`)
                  }}
                  className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-emerald-700 hover:bg-emerald-600 text-white"
                >
                  <Download className="w-3.5 h-3.5" /> Pull qwen3.5:2b
                </button>
                <button
                  onClick={async () => {
                    const r = await api.testOllama(aiCfg.builtin_qwen_endpoint)
                    setTestResult(r.qwen_2b_ready ? 'qwen3.5:2b is installed and ready!' : r.connected ? 'Ollama connected, qwen3.5:2b not pulled yet.' : `Endpoint error: ${r.error}`)
                  }}
                  className="px-2.5 py-1.5 rounded bg-zinc-800 text-zinc-200"
                >
                  Verify
                </button>
              </div>
            </div>
          </div>

          {testResult && <div className="p-2.5 rounded bg-zinc-900 border border-zinc-700 text-cyan-300">{testResult}</div>}
        </div>
      )}

      {/* Scheduled Recurring Assessments */}
      <div className="bg-[#0A0A0A] border border-zinc-800 rounded-lg p-5 space-y-4 text-xs">
        <div className="flex items-center gap-2">
          <CalendarClock className="w-4 h-4 text-cyan-400" />
          <h2 className="text-sm font-semibold text-zinc-100">Scheduled Recurring Assessments</h2>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-5 gap-2.5">
          <select value={schedProjectId} onChange={(e) => setSchedProjectId(e.target.value)} className="p-2 rounded bg-[#101010] border border-zinc-800 text-zinc-100">
            <option value="">Select Project...</option>
            {projects.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
          </select>
          <input value={schedName} onChange={(e) => setSchedName(e.target.value)} placeholder="Schedule name (e.g. Daily Web Baseline)" className="p-2 rounded bg-[#050505] border border-zinc-800 text-zinc-100" />
          <select value={schedModule} onChange={(e) => setSchedModule(e.target.value)} className="p-2 rounded bg-[#101010] border border-zinc-800 text-zinc-100">
            <option value="mode3_web">Web Assessment (Mode 3)</option>
            <option value="api_assessment">API Security Assessment</option>
            <option value="network_audit">Network Service Audit</option>
            <option value="redteam">Red Team Passive Recon</option>
          </select>
          <input value={schedTarget} onChange={(e) => setSchedTarget(e.target.value)} placeholder="Target URL / IP / Domain" className="p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100" />
          <div className="flex gap-1.5">
            <input type="number" min={15} max={43200} value={schedInterval} onChange={(e) => setSchedInterval(parseInt(e.target.value, 10) || 1440)} className="w-24 p-2 rounded bg-[#050505] border border-zinc-800 text-zinc-100" title="Interval (minutes)" />
            <button
              disabled={!schedProjectId || !schedName.trim()}
              onClick={async () => {
                setErr('')
                const cfg: Record<string, unknown> =
                  schedModule === 'mode3_web'
                    ? { raw_urls: schedTarget }
                    : schedModule === 'api_assessment'
                      ? { target_url: schedTarget }
                      : schedModule === 'redteam'
                        ? { primary_domain: schedTarget }
                        : { targets: [schedTarget] }
                await api.createSchedule({
                  project_id: schedProjectId,
                  name: schedName.trim(),
                  module: schedModule,
                  interval_minutes: schedInterval,
                  risk_level: 'medium',
                  config: cfg,
                })
                setSchedName('')
                setSchedules(await api.listSchedules())
                setMsg('Scheduled assessment created.')
              }}
              className="px-3 py-2 rounded bg-cyan-600 hover:bg-cyan-500 disabled:opacity-40 font-semibold text-black"
            >
              Add
            </button>
          </div>
        </div>
        {schedules.length > 0 && (
          <div className="space-y-1.5">
            {schedules.map((sch) => (
              <div key={sch.id} className="bg-[#050505] border border-zinc-800 rounded px-3 py-2 flex flex-wrap items-center justify-between gap-2">
                <div>
                  <span className="font-semibold text-zinc-200">{sch.name}</span>
                  <span className="ml-2 text-zinc-400">[{sch.module}] every {sch.interval_minutes}m &bull; Next: {(sch.next_run_at || '').slice(0, 16)}</span>
                </div>
                <div className="flex gap-1.5">
                  <button onClick={() => api.runScheduleNow(sch.id).then(() => api.listSchedules().then(setSchedules)).then(() => setMsg('Triggered scheduled scan.'))} className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-emerald-900/70 text-emerald-200 border border-emerald-700">
                    <Play className="w-3 h-3" /> Run Now
                  </button>
                  <button onClick={() => api.toggleSchedule(sch.id, !sch.enabled).then(() => api.listSchedules().then(setSchedules))} className="px-2.5 py-1 rounded bg-[#101010] border border-zinc-700 text-zinc-300">
                    {sch.enabled ? 'Enabled' : 'Paused'}
                  </button>
                  <button onClick={() => api.deleteSchedule(sch.id).then(() => api.listSchedules().then(setSchedules))} className="px-2.5 py-1 rounded bg-red-950/70 border border-red-800 text-red-200">
                    Delete
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Update FlawHawk & Backup/Rollback */}
      <div className="bg-[#0A0A0A] border border-zinc-800 rounded-lg p-5 space-y-4 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-zinc-100">Update FlawHawk & Data Backups</h2>
            <p className="text-zinc-400">Equivalent to <code className="text-cyan-300">flawhawk --update</code>. Backs up scan history/config before fast-forward updates.</p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button onClick={async () => { const b = await api.createBackup(); setMsg(`Backup created: ${b.filename}`); setBackups(await api.listBackups()) }} className="px-3 py-1.5 rounded bg-zinc-800 hover:bg-zinc-700 text-zinc-200">Create Backup</button>
            <button onClick={async () => setUpdateStatus(await api.checkUpdates(settings?.github_repo || ''))} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-semibold"><RefreshCw className="w-3.5 h-3.5" /> Check for Updates</button>
            {updateStatus?.update_available && (
              <button onClick={async () => { const r = await api.applyUpdates(); setMsg(r.updated ? 'FlawHawk updated cleanly.' : `Update blocked: ${r.error}`) }} className="px-3 py-1.5 rounded bg-emerald-600 text-white font-semibold">Confirm & Upgrade</button>
            )}
          </div>
        </div>

        {updateStatus && (
          <div className="bg-[#050505] border border-zinc-800 rounded p-3 space-y-1">
            <div>Installed Version: <strong>v{updateStatus.installed_version}</strong> &bull; Latest Available: <strong>v{updateStatus.latest_version}</strong></div>
            {updateStatus.error && <div className="text-amber-300">{updateStatus.error}</div>}
            {updateStatus.release_notes && <pre className="text-[11px] text-zinc-400 mt-1 whitespace-pre-wrap">{updateStatus.release_notes}</pre>}
          </div>
        )}

        {backups.length > 0 && (
          <div className="space-y-1.5">
            <div className="text-zinc-400 font-medium">Available Data Backups (Rollback)</div>
            {backups.map((b) => (
              <div key={b.filename} className="bg-[#050505] border border-zinc-800 rounded px-3 py-2 flex items-center justify-between">
                <span className="font-mono text-zinc-300">{b.filename} ({b.size_bytes} bytes)</span>
                <button onClick={async () => { await api.restoreBackup(b.filename); setMsg(`Restored backup: ${b.filename}`) }} className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-amber-800 hover:bg-amber-700 text-white">
                  <ArchiveRestore className="w-3 h-3" /> Restore
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Optional Email Report Delivery (SMTP) */}
      {emailCfg && (
        <div className="bg-[#0A0A0A] border border-zinc-800 rounded-lg p-5 space-y-4 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100 flex items-center gap-2">
                <Mail className="w-4 h-4 text-emerald-400" /> Optional Email Delivery (SMTP)
              </h2>
              <p className="text-zinc-400">
                Disabled by default. SMTP password is encrypted inside SecretVault and never returned in logs or reports.
              </p>
            </div>
            <label className="inline-flex items-center gap-2 px-3 py-1.5 rounded bg-[#050505] border border-zinc-800 text-zinc-200">
              <input
                type="checkbox"
                checked={emailCfg.enabled}
                onChange={(e) => setEmailCfg({ ...emailCfg, enabled: e.target.checked })}
              />
              Enable Email Reports
            </label>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
            <input
              value={emailCfg.smtp_host}
              onChange={(e) => setEmailCfg({ ...emailCfg, smtp_host: e.target.value })}
              placeholder="SMTP host (e.g. smtp.gmail.com)"
              className="md:col-span-2 p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100"
            />
            <input
              type="number"
              value={emailCfg.smtp_port}
              onChange={(e) => setEmailCfg({ ...emailCfg, smtp_port: Number(e.target.value) || 587 })}
              placeholder="587"
              className="p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100"
            />
            <select
              value={emailCfg.security_mode}
              onChange={(e) => setEmailCfg({ ...emailCfg, security_mode: e.target.value as 'starttls' | 'ssl' | 'none' })}
              className="p-2 rounded bg-[#101010] border border-zinc-800 text-zinc-100"
            >
              <option value="starttls">STARTTLS (Recommended)</option>
              <option value="ssl">SSL / TLS (465)</option>
              <option value="none">None (Loopback Testing Only)</option>
            </select>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <input
              value={emailCfg.smtp_username}
              onChange={(e) => setEmailCfg({ ...emailCfg, smtp_username: e.target.value })}
              placeholder="SMTP Username"
              className="p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100"
            />
            <input
              type="password"
              value={smtpPasswordInput}
              onChange={(e) => setSmtpPasswordInput(e.target.value)}
              placeholder={emailCfg.password_configured ? `Vaulted (${emailCfg.masked_password || '***'}) — enter to replace` : 'SMTP App Password (vaulted)'}
              className="p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100"
            />
            <input
              value={emailCfg.from_address}
              onChange={(e) => setEmailCfg({ ...emailCfg, from_address: e.target.value })}
              placeholder="From address (e.g. alerts@example.com)"
              className="p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100"
            />
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <input
              value={emailCfg.default_recipient}
              onChange={(e) => setEmailCfg({ ...emailCfg, default_recipient: e.target.value })}
              placeholder="Default Recipient Mail ID (optional)"
              className="md:col-span-2 p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100"
            />
            <select
              value={emailCfg.default_format}
              onChange={(e) => setEmailCfg({ ...emailCfg, default_format: e.target.value as 'html' | 'docx' | 'pdf' | 'json' })}
              className="p-2 rounded bg-[#101010] border border-zinc-800 text-zinc-100 uppercase"
            >
              <option value="html">Auto Format: HTML</option>
              <option value="docx">Auto Format: DOCX</option>
              <option value="pdf">Auto Format: PDF</option>
              <option value="json">Auto Format: JSON</option>
            </select>
          </div>
          <label className="flex items-center gap-2 text-zinc-300">
            <input
              type="checkbox"
              checked={emailCfg.auto_send_on_scan_complete}
              onChange={(e) => setEmailCfg({ ...emailCfg, auto_send_on_scan_complete: e.target.checked })}
            />
            Automatically email redacted report to default recipient when a scan finishes (optional)
          </label>
          <div className="flex flex-wrap gap-2 items-center">
            <button
              type="button"
              onClick={async () => {
                setErr('')
                setEmailTestOut('')
                try {
                  const saved = await api.updateEmailConfig({
                    enabled: emailCfg.enabled,
                    smtp_host: emailCfg.smtp_host,
                    smtp_port: emailCfg.smtp_port,
                    security_mode: emailCfg.security_mode,
                    smtp_username: emailCfg.smtp_username,
                    smtp_password: smtpPasswordInput || undefined,
                    from_address: emailCfg.from_address,
                    default_recipient: emailCfg.default_recipient,
                    auto_send_on_scan_complete: emailCfg.auto_send_on_scan_complete,
                    default_format: emailCfg.default_format,
                  })
                  setEmailCfg(saved)
                  setSmtpPasswordInput('')
                  setMsg('Saved optional SMTP email configuration.')
                } catch (e) {
                  setErr((e as Error).message)
                }
              }}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-emerald-700 hover:bg-emerald-600 text-white font-semibold"
            >
              <Save className="w-3.5 h-3.5" /> Save SMTP Settings
            </button>
            <button
              type="button"
              onClick={async () => {
                setEmailTestOut('Testing...')
                const res = await api.testEmailConnection()
                setEmailTestOut(res.ok ? `SMTP OK: ${res.response}` : `SMTP Error: ${res.error}`)
              }}
              className="px-3 py-1.5 rounded bg-[#101010] border border-zinc-700 text-zinc-200 hover:border-cyan-500"
            >
              Test SMTP Connection
            </button>
            {emailCfg.password_configured && (
              <button
                type="button"
                onClick={async () => {
                  const updated = await api.clearEmailPassword()
                  setEmailCfg(updated)
                  setMsg('Cleared vaulted SMTP password.')
                }}
                className="px-3 py-1.5 rounded bg-red-950/60 border border-red-800 text-red-200"
              >
                Clear Password
              </button>
            )}
            {emailTestOut && <span className={emailTestOut.startsWith('SMTP OK') ? 'text-emerald-300' : 'text-amber-300'}>{emailTestOut}</span>}
          </div>
        </div>
      )}
    </div>
  )
}
