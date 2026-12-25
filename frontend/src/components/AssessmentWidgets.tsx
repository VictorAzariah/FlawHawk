import { useEffect, useState } from 'react'
import { AlertTriangle, CheckSquare, HelpCircle, ShieldAlert, Sliders, Terminal } from 'lucide-react'
import { api } from '../api/client'
import type { ChecklistItem, Project, RiskLevel, RiskPlanSummary, ScanProfile, ToolPresetItem } from '../types'

export function NoProjectBanner({ selectedProjectId }: { selectedProjectId: string }) {
  if (selectedProjectId) return null
  return (
    <div className="p-3 rounded-lg border border-amber-700/70 bg-amber-950/35 text-amber-200 text-xs flex items-center gap-2">
      <AlertTriangle className="w-4 h-4 shrink-0 text-amber-400" />
      <span>
        Create or select an authorized assessment <strong>Project</strong> above before validating targets or launching a scan.
      </span>
    </div>
  )
}

export function ProjectProfileToolbar({
  selectedProjectId,
  onSelectProject,
  onProfileSelected,
  showChecklist,
  onToggleChecklist,
}: {
  selectedProjectId: string
  onSelectProject: (id: string) => void
  onProfileSelected?: (p: ScanProfile) => void
  showChecklist: boolean
  onToggleChecklist: () => void
}) {
  const [projects, setProjects] = useState<Project[]>([])
  const [profiles, setProfiles] = useState<ScanProfile[]>([])
  const [selectedProfileId, setSelectedProfileId] = useState('')

  useEffect(() => {
    api.listProjects().then((list) => {
      setProjects(list)
      if (!selectedProjectId && list[0]) onSelectProject(list[0].id)
    }).catch(() => {})
    api.listProfiles().then(setProfiles).catch(() => {})
  }, [])

  return (
    <div className="flex flex-wrap items-center gap-2">
      <select
        value={selectedProfileId}
        onChange={(e) => {
          setSelectedProfileId(e.target.value)
          const p = profiles.find((x) => x.id === e.target.value)
          if (p && onProfileSelected) onProfileSelected(p)
        }}
        className="px-3 py-1.5 rounded bg-[#101010] border border-zinc-800 text-xs text-zinc-200 focus:border-cyan-500 outline-none"
      >
        <option value="">Load Scan Profile...</option>
        {profiles.map((p) => (
          <option key={p.id} value={p.id}>{p.name}</option>
        ))}
      </select>
      <select
        value={selectedProjectId}
        onChange={(e) => onSelectProject(e.target.value)}
        className="px-3 py-1.5 rounded bg-[#101010] border border-zinc-800 text-xs text-zinc-100 focus:border-cyan-500 outline-none"
      >
        <option value="">Select Project...</option>
        {projects.map((p) => (
          <option key={p.id} value={p.id}>{p.name}</option>
        ))}
      </select>
      <button
        onClick={onToggleChecklist}
        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#101010] hover:bg-zinc-900 border border-zinc-800 text-xs text-zinc-200"
      >
        <CheckSquare className="w-3.5 h-3.5 text-cyan-400" />
        {showChecklist ? 'Hide Checklist' : 'Pre-Scan Checklist'}
      </button>
    </div>
  )
}

export function PreScanChecklistPanel({
  show,
  filterIds,
  onOpenHelp,
}: {
  show: boolean
  filterIds?: string[]
  onOpenHelp?: (tool: string) => void
}) {
  const [checklist, setChecklist] = useState<ChecklistItem[]>([])
  const [checkedTools, setCheckedTools] = useState<Record<string, boolean>>({})

  useEffect(() => {
    api.getChecklist().then((r) => {
      setChecklist(r.checklist)
      const init: Record<string, boolean> = {}
      r.checklist.forEach((c) => {
        init[c.id] = c.default_enabled
      })
      setCheckedTools(init)
    }).catch(() => {})
  }, [])

  if (!show) return null

  const items = filterIds ? checklist.filter((c) => filterIds.includes(c.id)) : checklist

  return (
    <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-4 space-y-2.5 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-sm font-semibold text-zinc-100">Pre-Scan Tool &amp; Safety Checklist</h2>
        <span className="text-[11px] text-zinc-400">Safe low-impact checks selected by default; high-impact modules require separate explicit approval.</span>
      </div>
      {checklist.length === 0 ? (
        <div className="text-zinc-400 text-xs py-2">Loading tool availability and pre-scan safety checklist...</div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
          {items.map((item) => (
            <label
              key={item.id}
              className={`flex items-start gap-2 p-2.5 rounded border cursor-pointer transition ${
                checkedTools[item.id] ? 'bg-cyan-950/25 border-cyan-600/60' : 'bg-[#050505] border-zinc-800/80'
              }`}
            >
              <input
                type="checkbox"
                checked={Boolean(checkedTools[item.id])}
                onChange={(e) => setCheckedTools({ ...checkedTools, [item.id]: e.target.checked })}
                className="mt-0.5 accent-cyan-500"
              />
              <div className="min-w-0 flex-1">
                <div className="font-semibold text-zinc-200 flex flex-wrap items-center justify-between gap-1.5">
                  <span>{item.name}</span>
                  <div className="flex items-center gap-1">
                    {item.requires_separate_approval && (
                      <span className="px-1.5 py-0.5 rounded bg-amber-950/80 text-amber-300 border border-amber-700/60 text-[10px]">
                        Approval Gate
                      </span>
                    )}
                    {onOpenHelp && (
                      <button
                        type="button"
                        onClick={(e) => {
                          e.preventDefault()
                          e.stopPropagation()
                          onOpenHelp(item.tool.replace('flawhawk_', ''))
                        }}
                        className="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded bg-[#101010] border border-zinc-700 text-cyan-300 hover:border-cyan-500 text-[10px]"
                        title="Open tool help"
                      >
                        <HelpCircle className="w-2.5 h-2.5" /> Help
                      </button>
                    )}
                  </div>
                </div>
                <div className="text-[11px] text-zinc-400 mt-0.5">{item.purpose}</div>
                <div className="text-[10px] text-zinc-500 mt-1">
                  {item.available ? `v${item.installed_version}` : 'Missing'} &bull; {item.execution_mode} &bull; Impact: {item.expected_impact}
                </div>
              </div>
            </label>
          ))}
        </div>
      )}
    </div>
  )
}

export function RiskSelectorPanel({
  module,
  riskLevel,
  onChangeRisk,
  approveHighRisk,
  onChangeApproveHighRisk,
}: {
  module: string
  riskLevel: RiskLevel
  onChangeRisk: (r: RiskLevel) => void
  approveHighRisk: boolean
  onChangeApproveHighRisk: (v: boolean) => void
}) {
  const [plan, setPlan] = useState<RiskPlanSummary | null>(null)

  useEffect(() => {
    api.getRiskPlan(module, riskLevel).then(setPlan).catch(() => {})
  }, [module, riskLevel])

  const btns: Array<{ id: RiskLevel; label: string; tone: string }> = [
    { id: 'low', label: 'LOW (Conservative)', tone: 'border-emerald-600/60 bg-emerald-950/35 text-emerald-300' },
    { id: 'medium', label: 'MEDIUM (Comprehensive — Default)', tone: 'border-cyan-600/60 bg-cyan-950/40 text-cyan-300' },
    { id: 'high', label: 'HIGH (Intensive)', tone: 'border-amber-600/70 bg-amber-950/40 text-amber-300' },
  ]

  return (
    <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-4 space-y-2.5 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="font-semibold text-zinc-200 flex items-center gap-1.5">
          <ShieldAlert className="w-4 h-4 text-cyan-400" /> Risk-Based Scan Profile ({module.toUpperCase()})
        </span>
        <div className="flex flex-wrap gap-1.5">
          {btns.map((b) => (
            <button
              key={b.id}
              type="button"
              onClick={() => {
                onChangeRisk(b.id)
                if (b.id !== 'high') onChangeApproveHighRisk(false)
              }}
              className={`px-3 py-1 rounded border text-[11px] font-semibold transition ${
                riskLevel === b.id ? b.tone : 'bg-[#101010] border-zinc-800 text-zinc-400 hover:text-zinc-200'
              }`}
            >
              {b.label}
            </button>
          ))}
        </div>
      </div>
      {plan && (
        <div className="space-y-1.5 text-[11px] text-zinc-300">
          <div>{plan.description}</div>
          <div className="flex flex-wrap gap-3 text-zinc-400">
            <span><strong>Impact:</strong> {plan.operational_impact}</span>
            <span><strong>Nmap:</strong> {plan.nmap_timing} @ {plan.nmap_rate_pps} pps</span>
            <span><strong>Nuclei:</strong> {plan.nuclei_mode} ({plan.nuclei_rate_limit ? `${plan.nuclei_rate_limit} req/s` : 'default (no -rl)'}, excluded: {plan.nuclei_exclude_tags.join(', ')})</span>
          </div>
          <div className="flex flex-wrap gap-1.5 pt-0.5">
            {plan.tools_activated.map((t) => (
              <span key={t} className="px-2 py-0.5 rounded bg-[#101010] border border-zinc-800 text-[10px] font-mono text-cyan-300">
                {t}
              </span>
            ))}
          </div>
        </div>
      )}
      {riskLevel === 'high' && (
        <label className="flex items-start gap-2 p-2.5 rounded border border-amber-700/70 bg-amber-950/35 text-amber-200 cursor-pointer">
          <input
            type="checkbox"
            checked={approveHighRisk}
            onChange={(e) => onChangeApproveHighRisk(e.target.checked)}
            className="mt-0.5 accent-amber-500"
          />
          <span className="inline-flex items-start gap-1.5">
            <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5 text-amber-400" />
            <span>
              <strong>Explicit High-Risk Confirmation Required:</strong> Authorizes intensive non-DoS Nmap vuln/discovery NSE scripts, full non-DoS Nuclei coverage, Kiterunner discovery, and non-destructive SQLi validation against scoped assets.
            </span>
          </span>
        </label>
      )}
    </div>
  )
}

export function ToolPresetOverrideBox({
  tools,
  selectedProjectId,
  defaultTarget = '127.0.0.1',
  customToolArgs,
  onChangeCustomToolArgs,
  onOpenHelp,
  title = 'Advanced Options — Manual Commands for Enabled Tools',
  defaultOpen = false,
}: {
  tools: string[]
  selectedProjectId: string
  defaultTarget?: string
  customToolArgs: Record<string, string>
  onChangeCustomToolArgs: (next: Record<string, string>) => void
  onOpenHelp?: (tool: string) => void
  title?: string
  defaultOpen?: boolean
}) {
  const uniqueTools = Array.from(new Set(tools.filter(Boolean)))
  const [open, setOpen] = useState(defaultOpen)
  const [presetsMap, setPresetsMap] = useState<Record<string, ToolPresetItem[]>>({})
  const [previewMap, setPreviewMap] = useState<Record<string, string>>({})
  const [errMap, setErrMap] = useState<Record<string, string>>({})

  useEffect(() => {
    api.getToolPresets().then((r) => setPresetsMap(r.presets || {})).catch(() => {})
  }, [])

  const overrideCount = uniqueTools.filter((t) => Boolean((customToolArgs[t] || '').trim())).length

  const runPreview = async (tool: string, presetId: string, argsOverride?: string) => {
    setErrMap((prev) => ({ ...prev, [tool]: '' }))
    try {
      const res = await api.previewCommand({
        tool,
        project_id: selectedProjectId || undefined,
        target: defaultTarget,
        preset: presetId,
        custom_args: argsOverride ?? (customToolArgs[tool] || ''),
        options: {},
      })
      setPreviewMap((prev) => ({ ...prev, [tool]: res.command_preview }))
    } catch (e) {
      setErrMap((prev) => ({ ...prev, [tool]: (e as Error).message }))
    }
  }

  return (
    <div className="rounded-lg bg-[#050505] border border-zinc-800/90 text-xs overflow-hidden">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        aria-expanded={open}
        className="w-full px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 hover:bg-[#101010] transition text-left"
      >
        <span className="font-semibold text-zinc-200 flex items-center gap-1.5">
          <Sliders className="w-3.5 h-3.5 text-cyan-400" />
          {title}
          <span className="px-1.5 py-0.5 rounded bg-[#101010] border border-zinc-800 text-[10px] font-mono text-cyan-300">
            {uniqueTools.length} enabled
          </span>
          {overrideCount > 0 && (
            <span className="px-1.5 py-0.5 rounded bg-violet-950/50 border border-violet-700/60 text-[10px] font-mono text-violet-300">
              {overrideCount} custom
            </span>
          )}
        </span>
        <span className="text-[11px] text-cyan-300 font-medium">{open ? 'Hide Options ▲' : 'Configure Per-Tool Commands ▼'}</span>
      </button>

      {open && (
        <div className="p-3.5 pt-2.5 border-t border-zinc-800/80 space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-zinc-400">
            <span>Optional: supply validated CLI flags for each enabled tool below. Shell metacharacters and destructive/DoS/exploit flags are automatically rejected.</span>
            {overrideCount > 0 && (
              <button
                type="button"
                onClick={() => {
                  const next = { ...customToolArgs }
                  uniqueTools.forEach((t) => delete next[t])
                  onChangeCustomToolArgs(next)
                  setPreviewMap({})
                  setErrMap({})
                }}
                className="text-amber-300 hover:underline shrink-0"
              >
                Clear All ({overrideCount})
              </button>
            )}
          </div>

          <div className="space-y-2">
            {uniqueTools.map((tool) => {
              const presets = presetsMap[tool] || []
              const val = customToolArgs[tool] || ''
              return (
                <div key={tool} className="p-2.5 rounded bg-[#0A0A0A] border border-zinc-800/90 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="px-2 py-0.5 rounded bg-cyan-950/50 border border-cyan-700/60 font-mono text-[11px] font-semibold text-cyan-300">
                        {tool}
                      </span>
                      {val.trim() && (
                        <span className="text-[10px] text-violet-300 font-medium">Custom override active</span>
                      )}
                      {presets.map((p) => (
                        <button
                          key={p.id}
                          type="button"
                          title={p.description}
                          onClick={() => {
                            const joined = p.extra_args.join(' ')
                            onChangeCustomToolArgs({ ...customToolArgs, [tool]: joined })
                            runPreview(tool, p.id, joined)
                          }}
                          className="px-2 py-0.5 rounded bg-[#101010] hover:bg-zinc-900 border border-zinc-800 hover:border-cyan-600/60 text-[10px] text-zinc-200"
                        >
                          {p.label}
                        </button>
                      ))}
                    </div>
                    {onOpenHelp && (
                      <button
                        type="button"
                        onClick={() => onOpenHelp(tool === 'endpointgalaxy' ? 'endpoint_galaxy' : tool)}
                        className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#101010] border border-zinc-700 text-[10px] text-cyan-300 hover:border-cyan-500"
                      >
                        <HelpCircle className="w-3 h-3" /> Help
                      </button>
                    )}
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <input
                      value={val}
                      onChange={(e) => onChangeCustomToolArgs({ ...customToolArgs, [tool]: e.target.value })}
                      placeholder={`Optional ${tool} flags (leave blank for FlawHawk defaults)`}
                      aria-label={`Custom flags for ${tool}`}
                      className="flex-1 min-w-[200px] p-1.5 rounded bg-[#050505] border border-zinc-800 font-mono text-[11px] text-zinc-100"
                    />
                    <button
                      type="button"
                      onClick={() => runPreview(tool, 'custom')}
                      className="px-2.5 py-1 rounded bg-[#101010] border border-zinc-700 text-[11px] text-cyan-300 hover:border-cyan-500"
                    >
                      Validate
                    </button>
                  </div>
                  {errMap[tool] && <div className="text-[11px] text-red-400">{errMap[tool]}</div>}
                  {previewMap[tool] && (
                    <pre className="p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-[10px] text-cyan-300 whitespace-pre-wrap break-all">
                      {previewMap[tool]}
                    </pre>
                  )}
                </div>
              )
            })}
          </div>
        </div>
      )}
    </div>
  )
}

export function CommandPreviewPanel({
  selectedProjectId,
  defaultTool = 'nmap',
  defaultTarget = '127.0.0.1',
  onOpenHelp,
}: {
  selectedProjectId: string
  defaultTool?: string
  defaultTarget?: string
  onOpenHelp?: (tool: string) => void
}) {
  const [cmdTool, setCmdTool] = useState(defaultTool)
  const [cmdTarget, setCmdTarget] = useState(defaultTarget)
  const [presetId, setPresetId] = useState('normal')
  const [customArgs, setCustomArgs] = useState('')
  const [presetsMap, setPresetsMap] = useState<Record<string, ToolPresetItem[]>>({})
  const [cmdPreview, setCmdPreview] = useState('')
  const [err, setErr] = useState('')

  useEffect(() => {
    api.getToolPresets().then((r) => setPresetsMap(r.presets || {})).catch(() => {})
  }, [])

  const toolPresets = presetsMap[cmdTool] || []

  const runPreview = async (nextPreset = presetId, nextCustom = customArgs) => {
    setErr('')
    try {
      const res = await api.previewCommand({
        tool: cmdTool,
        project_id: selectedProjectId || undefined,
        target: cmdTarget,
        preset: nextPreset,
        custom_args: nextCustom,
        options: {},
      })
      setCmdPreview(res.command_preview)
    } catch (e) {
      setErr((e as Error).message)
    }
  }

  return (
    <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-4 space-y-3 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 font-semibold text-zinc-200">
          <Terminal className="w-4 h-4 text-cyan-400" /> Validated Custom Tool Command Builder
        </div>
        {toolPresets.length > 0 && (
          <div className="flex flex-wrap gap-1.5">
            {toolPresets.map((p) => (
              <button
                key={p.id}
                type="button"
                title={p.description}
                onClick={() => {
                  const joined = p.extra_args.join(' ')
                  setPresetId(p.id)
                  setCustomArgs(joined)
                  runPreview(p.id, joined)
                }}
                className={`px-2 py-0.5 rounded border text-[11px] ${
                  presetId === p.id
                    ? 'bg-cyan-950/60 border-cyan-500 text-cyan-300'
                    : 'bg-[#101010] border-zinc-800 text-zinc-400 hover:text-zinc-200'
                }`}
              >
                {p.label}
              </button>
            ))}
          </div>
        )}
      </div>
      <div className="flex flex-wrap gap-2">
        <select
          value={cmdTool}
          onChange={(e) => {
            setCmdTool(e.target.value)
            setPresetId('normal')
            setCustomArgs('')
          }}
          className="p-2 rounded bg-[#101010] border border-zinc-800 text-zinc-100"
        >
          <option value="nmap">Nmap</option>
          <option value="pathplunderer">PathPlunderer</option>
          <option value="endpointgalaxy">EndpointGalaxy</option>
          <option value="nuclei">Nuclei (Safe / Standard / CVE)</option>
          <option value="katana">Katana</option>
          <option value="wapiti">Wapiti (Safe Profile)</option>
          <option value="offat">OWASP OFFAT</option>
          <option value="httpx">httpx</option>
          <option value="whatweb">WhatWeb</option>
          <option value="nikto">Nikto</option>
          <option value="testssl">testssl.sh</option>
          <option value="sqlmap">SQLMap (Non-Destructive)</option>
          <option value="ghauri">Ghauri (SQLi Engine)</option>
          <option value="kiterunner">Kiterunner (routes-small / routes-large)</option>
          <option value="arjun">Arjun (Parameters)</option>
          <option value="schemathesis">Schemathesis (OpenAPI Audit)</option>
          <option value="pynt">Pynt (API Security)</option>
          <option value="bloodhound_python">BloodHound Python</option>
          <option value="gcloud">gcloud Storage Sync</option>
          <option value="ssh_audit">ssh-audit</option>
          <option value="sslscan">sslscan</option>
          <option value="dnsx">dnsx</option>
          <option value="subfinder">Subfinder</option>
          <option value="trivy">Trivy</option>
          <option value="gobuster">Gobuster</option>
          <option value="feroxbuster">Feroxbuster</option>
          <option value="zap">OWASP ZAP Baseline</option>
        </select>
        {onOpenHelp && (
          <button
            type="button"
            onClick={() => onOpenHelp(cmdTool === 'endpointgalaxy' ? 'endpoint_galaxy' : cmdTool)}
            className="inline-flex items-center gap-1 px-2.5 py-2 rounded bg-[#101010] border border-zinc-700 text-cyan-300"
          >
            <HelpCircle className="w-3.5 h-3.5" /> Help
          </button>
        )}
        <input
          value={cmdTarget}
          onChange={(e) => setCmdTarget(e.target.value)}
          placeholder="Target"
          className="flex-1 min-w-[160px] p-2 rounded bg-[#101010] border border-zinc-800 font-mono text-zinc-100"
        />
        <input
          value={customArgs}
          onChange={(e) => setCustomArgs(e.target.value)}
          placeholder="Optional flags (e.g. --wayback, -sV -sC, -id CVE-2024-6387)"
          className="flex-1 min-w-[200px] p-2 rounded bg-[#101010] border border-zinc-800 font-mono text-zinc-100"
        />
        <button
          onClick={() => runPreview()}
          className="px-3.5 py-2 rounded bg-[#101010] hover:bg-zinc-900 border border-cyan-600/50 text-cyan-300 font-medium"
        >
          Preview Validated Command
        </button>
      </div>
      {err && <div className="text-red-400">{err}</div>}
      {cmdPreview && (
        <pre className="p-2.5 rounded bg-[#050505] border border-zinc-800 font-mono text-cyan-300 whitespace-pre-wrap break-all">
          {cmdPreview}
        </pre>
      )}
    </div>
  )
}
