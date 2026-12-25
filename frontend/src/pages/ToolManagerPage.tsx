import { useEffect, useState } from 'react'
import { ArrowUpCircle, CheckCircle2, Container, Download, DownloadCloud, Eye, EyeOff, HelpCircle, KeyRound, RefreshCw, RotateCcw, Search, Shield, Terminal, XCircle } from 'lucide-react'
import { api } from '../api/client'
import type { BurpConfig, DockerStatus, ToolsSummary } from '../types'

const CATEGORY_FILTERS = [
  'all', 'network', 'web', 'api', 'cloud', 'dns', 'tls', 'reconnaissance', 'active_directory', 'brute_force', 'reporting',
]

export function ToolManagerPage({
  onOpenHelp,
  onNavigate,
}: {
  onOpenHelp?: (tool: string) => void
  onNavigate?: (tab: string) => void
}) {
  const [summary, setSummary] = useState<ToolsSummary | null>(null)
  const [dockerStatus, setDockerStatus] = useState<DockerStatus | null>(null)
  const [burpCfg, setBurpCfg] = useState<BurpConfig | null>(null)
  const [selectedContainer, setSelectedContainer] = useState('')
  const [containerLogs, setContainerLogs] = useState('')
  const [categoryFilter, setCategoryFilter] = useState('all')
  const [searchQuery, setSearchQuery] = useState('')
  const [loading, setLoading] = useState(false)
  const [updating, setUpdating] = useState(false)
  const [busyTool, setBusyTool] = useState<{ name: string; action: 'install' | 'update' } | null>(null)
  const [updateMsg, setUpdateMsg] = useState('')
  const [updateTone, setUpdateTone] = useState<'ok' | 'warn' | 'err'>('ok')
  const [wpStatus, setWpStatus] = useState<{ configured: boolean; key_preview: string; valid?: boolean; error?: string } | null>(null)
  const [wpInput, setWpInput] = useState('')
  const [wpShow, setWpShow] = useState(false)

  const load = async (envProbes = true) => {
    setLoading(true)
    try {
      const [ts, ds, bc, wk] = await Promise.all([
        api.checkTools(envProbes),
        api.getDockerStatus(),
        api.getBurpConfig(),
        api.getWpscanKeyStatus().catch(() => null),
      ])
      setSummary(ts)
      setDockerStatus(ds)
      setBurpCfg(bc)
      setWpStatus(wk)
      if (!selectedContainer && ds.containers[0]) {
        setSelectedContainer(ds.containers[0].name)
      }
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load(true)
  }, [])

  useEffect(() => {
    if (!selectedContainer) return
    api.getDockerLogs(selectedContainer).then((r) => setContainerLogs(r.logs || r.error || '')).catch(() => {})
  }, [selectedContainer, dockerStatus])

  const filteredTools = (summary?.tools || []).filter((t) => {
    const matchCat = categoryFilter === 'all' || t.category === categoryFilter || (t.categories || []).includes(categoryFilter)
    const q = searchQuery.trim().toLowerCase()
    const matchQ = !q || t.name.toLowerCase().includes(q) || t.display_name.toLowerCase().includes(q) || t.description.toLowerCase().includes(q)
    return matchCat && matchQ
  })

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-zinc-100">Tool Manager, Help &amp; Docker Infrastructure</h1>
          <p className="text-xs text-zinc-400">
            Manage {(summary?.tools || []).length || 41} integrated tools, inspect live CLI `--help` documentation, toggle tool participation, and monitor Docker workers.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            onClick={() => load(true)}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded bg-cyan-600 hover:bg-cyan-500 text-xs font-semibold text-black"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} /> Check All Tools
          </button>
          <button
            onClick={async () => {
              setUpdating(true)
              setUpdateMsg('')
              try {
                const res = await api.updateTools(undefined, Boolean(dockerStatus?.docker_available))
                setUpdateTone('ok')
                setUpdateMsg(`Completed in ${res.mode} mode. Log: ${res.log_file}`)
                await load(true)
              } catch (e) {
                setUpdateTone('err')
                setUpdateMsg(`Update error: ${(e as Error).message}`)
              } finally {
                setUpdating(false)
              }
            }}
            disabled={updating}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded bg-[#101010] hover:bg-zinc-900 border border-zinc-700 text-xs font-semibold text-emerald-400"
          >
            <DownloadCloud className="w-3.5 h-3.5" /> {updating ? 'Updating...' : 'Update Eligible Tools'}
          </button>
        </div>
      </div>

      {updateMsg && (
        <div
          className={`p-3 rounded border text-xs ${
            updateTone === 'err'
              ? 'border-red-800 bg-red-950/30 text-red-300'
              : updateTone === 'warn'
                ? 'border-amber-800 bg-amber-950/30 text-amber-200'
                : 'border-emerald-800 bg-emerald-950/30 text-emerald-300'
          }`}
        >
          {updateMsg}
        </div>
      )}

      {summary && (
        <>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
            <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-4 space-y-2">
              <h2 className="text-sm font-semibold text-zinc-100">Platform &amp; Bundled Wordlists ({summary.wordlists_count ?? 0})</h2>
              <div><strong className="text-zinc-300">Host OS:</strong> {summary.platform} &bull; <strong className="text-zinc-300">Source:</strong> {summary.wordlist.source || 'none'}</div>
              <div className="break-all font-mono text-[11px] text-cyan-300">{summary.wordlist.path || 'Not found'}</div>
            </div>

            <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-4 space-y-2">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-zinc-100 flex items-center gap-1.5">
                  <Shield className="w-4 h-4 text-amber-400" /> Burp Suite Integration
                </h2>
                <span className={`px-2 py-0.5 rounded border text-[10px] ${
                  burpCfg?.enabled ? 'bg-emerald-950/60 border-emerald-600 text-emerald-300' : 'bg-[#050505] border-zinc-700 text-zinc-400'
                }`}>
                  {burpCfg?.enabled ? 'ENABLED' : 'DISABLED'}
                </span>
              </div>
              <div className="text-zinc-400">
                Proxy: <span className="font-mono text-zinc-200">{burpCfg?.proxy_host}:{burpCfg?.proxy_port}</span>
                {burpCfg?.detected_install?.installed && ` | ${burpCfg.detected_install.edition} v${burpCfg.detected_install.version}`}
              </div>
              <div className="flex gap-2">
                <button
                  onClick={() => onNavigate?.('burp')}
                  className="px-2.5 py-1 rounded bg-[#101010] border border-zinc-700 text-cyan-300"
                >
                  Configure Burp Bridge
                </button>
                <button
                  onClick={() => onOpenHelp?.('burpsuite')}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#101010] border border-zinc-700 text-zinc-200"
                >
                  <HelpCircle className="w-3 h-3 text-cyan-400" /> Help
                </button>
              </div>
            </div>

            <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-4 space-y-1.5">
              <h2 className="text-sm font-semibold text-zinc-100">Built-in Core Engines</h2>
              <div className="text-zinc-400">
                ScopeEngine, 30+ Protocol NetworkAssessor, All-Port WebAssessor, ApiAssessor, JS/TS Analyzer, PathPlunderer v4.3, EndpointGalaxy v4.12.0, Deterministic Severity Engine, HTML/DOCX/PDF Reports.
              </div>
            </div>
          </div>

          {/* Secure WPScan API Key Vault Card */}
          <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-4 space-y-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-semibold text-zinc-100">
                <KeyRound className="w-4 h-4 text-cyan-400" /> WPScan API Key (SecretVault Protected)
              </div>
              <div className="text-[11px]">
                Status:{' '}
                {wpStatus?.configured ? (
                  <span className="text-emerald-300 font-mono">
                    Configured ({wpStatus.key_preview}){wpStatus.valid === true ? ' • Verified' : wpStatus.valid === false ? ' • Validation Failed' : ''}
                  </span>
                ) : (
                  <span className="text-zinc-500">Not Configured</span>
                )}
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative flex-1 min-w-[220px]">
                <input
                  type={wpShow ? 'text' : 'password'}
                  value={wpInput}
                  onChange={(e) => setWpInput(e.target.value)}
                  placeholder="Enter WPScan API Token (stored masked in OS vault, never logged or exported)"
                  className="w-full p-2 pr-9 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100"
                />
                <button
                  type="button"
                  onClick={() => setWpShow(!wpShow)}
                  aria-label="Toggle WPScan API key visibility"
                  className="absolute right-2.5 top-2 text-zinc-400 hover:text-zinc-200"
                >
                  {wpShow ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                </button>
              </div>
              <button
                onClick={async () => {
                  if (!wpInput.trim()) return
                  const r = await api.setWpscanKey(wpInput.trim())
                  setWpStatus(r)
                  setWpInput('')
                  setUpdateMsg('WPScan API key stored securely in vault.')
                }}
                className="px-3 py-2 rounded bg-cyan-600 hover:bg-cyan-500 font-semibold text-black"
              >
                Save Key
              </button>
              <button
                disabled={!wpStatus?.configured}
                onClick={async () => {
                  const r = await api.testWpscanKey()
                  setWpStatus(r)
                  setUpdateMsg(r.valid ? 'WPScan API key verified.' : `WPScan validation: ${r.error || 'invalid key'}`)
                }}
                className="px-3 py-2 rounded bg-[#101010] border border-zinc-700 text-zinc-200 disabled:opacity-40"
              >
                Validate Key
              </button>
              {wpStatus?.configured && (
                <button
                  onClick={async () => {
                    const r = await api.deleteWpscanKey()
                    setWpStatus({ configured: r.configured, key_preview: '' })
                    setUpdateMsg('WPScan API key cleared from vault.')
                  }}
                  className="px-3 py-2 rounded bg-red-950/70 border border-red-800 text-red-200"
                >
                  Delete Key
                </button>
              )}
            </div>
          </div>

          <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-4 space-y-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap gap-1.5">
                {CATEGORY_FILTERS.map((cat) => (
                  <button
                    key={cat}
                    onClick={() => setCategoryFilter(cat)}
                    className={`px-2.5 py-1 rounded border text-[11px] uppercase ${
                      categoryFilter === cat
                        ? 'bg-cyan-950/60 border-cyan-500 text-cyan-300 font-semibold'
                        : 'bg-[#050505] border-zinc-800 text-zinc-400 hover:text-zinc-200'
                    }`}
                  >
                    {cat.replace('_', ' ')}
                  </button>
                ))}
              </div>
              <div className="relative w-64">
                <Search className="w-3.5 h-3.5 text-zinc-500 absolute left-2.5 top-2" />
                <input
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Search tools by name or purpose..."
                  className="w-full pl-8 pr-3 py-1.5 rounded bg-[#050505] border border-zinc-800 text-zinc-100 focus:border-cyan-500 outline-none"
                />
              </div>
            </div>

            <div className="overflow-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-[#050505] text-zinc-400 border-b border-zinc-800">
                  <tr>
                    <th className="p-3">Tool &amp; Category</th>
                    <th className="p-3">Status &amp; Health</th>
                    <th className="p-3">Version / Updates</th>
                    <th className="p-3">Docker / Kali WSL</th>
                    <th className="p-3">Execution &amp; Errors</th>
                    <th className="p-3">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-800/70">
                  {filteredTools.map((t) => (
                    <tr key={t.name} className="hover:bg-[#101010]">
                      <td className="p-3 max-w-xs">
                        <div className="flex items-center gap-1.5 flex-wrap">
                          <span className="font-semibold text-zinc-100">{t.display_name}</span>
                          <span className="px-1.5 py-0.5 rounded bg-black border border-zinc-800 text-[10px] uppercase text-cyan-400">
                            {(t.category || 'tool').replace('_', ' ')}
                          </span>
                        </div>
                        <div className="text-[11px] text-zinc-400 mt-0.5">{t.description}</div>
                        <div className="text-[10px] font-mono text-zinc-500 mt-0.5 break-all">{t.executable_path || 'Not locally attached'}</div>
                      </td>
                      <td className="p-3">
                        {t.installed ? (
                          <span className="inline-flex items-center gap-1 text-emerald-400 font-medium">
                            <CheckCircle2 className="w-3.5 h-3.5" /> {t.health_status || 'healthy'}
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 text-amber-400 font-medium">
                            <XCircle className="w-3.5 h-3.5" /> Missing
                          </span>
                        )}
                        <div className="text-[10px] text-zinc-500 mt-0.5">{t.install_method || '-'} &bull; Risk: {t.risk_classification || 'low'}</div>
                      </td>
                      <td className="p-3 font-mono text-zinc-300">
                        <div>{t.version || '-'}</div>
                        <div className="text-[10px] text-zinc-500">Pinned: {t.pinned_verified_version || t.latest_known_version}</div>
                        {t.update_available && <span className="text-[10px] text-amber-400">Update available</span>}
                      </td>
                      <td className="p-3 text-[11px]">
                        <div className={t.docker_available ? 'text-emerald-400' : 'text-zinc-400'}>
                          Docker: {t.docker_available ? 'Running' : t.docker_image_service === 'external' ? 'External' : t.docker_image_service ? `${t.docker_image_service} (not found)` : 'Host only'}
                        </div>
                        <div className={t.kali_wsl_available ? 'text-cyan-400' : 'text-zinc-500'}>
                          Kali WSL: {t.kali_wsl_available === true ? 'Installed' : t.kali_wsl_available === false ? 'Not installed' : '-'}
                        </div>
                      </td>
                      <td className="p-3 text-[11px] max-w-[200px]">
                        {t.last_execution ? (
                          <div>
                            <div className={t.last_status === 'failed' ? 'text-red-400' : 'text-emerald-400'}>
                              {t.last_status || 'ran'} ({t.last_execution.slice(0, 16).replace('T', ' ')})
                            </div>
                            {t.last_error && <div className="text-red-300 truncate">{t.last_error}</div>}
                          </div>
                        ) : (
                          <span className="text-zinc-500">Not executed yet</span>
                        )}
                      </td>
                      <td className="p-3">
                        <div className="flex flex-wrap items-center gap-1.5">
                          {!t.installed && (
                            <button
                              type="button"
                              disabled={busyTool !== null}
                              onClick={async () => {
                                setBusyTool({ name: t.name, action: 'install' })
                                setUpdateMsg('')
                                try {
                                  const r = await api.installTool(t.name)
                                  setUpdateTone(r.status === 'failed' ? 'err' : r.status === 'manual_required' ? 'warn' : 'ok')
                                  setUpdateMsg(r.detail)
                                  await load(true)
                                } catch (e) {
                                  setUpdateTone('err')
                                  setUpdateMsg(`Install failed for ${t.display_name}: ${(e as Error).message}`)
                                } finally {
                                  setBusyTool(null)
                                }
                              }}
                              className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-[11px] font-semibold text-black"
                              title={`Install ${t.display_name}`}
                            >
                              {busyTool?.name === t.name && busyTool.action === 'install' ? (
                                <RefreshCw className="w-3 h-3 animate-spin" />
                              ) : (
                                <Download className="w-3 h-3" />
                              )}
                              {busyTool?.name === t.name && busyTool.action === 'install' ? 'Installing...' : 'Install'}
                            </button>
                          )}
                          {t.installed && t.update_available && t.install_method !== 'bundled_module' && (
                            <button
                              type="button"
                              disabled={busyTool !== null}
                              onClick={async () => {
                                setBusyTool({ name: t.name, action: 'update' })
                                setUpdateMsg('')
                                try {
                                  const r = await api.updateTool(t.name)
                                  setUpdateTone(r.status === 'failed' ? 'err' : r.status === 'manual_required' || r.status === 'up_to_date' ? 'warn' : 'ok')
                                  setUpdateMsg(r.detail)
                                  await load(true)
                                } catch (e) {
                                  setUpdateTone('err')
                                  setUpdateMsg(`Update failed for ${t.display_name}: ${(e as Error).message}`)
                                } finally {
                                  setBusyTool(null)
                                }
                              }}
                              className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-amber-500 hover:bg-amber-400 disabled:opacity-50 text-[11px] font-semibold text-black"
                              title={`Update ${t.display_name} (pinned: ${t.pinned_verified_version || t.latest_known_version})`}
                            >
                              {busyTool?.name === t.name && busyTool.action === 'update' ? (
                                <RefreshCw className="w-3 h-3 animate-spin" />
                              ) : (
                                <ArrowUpCircle className="w-3 h-3" />
                              )}
                              {busyTool?.name === t.name && busyTool.action === 'update' ? 'Updating...' : 'Update'}
                            </button>
                          )}
                          <button
                            onClick={() => onOpenHelp?.(t.name)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#101010] hover:bg-zinc-900 border border-zinc-700 text-cyan-300"
                          >
                            <HelpCircle className="w-3 h-3" /> Help
                          </button>
                          <button
                            onClick={() => api.toggleTool(t.name, !(t.enabled ?? true)).then(() => load(false))}
                            className={`px-2 py-1 rounded border text-[10px] font-semibold ${
                              t.enabled ?? true
                                ? 'bg-emerald-950/60 border-emerald-700 text-emerald-300'
                                : 'bg-red-950/50 border-red-800 text-red-300'
                            }`}
                          >
                            {(t.enabled ?? true) ? 'Enabled' : 'Disabled'}
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}

      {/* Embedded Docker Containers Health & Logs */}
      {dockerStatus && (
        <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-4 space-y-3 text-xs">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 font-semibold text-zinc-100">
              <Container className="w-4 h-4 text-violet-400" />
              Docker Compose Cluster ({dockerStatus.docker_available ? 'Connected' : 'Unavailable'})
            </div>
            <span className="text-zinc-400">
              CPU: {dockerStatus.resources.cpu_percent}% &bull; RAM: {dockerStatus.resources.memory_used_gb}/{dockerStatus.resources.memory_total_gb} GB
            </span>
          </div>
          {dockerStatus.error && (
            <div className="p-3 rounded border border-amber-800/60 bg-amber-950/30 text-amber-200">{dockerStatus.error}</div>
          )}
          {dockerStatus.containers.length > 0 && (
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
              <div className="lg:col-span-5 bg-[#050505] border border-zinc-800 rounded overflow-auto">
                <table className="w-full text-left text-xs">
                  <thead className="bg-[#101010] text-zinc-400 border-b border-zinc-800">
                    <tr><th className="p-2.5">Service</th><th className="p-2.5">State</th><th className="p-2.5">Action</th></tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-800">
                    {dockerStatus.containers.map((c) => (
                      <tr
                        key={c.id}
                        onClick={() => setSelectedContainer(c.name)}
                        className={`cursor-pointer hover:bg-[#101010] ${selectedContainer === c.name ? 'bg-cyan-950/25' : ''}`}
                      >
                        <td className="p-2.5"><div className="font-semibold text-zinc-200">{c.service}</div><div className="text-[10px] text-zinc-500">{c.name}</div></td>
                        <td className="p-2.5 text-emerald-400">{c.status} ({c.health})</td>
                        <td className="p-2.5" onClick={(e) => e.stopPropagation()}>
                          <button
                            onClick={() => api.restartDockerContainer(c.name).then(() => load(false))}
                            className="inline-flex items-center gap-1 px-2 py-1 rounded bg-[#101010] border border-zinc-700 text-zinc-200"
                          >
                            <RotateCcw className="w-3 h-3" /> Restart
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div className="lg:col-span-7 bg-[#050505] border border-zinc-800 rounded p-3 flex flex-col">
                <div className="flex items-center gap-1.5 text-zinc-300 font-semibold mb-2">
                  <Terminal className="w-3.5 h-3.5 text-cyan-400" /> Container Logs: {selectedContainer || 'none'}
                </div>
                <pre className="text-[11px] font-mono text-zinc-300 max-h-60 overflow-auto whitespace-pre-wrap">
                  {containerLogs || '(no logs available)'}
                </pre>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
