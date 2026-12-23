import { useEffect, useState } from 'react'
import { AlertTriangle, HelpCircle, Lock, Play } from 'lucide-react'
import { api } from '../api/client'
import { CommandPreviewPanel, NoProjectBanner, ProjectProfileToolbar, ToolPresetOverrideBox } from '../components/AssessmentWidgets'
import { TaskStatusBadge } from '../components/Badges'
import type { ScanTask } from '../types'

export function BruteForcePage({
  selectedProjectId,
  onSelectProject,
  onLaunched,
  onOpenHelp,
}: {
  selectedProjectId: string
  onSelectProject: (id: string) => void
  onLaunched: () => void
  onOpenHelp?: (tool: string) => void
}) {
  const [showChecklist, setShowChecklist] = useState(false)
  const [bfTarget, setBfTarget] = useState('')
  const [bfOperation, setBfOperation] = useState<'directory_discovery' | 'subdomain_wordlist' | 'xmlrpc_posture' | 'auth_posture'>('directory_discovery')
  const [bfToolPref, setBfToolPref] = useState<'auto' | 'pathplunderer' | 'gobuster' | 'feroxbuster' | 'builtin'>('auto')
  const [bfWordlist, setBfWordlist] = useState('common.txt')
  const [bfRate, setBfRate] = useState(2)
  const [bfConcurrency, setBfConcurrency] = useState(2)
  const [bfApproval, setBfApproval] = useState(false)
  const [customToolArgs, setCustomToolArgs] = useState<Record<string, string>>({})
  const [history, setHistory] = useState<ScanTask[]>([])
  const [err, setErr] = useState('')

  const loadHistory = async () => {
    try {
      const tasks = await api.listTasks(selectedProjectId || undefined)
      setHistory(tasks.filter((t) => t.mode.startsWith('bruteforce') || t.mode === 'auth_posture'))
    } catch {
      // ignore
    }
  }

  useEffect(() => {
    loadHistory()
  }, [selectedProjectId])

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-zinc-100">Brute Force &amp; Content Discovery Module</h1>
          <p className="text-xs text-zinc-400">
            Rate-governed directory discovery (PathPlunderer v4.3 + Gobuster/Feroxbuster fallback) plus explicitly approval-gated wordlist/posture operations.
          </p>
        </div>
        <ProjectProfileToolbar
          selectedProjectId={selectedProjectId}
          onSelectProject={onSelectProject}
          showChecklist={showChecklist}
          onToggleChecklist={() => setShowChecklist(!showChecklist)}
        />
      </div>

      <div className="p-3.5 rounded-lg border border-amber-700/70 bg-amber-950/30 text-amber-200 flex items-start gap-2.5 text-xs">
        <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-amber-400" />
        <div>
          <strong>Safety &amp; Authorization Guardrail:</strong> Automated credential brute-forcing (Hydra, Medusa, credential stuffing, and XML-RPC password attacks) is strictly disabled by FlawHawk safety policy. Only directory discovery starts automatically; Subdomain wordlist, XML-RPC exposure, and authentication transport posture require explicit operator approval below.
        </div>
      </div>

      {err && <div className="p-3 rounded border border-red-700/70 bg-red-950/50 text-red-300 text-xs">{err}</div>}

      <NoProjectBanner selectedProjectId={selectedProjectId} />

      <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-5 space-y-4 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Lock className="w-4 h-4 text-amber-400" />
            <h2 className="text-sm font-semibold text-zinc-100">Execution Configuration &amp; Safeguards</h2>
          </div>
          {onOpenHelp && (
            <div className="flex flex-wrap gap-1.5">
              {['pathplunderer', 'gobuster', 'feroxbuster', 'hydra', 'medusa'].map((tool) => (
                <button
                  key={tool}
                  type="button"
                  onClick={() => onOpenHelp(tool)}
                  className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#101010] border border-zinc-800 hover:border-cyan-600/60 text-zinc-300 hover:text-cyan-300"
                >
                  <HelpCircle className="w-3 h-3" /> {tool}
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
          <div>
            <label className="block text-zinc-400 mb-1">Target URL or Domain</label>
            <input value={bfTarget} onChange={(e) => setBfTarget(e.target.value)} placeholder="http://127.0.0.1:8080" className="w-full p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100" />
          </div>
          <div>
            <label className="block text-zinc-400 mb-1">Operation Mode</label>
            <select value={bfOperation} onChange={(e) => setBfOperation(e.target.value as typeof bfOperation)} className="w-full p-2 rounded bg-[#101010] border border-zinc-800 text-zinc-100">
              <option value="directory_discovery">Directory Discovery (PathPlunderer → Fallback)</option>
              <option value="subdomain_wordlist">Subdomain Wordlist Enumeration (Approval Required)</option>
              <option value="xmlrpc_posture">XML-RPC Exposure &amp; Config Check (Approval Required)</option>
              <option value="auth_posture">Auth Transport &amp; Session Posture (Approval Required)</option>
            </select>
          </div>
          <div>
            <label className="block text-zinc-400 mb-1">Tool Preference</label>
            <select value={bfToolPref} onChange={(e) => setBfToolPref(e.target.value as typeof bfToolPref)} className="w-full p-2 rounded bg-[#101010] border border-zinc-800 text-zinc-100">
              <option value="auto">Auto (PathPlunderer → Gobuster → Feroxbuster)</option>
              <option value="pathplunderer">PathPlunderer v4.3 (Bundled)</option>
              <option value="gobuster">Gobuster</option>
              <option value="feroxbuster">Feroxbuster</option>
              <option value="builtin">Built-in Rate-Limited</option>
            </select>
          </div>
          <div>
            <label className="block text-zinc-400 mb-1">Bundled Wordlist (<code>common.txt</code> or <code>routes.kite</code>)</label>
            <div className="flex gap-1.5">
              <input value={bfWordlist} onChange={(e) => setBfWordlist(e.target.value)} className="flex-1 p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100" />
              <button type="button" onClick={() => setBfWordlist('common.txt')} className="px-2 py-1 rounded bg-[#101010] border border-zinc-800 text-[10px] text-zinc-300">common.txt</button>
              <button type="button" onClick={() => setBfWordlist('routes.kite')} className="px-2 py-1 rounded bg-[#101010] border border-zinc-800 text-[10px] text-cyan-300">routes.kite</button>
              <button type="button" onClick={() => setBfWordlist('routes-small.kite')} className="px-2 py-1 rounded bg-[#101010] border border-zinc-800 text-[10px] text-cyan-300">routes-small.kite</button>
              <button type="button" onClick={() => setBfWordlist('routes-large.kite')} className="px-2 py-1 rounded bg-[#101010] border border-zinc-800 text-[10px] text-violet-300">routes-large.kite</button>
            </div>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className="block text-zinc-400 mb-1">Conservative Rate Limit (req/s): {bfRate}</label>
            <input type="range" min={1} max={20} value={bfRate} onChange={(e) => setBfRate(Number(e.target.value))} className="w-full accent-cyan-500" />
          </div>
          <div>
            <label className="block text-zinc-400 mb-1">Worker Concurrency (Auto-throttled on 429/5xx): {bfConcurrency}</label>
            <input type="range" min={1} max={8} value={bfConcurrency} onChange={(e) => setBfConcurrency(Number(e.target.value))} className="w-full accent-cyan-500" />
          </div>
        </div>

        {bfOperation !== 'directory_discovery' && (
          <label className="flex items-center gap-2 text-amber-300 font-medium cursor-pointer">
            <input type="checkbox" checked={bfApproval} onChange={(e) => setBfApproval(e.target.checked)} className="accent-amber-500" />
            Explicit Operator Approval: Target is explicitly authorized for {bfOperation.replace(/_/g, ' ')} checks.
          </label>
        )}

        <ToolPresetOverrideBox
          tools={
            bfToolPref === 'auto'
              ? ['pathplunderer', 'gobuster', 'feroxbuster', 'kiterunner']
              : [bfToolPref === 'builtin' ? 'pathplunderer' : bfToolPref, 'kiterunner']
          }
          selectedProjectId={selectedProjectId}
          defaultTarget={bfTarget || 'http://127.0.0.1:8080'}
          customToolArgs={customToolArgs}
          onChangeCustomToolArgs={setCustomToolArgs}
          onOpenHelp={onOpenHelp}
        />

        <button
          disabled={!selectedProjectId}
          onClick={async () => {
            setErr('')
            try {
              await api.launchBruteForceModule({
                project_id: selectedProjectId,
                target_url: bfTarget,
                operation: bfOperation,
                tool_preference: bfToolPref,
                wordlist_name: bfWordlist,
                rate_limit_rps: bfRate,
                concurrency: bfConcurrency,
                explicit_approval: bfApproval,
                custom_tool_args: customToolArgs,
              })
              await loadHistory()
              onLaunched()
            } catch (e) {
              setErr((e as Error).message)
            }
          }}
          className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-amber-500 hover:bg-amber-400 disabled:opacity-50 font-semibold text-black"
        >
          <Play className="w-3.5 h-3.5" /> Execute Content Discovery / Posture Job
        </button>
      </div>

      {/* Brute Force / Discovery Task History */}
      <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg overflow-auto">
        <div className="p-3.5 border-b border-zinc-800 flex items-center justify-between">
          <h3 className="text-sm font-semibold text-zinc-100">Module Task History</h3>
          <button onClick={loadHistory} className="text-xs text-cyan-400 hover:underline">Refresh</button>
        </div>
        <table className="w-full text-left text-xs">
          <thead className="bg-[#050505] text-zinc-400 border-b border-zinc-800">
            <tr>
              <th className="p-3">Task ID</th>
              <th className="p-3">Operation</th>
              <th className="p-3">Target</th>
              <th className="p-3">Tool</th>
              <th className="p-3">URLs / Findings</th>
              <th className="p-3">Status</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-zinc-800/70">
            {history.length === 0 ? (
              <tr><td colSpan={6} className="p-5 text-center text-zinc-500">No Brute Force / Content Discovery runs recorded yet.</td></tr>
            ) : (
              history.map((h) => (
                <tr key={h.id} className="hover:bg-[#101010]">
                  <td className="p-3 font-mono text-zinc-400">{h.id}</td>
                  <td className="p-3 text-zinc-200">{h.operation}</td>
                  <td className="p-3 font-mono text-cyan-300">{h.target}</td>
                  <td className="p-3 text-zinc-300">{h.tool}</td>
                  <td className="p-3 text-zinc-300">{h.urls_discovered} URLs / {h.findings_discovered} Findings</td>
                  <td className="p-3"><TaskStatusBadge status={h.status} /></td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      <CommandPreviewPanel selectedProjectId={selectedProjectId} defaultTool="pathplunderer" defaultTarget="http://127.0.0.1:8080" onOpenHelp={onOpenHelp} />
    </div>
  )
}
