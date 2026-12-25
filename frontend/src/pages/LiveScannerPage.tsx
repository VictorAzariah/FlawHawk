import { useEffect, useState } from 'react'
import { HelpCircle, OctagonX, Pause, Play, RotateCcw, SkipForward, Square, Terminal } from 'lucide-react'
import { api } from '../api/client'
import { TaskStatusBadge } from '../components/Badges'
import type { ScanTask } from '../types'

const PIPELINE_STAGES = [
  { key: 'port', label: '1. Port Enum', match: ['phase1', 'tcp', 'udp'] },
  { key: 'service', label: '2. Service ID', match: ['service_enum', 'phase3_service'] },
  { key: 'protocol', label: '3. Protocol Audits', match: ['network_protocol', 'phase3b'] },
  { key: 'webdet', label: '4. All-Port Web Detect', match: ['phase4_web', 'web_service_detect'] },
  { key: 'httpx', label: '5. HTTP Probing', match: ['stage1_http', 'web_config'] },
  { key: 'nuclei', label: '6. Nuclei Safe', match: ['nuclei'] },
  { key: 'path', label: '7. PathPlunderer', match: ['stage3_pathplunderer', 'directory_discovery'] },
  { key: 'katana', label: '8. Katana Crawl', match: ['katana'] },
  { key: 'wapiti', label: '9. Wapiti / OFFAT', match: ['wapiti', 'offat'] },
  { key: 'findings', label: '10. Findings & Evidence', match: ['complete', 'consolidation'] },
]

function formatDurationSec(sec: number): string {
  const s = Math.max(0, Math.floor(sec))
  const m = Math.floor(s / 60)
  const rem = s % 60
  return m > 0 ? `${m}m ${rem}s` : `${rem}s`
}

function formatRate(rate?: number): string {
  const v = Number(rate || 0)
  if (!Number.isFinite(v) || v <= 0) return '0 req/s'
  return `${v >= 10 ? Math.round(v) : v.toFixed(1).replace(/\.0$/, '')} req/s`
}

function formatElapsed(start?: string | null, end?: string | null): string {
  if (!start) return '0s'
  const s = new Date(start).getTime()
  const e = end ? new Date(end).getTime() : Date.now()
  return formatDurationSec((e - s) / 1000)
}

function guessPrimaryTool(rawTool: string): string {
  const first = rawTool.split('+')[0].trim().toLowerCase()
  if (first.includes('nmap')) return 'nmap'
  if (first.includes('katana')) return 'katana'
  if (first.includes('wapiti')) return 'wapiti'
  if (first.includes('offat')) return 'offat'
  if (first.includes('pathplunderer')) return 'pathplunderer'
  if (first.includes('nuclei')) return 'nuclei'
  if (first.includes('endpoint')) return 'endpoint_galaxy'
  if (first.includes('trivy')) return 'trivy'
  return 'nmap'
}

export function LiveScannerPage({
  onOpenHelp,
  onNavigate,
}: {
  onOpenHelp?: (tool: string) => void
  onNavigate?: (tab: string) => void
}) {
  const [tasks, setTasks] = useState<ScanTask[]>([])
  const [selectedTaskId, setSelectedTaskId] = useState<string>('')
  const [logs, setLogs] = useState<Array<{ id: number; timestamp: string; level: string; message: string }>>([])
  const [actionError, setActionError] = useState<string>('')

  const refresh = async () => {
    const list = await api.listTasks()
    setTasks(list)
    if (!selectedTaskId && list[0]) setSelectedTaskId(list[0].id)
  }

  const handleRestartTask = async (taskId: string) => {
    setActionError('')
    try {
      const res = await api.restartTask(taskId)
      if (res.new_task_id) setSelectedTaskId(res.new_task_id)
      await refresh()
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to restart task')
    }
  }

  useEffect(() => {
    refresh()
    const timer = setInterval(refresh, 2500)
    const es = new EventSource('/api/tasks/stream')
    es.onmessage = () => {
      refresh()
    }
    return () => {
      clearInterval(timer)
      es.close()
    }
  }, [])

  useEffect(() => {
    if (!selectedTaskId) return
    api.getTaskLogs(selectedTaskId).then(setLogs).catch(() => {})
  }, [selectedTaskId, tasks])

  const selectedTask = tasks.find((x) => x.id === selectedTaskId)

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-zinc-100">Live Scanner &amp; Multi-Tool Pipeline Telemetry</h1>
          <p className="text-xs text-zinc-400">Real-time execution stages, terminal streams, help inspection, pause/resume, and cancellation.</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button onClick={() => onNavigate?.('vulnerabilities')} className="px-3 py-1.5 rounded bg-[#101010] border border-zinc-700 text-xs text-cyan-300">
            View Findings
          </button>
          <button onClick={() => onNavigate?.('evidence')} className="px-3 py-1.5 rounded bg-[#101010] border border-zinc-700 text-xs text-emerald-300">
            View Evidence
          </button>
          <button onClick={() => api.globalPause().then(refresh)} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-amber-900/60 hover:bg-amber-800 border border-amber-700 text-xs text-amber-200">
            <Pause className="w-3.5 h-3.5" /> Global Pause
          </button>
          <button onClick={() => api.globalResume().then(refresh)} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-emerald-900/60 hover:bg-emerald-800 border border-emerald-700 text-xs text-emerald-200">
            <Play className="w-3.5 h-3.5" /> Resume All
          </button>
          <button onClick={() => api.emergencyStop().then(refresh)} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-red-700 hover:bg-red-600 text-xs font-semibold text-white">
            <OctagonX className="w-3.5 h-3.5" /> Emergency Stop All
          </button>
        </div>
      </div>

      {/* Multi-Tool Execution Pipeline Strip */}
      {actionError && (
        <div className="bg-red-950/60 border border-red-700 text-red-200 text-xs rounded-lg px-3 py-2">
          {actionError}
        </div>
      )}
      <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-3">
        <div className="text-[11px] font-semibold text-zinc-400 uppercase tracking-wider mb-2">
          Execution Pipeline {selectedTask ? `(${selectedTask.phase} • ${selectedTask.status})` : ''}
        </div>
        <div className="grid grid-cols-2 sm:grid-cols-5 lg:grid-cols-10 gap-1.5 text-[11px]">
          {PIPELINE_STAGES.map((st) => {
            const pLow = (selectedTask?.phase || '').toLowerCase()
            const active = selectedTask && st.match.some((m) => pLow.includes(m))
            const done = selectedTask?.status === 'completed'
            return (
              <div
                key={st.key}
                className={`px-2 py-1.5 rounded border text-center truncate ${
                  active
                    ? 'bg-cyan-950/60 border-cyan-500 text-cyan-300 font-semibold'
                    : done
                      ? 'bg-emerald-950/30 border-emerald-800/60 text-emerald-300'
                      : 'bg-[#050505] border-zinc-800 text-zinc-500'
                }`}
                title={st.label}
              >
                {st.label}
              </div>
            )
          })}
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-6 space-y-2.5 max-h-[680px] overflow-auto pr-1">
          {tasks.length === 0 && (
            <div className="bg-[#0A0A0A] border border-zinc-800 rounded-lg p-6 text-center text-xs text-zinc-400">
              No scan tasks found. Launch an assessment from Network or Web Assessment to view live progress.
            </div>
          )}
          {tasks.map((t) => {
            const isActive = ['queued', 'validating', 'running', 'paused'].includes(t.status)
            const indeterminate = Boolean(t.progress_indeterminate) || t.progress === null
            return (
              <div
                key={t.id}
                onClick={() => setSelectedTaskId(t.id)}
                className={`cursor-pointer rounded-lg border p-3.5 space-y-2.5 transition ${
                  selectedTaskId === t.id ? 'bg-cyan-950/25 border-cyan-500' : 'bg-[#0A0A0A] border-zinc-800 hover:border-zinc-700'
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="text-sm font-semibold text-zinc-100">{t.operation}</div>
                    <div className="text-xs text-zinc-400">
                      Target: <span className="font-mono text-zinc-200">{t.target}</span> &bull; Tool: <span className="text-cyan-300">{t.tool}</span>
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5">
                    {onOpenHelp && (
                      <button
                        onClick={(e) => {
                          e.stopPropagation()
                          onOpenHelp(guessPrimaryTool(t.tool))
                        }}
                        className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#101010] border border-zinc-700 text-cyan-300 text-[10px]"
                        title="Open tool help"
                      >
                        <HelpCircle className="w-3 h-3" /> Help
                      </button>
                    )}
                    <TaskStatusBadge status={t.status} />
                  </div>
                </div>

                <div>
                  <div className="flex justify-between text-[11px] text-zinc-400 mb-1">
                    <span>Phase: {t.phase}</span>
                    <span>
                      {t.status === 'completed'
                        ? '100%'
                        : indeterminate
                          ? 'Indeterminate (external stream)'
                          : `${t.progress?.toFixed(1)}%`}
                    </span>
                  </div>
                  <div className="w-full h-1.5 bg-zinc-800 rounded overflow-hidden">
                    {t.status === 'completed' ? (
                      <div className="h-full bg-emerald-500 w-full" />
                    ) : indeterminate && isActive ? (
                      <div className="h-full bg-cyan-500 w-1/3 animate-pulse" />
                    ) : (
                      <div className="h-full bg-cyan-500 transition-all" style={{ width: `${t.progress || 0}%` }} />
                    )}
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-zinc-400">
                  <div className="flex flex-wrap gap-3">
                    <span>Ports: <strong className="text-zinc-200">{t.ports_discovered}</strong></span>
                    <span>URLs: <strong className="text-zinc-200">{t.urls_discovered}</strong></span>
                    <span>Findings: <strong className="text-zinc-200">{t.findings_discovered}</strong></span>
                    <span>Rate: <strong className="text-zinc-200">{formatRate(t.current_rate)}</strong></span>
                    <span>Elapsed: <strong className="text-zinc-200">{formatElapsed(t.started_at, t.finished_at)}</strong></span>
                    {isActive && t.active_tool && (
                      <span>
                        Step ({t.active_tool}):{' '}
                        <strong className={(t.active_step_elapsed_sec || 0) >= 300 ? 'text-amber-300' : 'text-cyan-300'}>
                          {formatDurationSec(t.active_step_elapsed_sec || 0)}
                        </strong>
                      </span>
                    )}
                    {isActive && (t.active_step_elapsed_sec || 0) >= 300 && (
                      <span className="px-1.5 py-0.5 rounded bg-amber-950/60 border border-amber-700/60 text-amber-200">
                        Running &gt;5m &bull; cancel this process anytime
                      </span>
                    )}
                    {t.risk_level && <span>Risk: <strong className="uppercase text-cyan-300">{t.risk_level}</strong></span>}
                    {t.pid ? <span>PID: <strong className="font-mono text-zinc-200">{t.pid}</strong></span> : null}
                    {typeof t.memory_mb === 'number' && t.memory_mb > 0 && <span>RAM: <strong className="text-emerald-300">{t.memory_mb.toFixed(1)} MB</strong></span>}
                    {typeof t.cpu_percent === 'number' && t.cpu_percent > 0 && <span>CPU: <strong className="text-amber-300">{t.cpu_percent.toFixed(1)}%</strong></span>}
                  </div>
                  {isActive ? (
                    <div className="flex flex-wrap gap-1.5" onClick={(e) => e.stopPropagation()}>
                      {t.status === 'paused' ? (
                        <button onClick={() => api.resumeTask(t.id).then(refresh)} className="px-2 py-1 rounded bg-emerald-800 text-white">Resume</button>
                      ) : (
                        <button onClick={() => api.pauseTask(t.id).then(refresh)} className="px-2 py-1 rounded bg-amber-800 text-white">Pause</button>
                      )}
                      {Boolean(t.can_cancel_process) && (
                        <button
                          onClick={() => api.cancelTaskProcess(t.id).then(refresh).catch((err) => setActionError(err instanceof Error ? err.message : 'Failed to cancel process'))}
                          className="inline-flex items-center gap-1 px-2 py-1 rounded bg-orange-700 hover:bg-orange-600 text-white"
                          title={`Cancel only the currently running process (${t.active_tool || 'active step'}) and continue to the next stage`}
                        >
                          <SkipForward className="w-2.5 h-2.5" /> Cancel Process
                        </button>
                      )}
                      <button
                        onClick={() => api.cancelTask(t.id).then(refresh)}
                        className="inline-flex items-center gap-1 px-2 py-1 rounded bg-red-800 text-white"
                        title="Cancel the entire scan task"
                      >
                        <Square className="w-2.5 h-2.5" /> Cancel Task
                      </button>
                    </div>
                  ) : (
                    <div className="flex gap-1.5" onClick={(e) => e.stopPropagation()}>
                      <button
                        onClick={() => handleRestartTask(t.id)}
                        className="inline-flex items-center gap-1 px-2 py-1 rounded bg-cyan-900/80 hover:bg-cyan-800 border border-cyan-700/70 text-cyan-100"
                        title="Restart scan using saved safe configuration"
                      >
                        <RotateCcw className="w-2.5 h-2.5" /> Restart
                      </button>
                    </div>
                  )}
                </div>

                {t.error_message && (
                  <div className="text-[11px] text-red-300 bg-red-950/40 border border-red-800/50 rounded px-2 py-1">
                    {t.error_message}
                  </div>
                )}
              </div>
            )
          })}
        </div>

        {/* Terminal Output Viewer */}
        <div className="lg:col-span-6 bg-[#0A0A0A] border border-zinc-800 rounded-lg p-4 flex flex-col h-[680px]">
          <div className="flex items-center justify-between border-b border-zinc-800 pb-2.5 mb-3">
            <div className="flex items-center gap-2 text-xs font-semibold text-zinc-200">
              <Terminal className="w-4 h-4 text-cyan-400" />
              Terminal Stream {selectedTaskId ? `(${selectedTaskId})` : ''}
            </div>
            {selectedTask && (
              <span className="text-[11px] font-mono text-zinc-400 truncate max-w-xs">
                {selectedTask.executed_command || ''}
              </span>
            )}
          </div>
          <div className="flex-1 bg-[#050505] border border-zinc-800/80 rounded p-3 font-mono text-[11px] overflow-auto space-y-1">
            {logs.length === 0 ? (
              <div className="text-zinc-500">Select a task to view structured command &amp; output logs.</div>
            ) : (
              logs.map((l) => (
                <div
                  key={l.id}
                  className={
                    l.level === 'ERROR'
                      ? 'text-red-400'
                      : l.level === 'WARN'
                        ? 'text-amber-300'
                        : 'text-zinc-300'
                  }
                >
                  <span className="text-zinc-600">[{l.timestamp.slice(11, 19)}]</span> [{l.level}] {l.message}
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
