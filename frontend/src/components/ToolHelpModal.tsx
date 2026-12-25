import { useEffect, useState } from 'react'
import { Check, Copy, ExternalLink, RefreshCw, Search, Terminal, X } from 'lucide-react'
import { api } from '../api/client'
import type { ToolHelpResponse } from '../types'

export function ToolHelpViewer({
  toolName,
  onClose,
}: {
  toolName: string
  onClose?: () => void
}) {
  const [data, setData] = useState<ToolHelpResponse | null>(null)
  const [subcommand, setSubcommand] = useState('')
  const [filterText, setFilterText] = useState('')
  const [loading, setLoading] = useState(false)
  const [copied, setCopied] = useState(false)
  const [err, setErr] = useState('')

  const loadHelp = async (sub = subcommand, refresh = false) => {
    setLoading(true)
    setErr('')
    try {
      const res = await api.getToolHelp(toolName, sub, refresh)
      setData(res)
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    setSubcommand('')
    setFilterText('')
    loadHelp('', false)
  }, [toolName])

  const filteredLines = (data?.raw_output || '')
    .split('\n')
    .filter((ln) => !filterText.trim() || ln.toLowerCase().includes(filterText.trim().toLowerCase()))
    .join('\n')

  return (
    <div className="bg-[#0A0A0A] border border-zinc-800 rounded-lg p-4 space-y-3 text-xs">
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-zinc-800 pb-3">
        <div>
          <div className="flex items-center gap-2">
            <Terminal className="w-4 h-4 text-cyan-400" />
            <h2 className="text-base font-semibold text-zinc-100">{data?.display_name || toolName} — Help &amp; CLI Reference</h2>
            {data && (
              <span
                className={`px-2 py-0.5 rounded border text-[10px] ${
                  data.installed
                    ? 'bg-emerald-950/60 border-emerald-700/60 text-emerald-300'
                    : data.kali_wsl_available
                      ? 'bg-cyan-950/60 border-cyan-700/60 text-cyan-300'
                      : 'bg-amber-950/60 border-amber-700/60 text-amber-300'
                }`}
              >
                {data.installed
                  ? data.executable_path?.startsWith('docker:')
                    ? 'Running in Docker Worker'
                    : 'Installed Locally'
                  : data.kali_wsl_available
                    ? 'Available in Kali WSL'
                    : 'Missing'}
              </span>
            )}
          </div>
          {data && (
            <div className="text-[11px] text-zinc-400 mt-1 space-x-3">
              <span>Version: <strong className="text-zinc-200 font-mono">{data.version || '-'}</strong></span>
              <span>Source: <strong className="text-cyan-300">{data.help_source}</strong></span>
              <span>Rate: <strong className="text-zinc-200">{data.default_rate_limit}</strong></span>
              <span>Risk: <strong className="text-zinc-200">{data.risk_classification}</strong></span>
            </div>
          )}
          {data?.executable_path && (
            <div className="text-[11px] font-mono text-zinc-500 mt-0.5 break-all">Path: {data.executable_path}</div>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {data?.official_repo && (
            <a
              href={data.official_repo}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded bg-[#101010] hover:bg-zinc-900 border border-zinc-700 text-zinc-200"
            >
              <ExternalLink className="w-3 h-3 text-cyan-400" /> Repo
            </a>
          )}
          <button
            onClick={() => {
              if (!data?.raw_output) return
              navigator.clipboard?.writeText(data.raw_output).catch(() => {})
              setCopied(true)
              setTimeout(() => setCopied(false), 1800)
            }}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded bg-[#101010] hover:bg-zinc-900 border border-zinc-700 text-zinc-200"
          >
            {copied ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3 text-cyan-400" />}
            {copied ? 'Copied' : 'Copy Help'}
          </button>
          <button
            onClick={() => loadHelp(subcommand, true)}
            disabled={loading}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-black font-semibold"
          >
            <RefreshCw className={`w-3 h-3 ${loading ? 'animate-spin' : ''}`} /> Refresh Help
          </button>
          {onClose && (
            <button onClick={onClose} aria-label="Close help dialog" className="p-1.5 rounded bg-[#101010] hover:bg-zinc-800 border border-zinc-700 text-zinc-300">
              <X className="w-3.5 h-3.5" />
            </button>
          )}
        </div>
      </div>

      {err && <div className="p-2.5 rounded border border-red-800 bg-red-950/40 text-red-300">{err}</div>}

      {data && (
        <>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap gap-1.5">
              <button
                onClick={() => {
                  setSubcommand('')
                  loadHelp('', false)
                }}
                className={`px-2.5 py-1 rounded border text-[11px] font-mono ${
                  subcommand === '' ? 'bg-cyan-950/50 border-cyan-500 text-cyan-300' : 'bg-[#050505] border-zinc-800 text-zinc-400'
                }`}
              >
                Main Help
              </button>
              {data.subcommands.map((sub) => (
                <button
                  key={sub}
                  onClick={() => {
                    setSubcommand(sub)
                    loadHelp(sub, false)
                  }}
                  className={`px-2.5 py-1 rounded border text-[11px] font-mono ${
                    subcommand === sub ? 'bg-cyan-950/50 border-cyan-500 text-cyan-300' : 'bg-[#050505] border-zinc-800 text-zinc-400'
                  }`}
                >
                  {sub}
                </button>
              ))}
            </div>

            <div className="relative flex-1 max-w-xs">
              <Search className="w-3.5 h-3.5 text-zinc-500 absolute left-2.5 top-2" />
              <input
                value={filterText}
                onChange={(e) => setFilterText(e.target.value)}
                placeholder="Search flags or options..."
                className="w-full pl-8 pr-2.5 py-1.5 rounded bg-[#050505] border border-zinc-800 text-zinc-200 focus:border-cyan-500 outline-none"
              />
            </div>
          </div>

          {data.help_command_str && (
            <div className="text-[11px] font-mono text-zinc-400 bg-[#050505] border border-zinc-800/80 rounded px-3 py-1.5">
              $ {data.help_command_str}
            </div>
          )}

          <pre className="bg-[#000000] border border-zinc-800 rounded p-3.5 font-mono text-[11px] text-emerald-300 max-h-[380px] overflow-auto whitespace-pre-wrap leading-relaxed">
            {loading ? 'Retrieving live CLI help...' : filteredLines || '(No lines matched filter)'}
          </pre>

          {data.usage_examples.length > 0 && (
            <div className="bg-[#050505] border border-zinc-800 rounded p-3 space-y-1">
              <div className="font-semibold text-zinc-200">Safe FlawHawk Usage Examples</div>
              {data.usage_examples.map((ex, i) => (
                <div key={i} className="font-mono text-[11px] text-cyan-300 break-all">$ {ex}</div>
              ))}
            </div>
          )}
        </>
      )}
    </div>
  )
}

export function ToolHelpModal({
  toolName,
  onClose,
}: {
  toolName: string | null
  onClose: () => void
}) {
  if (!toolName) return null
  return (
    <div className="fixed inset-0 z-50 bg-black/85 backdrop-blur-xs flex items-center justify-center p-4" onClick={onClose}>
      <div className="w-full max-w-4xl max-h-[90vh] overflow-y-auto" onClick={(e) => e.stopPropagation()}>
        <ToolHelpViewer toolName={toolName} onClose={onClose} />
      </div>
    </div>
  )
}
