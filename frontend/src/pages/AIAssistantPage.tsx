import { useEffect, useRef, useState } from 'react'
import { Bot, History, MessageSquarePlus, Send, Shield, Trash2 } from 'lucide-react'
import { api } from '../api/client'
import type { AIChatMessage, AIChatSession, AIConfigPublic, Finding, Project } from '../types'

const ACTIVE_SESSION_STORAGE_KEY = 'flawhawk.ai.activeSessionId'

const TASK_MODES = [
  { id: 'chat', label: 'Security Q&A / Chatbot' },
  { id: 'explain_finding', label: 'Explain Vulnerability & Impact' },
  { id: 'owasp_cwe_map', label: 'Map to OWASP & CWE' },
  { id: 'remediation_plan', label: 'Generate Remediation Steps' },
  { id: 'correlate_project', label: 'Correlate Findings Across Project' },
  { id: 'dedup_review', label: 'Deduplication Analysis' },
  { id: 'executive_summary', label: 'Draft Executive Summary' },
  { id: 'summarize_nmap', label: 'Summarize Tool Output' },
  { id: 'analyze_http', label: 'Analyze HTTP Request/Response' },
  { id: 'analyze_js', label: 'Analyze JS/TS Code / Endpoints' },
  { id: 'suggest_next_steps', label: 'Suggest Safe Verification Next Steps' },
  { id: 'false_positive_check', label: 'False Positive Verification Review' },
  { id: 'explain_error', label: 'Explain Command Output / Error' },
]

interface DisplayMessage {
  role: 'user' | 'assistant'
  text: string
  meta?: string
}

function toDisplayMessages(msgs: AIChatMessage[]): DisplayMessage[] {
  return msgs.map((m) => ({
    role: m.role,
    text: m.content,
    meta:
      m.role === 'assistant' && (m.provider || m.model)
        ? m.provider === 'error'
          ? 'Error'
          : [m.provider, m.model ? `(${m.model})` : ''].filter(Boolean).join(' ')
        : undefined,
  }))
}

function formatShortTime(iso: string): string {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return ''
  return d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })
}

function readStoredSessionId(): string {
  try {
    return window.localStorage.getItem(ACTIVE_SESSION_STORAGE_KEY) || ''
  } catch {
    return ''
  }
}

function writeStoredSessionId(value: string): void {
  try {
    window.localStorage.setItem(ACTIVE_SESSION_STORAGE_KEY, value)
  } catch {
    // ignore storage quota / privacy mode errors
  }
}

export function AIAssistantPage({
  selectedProjectId,
  onSelectProject,
  onNavigate,
}: {
  selectedProjectId: string
  onSelectProject: (id: string) => void
  onNavigate: (tab: string) => void
}) {
  const [aiCfg, setAiCfg] = useState<AIConfigPublic | null>(null)
  const [projects, setProjects] = useState<Project[]>([])
  const [findings, setFindings] = useState<Finding[]>([])
  const [taskType, setTaskType] = useState('chat')
  const [findingId, setFindingId] = useState('')
  const [rawText, setRawText] = useState('')
  const [prompt, setPrompt] = useState('')
  const [confirmExt, setConfirmExt] = useState(false)
  const [sessions, setSessions] = useState<AIChatSession[]>([])
  const [activeSessionId, setActiveSessionId] = useState<string>('')
  const [activeSessionTitle, setActiveSessionTitle] = useState<string>('New Chat')
  const [messages, setMessages] = useState<DisplayMessage[]>([])
  const [loading, setLoading] = useState(false)
  const [loadingSession, setLoadingSession] = useState(false)
  const [confirmClearAll, setConfirmClearAll] = useState(false)
  const [historyError, setHistoryError] = useState<string>('')
  const messagesEndRef = useRef<HTMLDivElement | null>(null)

  const refreshSessions = async (): Promise<AIChatSession[]> => {
    try {
      const list = await api.listAISessions()
      setSessions(list)
      setHistoryError('')
      return list
    } catch (e) {
      setHistoryError((e as Error).message)
      return []
    }
  }

  const openSession = async (sessionId: string) => {
    setLoadingSession(true)
    setConfirmClearAll(false)
    try {
      const detail = await api.getAISession(sessionId)
      setActiveSessionId(detail.id)
      setActiveSessionTitle(detail.title || 'Saved Chat')
      setMessages(toDisplayMessages(detail.messages || []))
      if (detail.task_type && TASK_MODES.some((m) => m.id === detail.task_type)) {
        setTaskType(detail.task_type)
      }
      writeStoredSessionId(detail.id)
      setHistoryError('')
    } catch (e) {
      setHistoryError((e as Error).message)
    } finally {
      setLoadingSession(false)
    }
  }

  const startNewChat = () => {
    setActiveSessionId('')
    setActiveSessionTitle('New Chat')
    setMessages([])
    setConfirmClearAll(false)
    writeStoredSessionId('none')
  }

  const handleDeleteSession = async (sessionId: string) => {
    try {
      await api.deleteAISession(sessionId)
      if (activeSessionId === sessionId) {
        startNewChat()
      }
      await refreshSessions()
    } catch (e) {
      setHistoryError((e as Error).message)
    }
  }

  const handleClearAll = async () => {
    try {
      await api.clearAISessions()
      startNewChat()
      setSessions([])
      setConfirmClearAll(false)
      setHistoryError('')
    } catch (e) {
      setHistoryError((e as Error).message)
    }
  }

  useEffect(() => {
    api.getAIConfig().then(setAiCfg).catch(() => {})
    api.listProjects().then((p) => {
      setProjects(p)
      if (!selectedProjectId && p[0]) onSelectProject(p[0].id)
    }).catch(() => {})
    refreshSessions().then((list) => {
      const stored = readStoredSessionId()
      if (stored === 'none') return
      const target = stored ? list.find((s) => s.id === stored) : list[0]
      if (target) {
        openSession(target.id)
      }
    })
  }, [])

  useEffect(() => {
    api.listFindings(selectedProjectId ? { project_id: selectedProjectId } : {}).then(setFindings).catch(() => {})
  }, [selectedProjectId])

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth', block: 'end' })
  }, [messages, loading])

  const send = async () => {
    if (!prompt.trim() && !rawText.trim() && !findingId && !selectedProjectId) return
    const q = prompt.trim() || `Run ${taskType.replace(/_/g, ' ')} analysis`
    setMessages((prev) => [...prev, { role: 'user', text: q }])
    setPrompt('')
    setLoading(true)
    try {
      const res = await api.analyzeWithAI({
        task_type: taskType,
        project_id: selectedProjectId || undefined,
        finding_id: findingId || undefined,
        raw_text: rawText.trim() || undefined,
        question: q,
        session_id: activeSessionId || undefined,
        confirm_external_transmission: confirmExt,
      })
      if (res.session_id) {
        setActiveSessionId(res.session_id)
        writeStoredSessionId(res.session_id)
      }
      if (res.session_title) {
        setActiveSessionTitle(res.session_title)
      }
      setMessages((prev) => [...prev, { role: 'assistant', text: res.response, meta: `${res.provider} (${res.model})` }])
    } catch (e) {
      setMessages((prev) => [...prev, { role: 'assistant', text: `Error: ${(e as Error).message}`, meta: 'Error' }])
    } finally {
      setLoading(false)
      const list = await refreshSessions()
      if (!activeSessionId && list[0] && readStoredSessionId() !== 'none') {
        setActiveSessionId(list[0].id)
        setActiveSessionTitle(list[0].title)
        writeStoredSessionId(list[0].id)
      }
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-zinc-100">FlawHawk AI Security Assistant</h1>
          <p className="text-xs text-zinc-400">
            Optional read-only AI triage for findings explanation, CWE/OWASP mapping, remediation, and summarization. Conversations are saved locally in FlawHawk&apos;s database.
          </p>
        </div>
        <button
          onClick={() => onNavigate('settings')}
          className="px-3 py-1.5 rounded bg-[#101010] hover:bg-zinc-900 border border-zinc-800 text-xs text-violet-300"
        >
          Configure OpenRouter / Ollama / Qwen 3.5 2B →
        </button>
      </div>

      {aiCfg && (
        <div className="p-3 rounded-lg bg-[#0A0A0A] border border-zinc-800 flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex items-center gap-2">
            <Shield className="w-4 h-4 text-violet-400" />
            <span className="text-zinc-300">
              Active Engine: <strong className="text-cyan-300">{aiCfg.master_ai_disabled ? 'Master Disabled' : aiCfg.provider}</strong>
              {!aiCfg.master_ai_disabled && aiCfg.provider === 'builtin_qwen' && ` (${aiCfg.builtin_qwen_model})`}
              {!aiCfg.master_ai_disabled && aiCfg.provider === 'ollama' && ` (${aiCfg.ollama_model})`}
              {!aiCfg.master_ai_disabled && aiCfg.provider === 'openrouter' && ` (${aiCfg.openrouter_custom_model || aiCfg.openrouter_model})`}
              {' '}&bull; Privacy:{' '}
              <strong className={aiCfg.local_ai_only ? 'text-emerald-300' : 'text-amber-300'}>
                {aiCfg.local_ai_only ? 'Local AI Only' : 'Cloud Explicit'}
              </strong>
            </span>
          </div>
          {aiCfg.provider === 'openrouter' && !aiCfg.master_ai_disabled && (
            <label className="flex items-center gap-1.5 text-amber-300">
              <input type="checkbox" checked={confirmExt} onChange={(e) => setConfirmExt(e.target.checked)} />
              Confirm transmitting redacted prompt context to OpenRouter
            </label>
          )}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-4 space-y-4">
          <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-4 space-y-3 text-xs">
            <div>
              <label className="block text-zinc-400 mb-1">Analysis Mode</label>
              <select value={taskType} onChange={(e) => setTaskType(e.target.value)} className="w-full p-2 rounded bg-[#101010] border border-zinc-800 text-zinc-100">
                {TASK_MODES.map((m) => <option key={m.id} value={m.id}>{m.label}</option>)}
              </select>
            </div>
            <div>
              <label className="block text-zinc-400 mb-1">Project Context</label>
              <select value={selectedProjectId} onChange={(e) => onSelectProject(e.target.value)} className="w-full p-2 rounded bg-[#101010] border border-zinc-800 text-zinc-100">
                <option value="">All Projects</option>
                {projects.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
              </select>
            </div>
            <div>
              <label className="block text-zinc-400 mb-1">Optional Finding Context</label>
              <select value={findingId} onChange={(e) => setFindingId(e.target.value)} className="w-full p-2 rounded bg-[#101010] border border-zinc-800 text-zinc-100">
                <option value="">None</option>
                {findings.slice(0, 50).map((f) => (
                  <option key={f.id} value={f.id}>[{f.severity.toUpperCase()}] {f.title}</option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-zinc-400 mb-1">Optional Pasted Nmap / Raw Output</label>
              <textarea rows={4} value={rawText} onChange={(e) => setRawText(e.target.value)} placeholder="Paste sanitized Nmap or tool output..." className="w-full p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-200" />
            </div>
          </div>

          <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-3.5 text-xs space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 font-semibold text-zinc-200">
                <History className="w-3.5 h-3.5 text-cyan-400" />
                <span>Local Chat History</span>
                <span className="px-1.5 py-0.5 rounded bg-zinc-900 border border-zinc-800 text-[10px] text-zinc-400">
                  {sessions.length}
                </span>
              </div>
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={startNewChat}
                  className="px-2 py-1 rounded bg-[#101010] hover:bg-zinc-900 border border-zinc-800 text-cyan-300 inline-flex items-center gap-1 text-[11px]"
                >
                  <MessageSquarePlus className="w-3 h-3" /> New
                </button>
                {sessions.length > 0 && !confirmClearAll && (
                  <button
                    type="button"
                    onClick={() => setConfirmClearAll(true)}
                    className="px-2 py-1 rounded bg-[#101010] hover:bg-zinc-900 border border-zinc-800 text-zinc-400 hover:text-rose-300 text-[11px]"
                    title="Clear all saved chat history"
                  >
                    Clear
                  </button>
                )}
                {confirmClearAll && (
                  <>
                    <button
                      type="button"
                      onClick={handleClearAll}
                      className="px-2 py-1 rounded bg-rose-950/70 hover:bg-rose-900 border border-rose-700/70 text-rose-200 text-[11px]"
                    >
                      Confirm
                    </button>
                    <button
                      type="button"
                      onClick={() => setConfirmClearAll(false)}
                      className="px-2 py-1 rounded bg-[#101010] border border-zinc-800 text-zinc-400 text-[11px]"
                    >
                      Cancel
                    </button>
                  </>
                )}
              </div>
            </div>

            {historyError && (
              <div className="p-2 rounded bg-rose-950/40 border border-rose-900/60 text-rose-300 text-[11px]">
                {historyError}
              </div>
            )}

            <div className="max-h-56 overflow-y-auto space-y-1.5 pr-1">
              {sessions.length === 0 && (
                <div className="text-zinc-500 text-[11px] py-2">
                  No saved chats yet. Prompts and responses are stored locally with secrets redacted.
                </div>
              )}
              {sessions.map((s) => {
                const isActive = s.id === activeSessionId
                return (
                  <div
                    key={s.id}
                    className={`group flex items-start justify-between gap-2 p-2 rounded border transition ${
                      isActive
                        ? 'bg-violet-950/30 border-violet-700/60 text-zinc-100'
                        : 'bg-[#050505] border-zinc-800/80 text-zinc-300 hover:border-zinc-700'
                    }`}
                  >
                    <button
                      type="button"
                      onClick={() => openSession(s.id)}
                      className="flex-1 min-w-0 text-left"
                    >
                      <div className="truncate font-medium text-[11px]">{s.title}</div>
                      <div className="text-[10px] text-zinc-500 mt-0.5 flex items-center gap-1.5">
                        <span>{s.message_count} msg{s.message_count === 1 ? '' : 's'}</span>
                        <span>&bull;</span>
                        <span>{formatShortTime(s.updated_at)}</span>
                      </div>
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDeleteSession(s.id)}
                      aria-label={`Delete chat ${s.title}`}
                      title="Delete conversation"
                      className="p-1 rounded text-zinc-500 hover:text-rose-400 hover:bg-zinc-900 shrink-0"
                    >
                      <Trash2 className="w-3 h-3" />
                    </button>
                  </div>
                )
              })}
            </div>
          </div>
        </div>

        <div className="lg:col-span-8 bg-[#0A0A0A] border border-zinc-800/90 rounded-lg flex flex-col h-[600px]">
          <div className="p-3.5 border-b border-zinc-800 flex items-center justify-between gap-2 text-xs">
            <div className="flex items-center gap-2 font-semibold text-violet-300 min-w-0">
              <Bot className="w-4 h-4 shrink-0" />
              <span className="truncate">{activeSessionId ? activeSessionTitle : 'FlawHawk Assistant Session (New Chat)'}</span>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <span className="px-2 py-0.5 rounded bg-emerald-950/40 border border-emerald-800/50 text-[10px] text-emerald-300">
                Saved locally
              </span>
              <button
                type="button"
                onClick={startNewChat}
                className="px-2 py-1 rounded bg-[#101010] hover:bg-zinc-900 border border-zinc-800 text-[11px] text-zinc-300 inline-flex items-center gap-1"
              >
                <MessageSquarePlus className="w-3 h-3" /> New Chat
              </button>
            </div>
          </div>
          <div className="flex-1 p-4 overflow-auto space-y-3 text-xs">
            {loadingSession && <div className="text-zinc-400 italic">Loading saved conversation...</div>}
            {!loadingSession && messages.length === 0 && (
              <div className="text-zinc-500">
                Select a mode, finding, or ask a question below. Rule-based severity remains authoritative; AI explanations do not alter verified severity scores or launch tools.
              </div>
            )}
            {!loadingSession && messages.map((m, idx) => (
              <div
                key={idx}
                className={`p-3 rounded border whitespace-pre-wrap ${
                  m.role === 'user' ? 'bg-cyan-950/25 border-cyan-800/50 text-cyan-100 ml-8' : 'bg-[#050505] border-zinc-800 text-zinc-200 mr-8'
                }`}
              >
                {m.meta && <div className={`text-[10px] mb-1 ${m.meta === 'Error' ? 'text-rose-400' : 'text-violet-400'}`}>{m.meta}</div>}
                {m.text}
              </div>
            ))}
            {loading && <div className="text-zinc-400 italic">Generating analysis (local CPU models like qwen3.5:2b may take 30–180s depending on RAM/CPU)...</div>}
            <div ref={messagesEndRef} />
          </div>
          <div className="p-3 border-t border-zinc-800 flex gap-2">
            <input
              value={prompt}
              onChange={(e) => setPrompt(e.target.value)}
              onKeyDown={(e) => { if (e.key === 'Enter' && !loading) send() }}
              placeholder="Ask about findings, CWE/OWASP mapping, or remediation..."
              className="flex-1 p-2.5 rounded bg-[#050505] border border-zinc-800 text-xs text-zinc-100"
            />
            <button onClick={send} disabled={loading} className="px-4 py-2 rounded bg-violet-600 hover:bg-violet-500 disabled:opacity-60 text-xs font-semibold text-white inline-flex items-center gap-1.5">
              <Send className="w-3.5 h-3.5" /> Analyze
            </button>
          </div>
        </div>
      </div>
    </div>
  )
}
