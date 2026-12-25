import { useEffect, useState } from 'react'
import { Bot, Send, Shield } from 'lucide-react'
import { api } from '../api/client'
import type { AIConfigPublic, Finding, Project } from '../types'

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
  const [messages, setMessages] = useState<Array<{ role: 'user' | 'assistant'; text: string; meta?: string }>>([])
  const [loading, setLoading] = useState(false)

  useEffect(() => {
    api.getAIConfig().then(setAiCfg).catch(() => {})
    api.listProjects().then((p) => {
      setProjects(p)
      if (!selectedProjectId && p[0]) onSelectProject(p[0].id)
    }).catch(() => {})
  }, [])

  useEffect(() => {
    api.listFindings(selectedProjectId ? { project_id: selectedProjectId } : {}).then(setFindings).catch(() => {})
  }, [selectedProjectId])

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
        confirm_external_transmission: confirmExt,
      })
      setMessages((prev) => [...prev, { role: 'assistant', text: res.response, meta: `${res.provider} (${res.model})` }])
    } catch (e) {
      setMessages((prev) => [...prev, { role: 'assistant', text: `Error: ${(e as Error).message}` }])
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-zinc-100">FlawHawk AI Security Assistant</h1>
          <p className="text-xs text-zinc-400">
            Optional read-only AI triage for findings explanation, CWE/OWASP mapping, remediation, and summarization. Cannot execute commands or alter scope.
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
        <div className="lg:col-span-4 bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-4 space-y-3 text-xs">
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
            <textarea rows={5} value={rawText} onChange={(e) => setRawText(e.target.value)} placeholder="Paste sanitized Nmap or tool output..." className="w-full p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-200" />
          </div>
        </div>

        <div className="lg:col-span-8 bg-[#0A0A0A] border border-zinc-800/90 rounded-lg flex flex-col h-[500px]">
          <div className="p-3.5 border-b border-zinc-800 flex items-center gap-2 text-xs font-semibold text-violet-300">
            <Bot className="w-4 h-4" /> FlawHawk Assistant Session (Evidence-Bound / Non-Executive)
          </div>
          <div className="flex-1 p-4 overflow-auto space-y-3 text-xs">
            {messages.length === 0 && (
              <div className="text-zinc-500">
                Select a mode, finding, or ask a question below. Rule-based severity remains authoritative; AI explanations do not alter verified severity scores or launch tools.
              </div>
            )}
            {messages.map((m, idx) => (
              <div
                key={idx}
                className={`p-3 rounded border whitespace-pre-wrap ${
                  m.role === 'user' ? 'bg-cyan-950/25 border-cyan-800/50 text-cyan-100 ml-8' : 'bg-[#050505] border-zinc-800 text-zinc-200 mr-8'
                }`}
              >
                {m.meta && <div className="text-[10px] text-violet-400 mb-1">{m.meta}</div>}
                {m.text}
              </div>
            ))}
            {loading && <div className="text-zinc-400 italic">Generating analysis (local CPU models like qwen3.5:2b may take 30–180s depending on RAM/CPU)...</div>}
          </div>
          <div className="p-3 border-t border-zinc-800 flex gap-2">
            <input
              value={prompt}
              onChange={(e) => setPrompt(e.target.value)}
              onKeyDown={(e) => { if (e.key === 'Enter') send() }}
              placeholder="Ask about findings, CWE/OWASP mapping, or remediation..."
              className="flex-1 p-2.5 rounded bg-[#050505] border border-zinc-800 text-xs text-zinc-100"
            />
            <button onClick={send} disabled={loading} className="px-4 py-2 rounded bg-violet-600 hover:bg-violet-500 text-xs font-semibold text-white inline-flex items-center gap-1.5">
              <Send className="w-3.5 h-3.5" /> Analyze
            </button>
          </div>
        </div>
      </div>
    </div>
  )
}
