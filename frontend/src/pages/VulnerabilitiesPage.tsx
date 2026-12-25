import { useEffect, useState } from 'react'
import { Sparkles } from 'lucide-react'
import { api } from '../api/client'
import { SeverityBadge } from '../components/Badges'
import type { AIConfigPublic, Finding, Project } from '../types'

export function VulnerabilitiesPage({ selectedProjectId }: { selectedProjectId: string }) {
  const [projects, setProjects] = useState<Project[]>([])
  const [findings, setFindings] = useState<Finding[]>([])
  const [selected, setSelected] = useState<Finding | null>(null)
  const [aiCfg, setAiCfg] = useState<AIConfigPublic | null>(null)
  const [aiResponse, setAiResponse] = useState('')
  const [aiLoading, setAiLoading] = useState(false)
  const [aiErr, setAiErr] = useState('')

  const [filters, setFilters] = useState<Record<string, string>>({
    project_id: selectedProjectId || '',
    severity: '',
    ip_address: '',
    domain: '',
    port: '',
    service: '',
    tool: '',
    cve: '',
    cwe: '',
    confidence: '',
    status: '',
  })

  useEffect(() => {
    api.listProjects().then(setProjects)
    api.getAIConfig().then(setAiCfg).catch(() => {})
  }, [])

  const loadFindings = async () => {
    const list = await api.listFindings(filters)
    setFindings(list)
  }

  useEffect(() => {
    loadFindings()
  }, [filters])

  const handleStatusChange = async (id: string, verification_status: string, notes: string, assigned_to: string) => {
    const updated = await api.updateFinding(id, { verification_status, notes, assigned_to })
    setSelected(updated)
    await loadFindings()
  }

  const handleAiTask = async (f: Finding, taskType: 'explain_finding' | 'owasp_cwe_map') => {
    setAiErr('')
    setAiResponse('')
    setAiLoading(true)
    try {
      const res = await api.analyzeWithAI({
        task_type: taskType,
        finding_id: f.id,
        confirm_external_transmission: Boolean(aiCfg?.openrouter_disclosure_accepted),
      })
      setAiResponse(res.response)
    } catch (e) {
      setAiErr((e as Error).message)
    } finally {
      setAiLoading(false)
    }
  }

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold text-zinc-100">Vulnerabilities & Evidence Triage</h1>
        <p className="text-xs text-zinc-400">Evidence-verified findings with rule-based severity, OWASP/CWE mapping, executed commands, and optional AI explanations.</p>
      </div>

      <div className="bg-[#0A0A0A] border border-zinc-800 rounded-lg p-3.5 grid grid-cols-2 md:grid-cols-4 lg:grid-cols-6 gap-2.5 text-xs">
        <select value={filters.project_id} onChange={(e) => setFilters({ ...filters, project_id: e.target.value })} className="p-2 rounded bg-[#050505] border border-zinc-700 text-zinc-100">
          <option value="">All Projects</option>
          {projects.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
        </select>
        <select value={filters.severity} onChange={(e) => setFilters({ ...filters, severity: e.target.value })} className="p-2 rounded bg-[#050505] border border-zinc-700 text-zinc-100">
          <option value="">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="informational">Informational</option>
        </select>
        <select value={filters.status} onChange={(e) => setFilters({ ...filters, status: e.target.value })} className="p-2 rounded bg-[#050505] border border-zinc-700 text-zinc-100">
          <option value="">All Statuses</option>
          <option value="new">New</option>
          <option value="confirmed">Confirmed</option>
          <option value="needs_verification">Needs Verification</option>
          <option value="false_positive">False Positive</option>
          <option value="accepted_risk">Accepted Risk</option>
          <option value="remediated">Remediated</option>
        </select>
        <select value={filters.confidence} onChange={(e) => setFilters({ ...filters, confidence: e.target.value })} className="p-2 rounded bg-[#050505] border border-zinc-700 text-zinc-100">
          <option value="">All Confidence</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        <input placeholder="Filter IP..." value={filters.ip_address} onChange={(e) => setFilters({ ...filters, ip_address: e.target.value })} className="p-2 rounded bg-[#050505] border border-zinc-700 text-zinc-100" />
        <input placeholder="Filter Domain..." value={filters.domain} onChange={(e) => setFilters({ ...filters, domain: e.target.value })} className="p-2 rounded bg-[#050505] border border-zinc-700 text-zinc-100" />
        <input placeholder="Port" value={filters.port} onChange={(e) => setFilters({ ...filters, port: e.target.value })} className="p-2 rounded bg-[#050505] border border-zinc-700 text-zinc-100" />
        <input placeholder="Service..." value={filters.service} onChange={(e) => setFilters({ ...filters, service: e.target.value })} className="p-2 rounded bg-[#050505] border border-zinc-700 text-zinc-100" />
        <input placeholder="Tool..." value={filters.tool} onChange={(e) => setFilters({ ...filters, tool: e.target.value })} className="p-2 rounded bg-[#050505] border border-zinc-700 text-zinc-100" />
        <input placeholder="CVE..." value={filters.cve} onChange={(e) => setFilters({ ...filters, cve: e.target.value })} className="p-2 rounded bg-[#050505] border border-zinc-700 text-zinc-100" />
        <input placeholder="CWE..." value={filters.cwe} onChange={(e) => setFilters({ ...filters, cwe: e.target.value })} className="p-2 rounded bg-[#050505] border border-zinc-700 text-zinc-100" />
        <button
          onClick={() => setFilters({ project_id: '', severity: '', ip_address: '', domain: '', port: '', service: '', tool: '', cve: '', cwe: '', confidence: '', status: '' })}
          className="p-2 rounded bg-zinc-800 hover:bg-zinc-700 text-zinc-300"
        >
          Reset Filters
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className={`${selected ? 'lg:col-span-7' : 'lg:col-span-12'} bg-[#0A0A0A] border border-zinc-800 rounded-lg overflow-auto`}>
          <table className="w-full text-left text-xs">
            <thead className="bg-[#050505] text-zinc-400 border-b border-zinc-800">
              <tr>
                <th className="p-3">Severity</th>
                <th className="p-3">Finding</th>
                <th className="p-3">Asset / Endpoint</th>
                <th className="p-3">Tool</th>
                <th className="p-3">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/70">
              {findings.length === 0 ? (
                <tr><td colSpan={5} className="p-6 text-center text-zinc-500">No findings match the current filters.</td></tr>
              ) : (
                findings.map((f) => (
                  <tr
                    key={f.id}
                    onClick={() => {
                      setSelected(f)
                      setAiResponse('')
                      setAiErr('')
                    }}
                    className={`cursor-pointer hover:bg-zinc-900/50 ${selected?.id === f.id ? 'bg-cyan-950/30' : ''}`}
                  >
                    <td className="p-3"><SeverityBadge severity={f.severity} /></td>
                    <td className="p-3">
                      <div className="font-medium text-zinc-100">{f.title}</div>
                      <div className="text-[11px] text-zinc-500">{[f.owasp_category, f.cve, f.cwe, `conf:${f.confidence}`].filter(Boolean).join(' • ')}</div>
                    </td>
                    <td className="p-3 font-mono text-zinc-300 max-w-[200px] truncate">{f.affected_endpoint || f.asset}</td>
                    <td className="p-3 text-zinc-400">{f.detection_tool}</td>
                    <td className="p-3 capitalize text-zinc-300">{f.verification_status.replace(/_/g, ' ')}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {selected && (
          <div className="lg:col-span-5 bg-[#0A0A0A] border border-zinc-800 rounded-lg p-4 space-y-3 text-xs">
            <div className="flex items-start justify-between gap-2">
              <div>
                <SeverityBadge severity={selected.severity} />
                <h2 className="text-sm font-semibold text-zinc-100 mt-1.5">{selected.title}</h2>
              </div>
              <button onClick={() => setSelected(null)} className="text-zinc-400 hover:text-zinc-200">Close</button>
            </div>

            <div className="space-y-1 text-zinc-300">
              <div><strong>Endpoint:</strong> <span className="font-mono text-cyan-300">{selected.affected_endpoint || selected.asset}</span></div>
              <div><strong>Port / Service:</strong> {selected.port || '-'} / {selected.service || '-'}</div>
              <div><strong>Tool & Version:</strong> {selected.detection_tool} {selected.tool_version || ''}</div>
              <div><strong>OWASP / CWE:</strong> {selected.owasp_category || '-'} {selected.cwe ? `(${selected.cwe})` : ''}</div>
              <div><strong>Command / Method:</strong> <code className="text-zinc-300">{selected.assessment_method || '-'}</code></div>
            </div>

            <div>
              <strong className="text-zinc-300 block mb-1">Technical Impact & Description</strong>
              <p className="text-zinc-400">{selected.technical_impact || selected.description}</p>
            </div>
            <div>
              <strong className="text-zinc-300 block mb-1">Extracted Evidence</strong>
              <pre className="p-2.5 rounded bg-[#050505] border border-zinc-800 text-zinc-300 whitespace-pre-wrap">{selected.evidence || 'None'}</pre>
            </div>
            <div>
              <strong className="text-zinc-300 block mb-1">Recommended Remediation</strong>
              <p className="text-emerald-300/90">{selected.recommended_fix || 'Review configuration.'}</p>
            </div>
            {(selected.references || []).filter((r) => /^https?:\/\//i.test(r)).length > 0 && (
              <div>
                <strong className="text-zinc-300 block mb-1">Advisory &amp; Exploit-DB / KEV References</strong>
                <ul className="space-y-1">
                  {(selected.references || [])
                    .filter((r) => /^https?:\/\//i.test(r))
                    .slice(0, 10)
                    .map((ref) => (
                      <li key={ref}>
                        <a
                          href={ref}
                          target="_blank"
                          rel="noreferrer"
                          className="text-cyan-400 hover:underline break-all font-mono text-[11px]"
                        >
                          {ref}
                        </a>
                      </li>
                    ))}
                </ul>
              </div>
            )}

            <div className="border-t border-zinc-800 pt-3 space-y-2">
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="block text-zinc-400 mb-1">Status</label>
                  <select
                    value={selected.verification_status}
                    onChange={(e) => handleStatusChange(selected.id, e.target.value, selected.notes, selected.assigned_to)}
                    className="w-full p-2 rounded bg-[#050505] border border-zinc-700 text-zinc-100"
                  >
                    <option value="new">New</option>
                    <option value="confirmed">Confirmed</option>
                    <option value="needs_verification">Needs Verification</option>
                    <option value="false_positive">False Positive</option>
                    <option value="accepted_risk">Accepted Risk</option>
                    <option value="remediated">Remediated</option>
                  </select>
                </div>
                <div>
                  <label className="block text-zinc-400 mb-1">Assigned To</label>
                  <input
                    value={selected.assigned_to}
                    onChange={(e) => setSelected({ ...selected, assigned_to: e.target.value })}
                    onBlur={() => handleStatusChange(selected.id, selected.verification_status, selected.notes, selected.assigned_to)}
                    placeholder="Analyst"
                    className="w-full p-2 rounded bg-[#050505] border border-zinc-700 text-zinc-100"
                  />
                </div>
              </div>
              <textarea
                rows={2}
                value={selected.notes}
                onChange={(e) => setSelected({ ...selected, notes: e.target.value })}
                onBlur={() => handleStatusChange(selected.id, selected.verification_status, selected.notes, selected.assigned_to)}
                placeholder="Verification notes..."
                className="w-full p-2 rounded bg-[#050505] border border-zinc-700 text-zinc-100"
              />
            </div>

            <div className="border-t border-zinc-800 pt-3 space-y-2">
              <div className="flex flex-wrap gap-2">
                <button
                  onClick={() => handleAiTask(selected, 'explain_finding')}
                  disabled={aiLoading || aiCfg?.provider === 'none' || aiCfg?.master_ai_disabled}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-violet-700 hover:bg-violet-600 disabled:opacity-50 text-white font-medium"
                >
                  <Sparkles className="w-3.5 h-3.5" />
                  {aiLoading ? 'Analyzing...' : aiCfg?.provider === 'none' || aiCfg?.master_ai_disabled ? 'AI Disabled' : 'Explain & Remediate'}
                </button>
                <button
                  onClick={() => handleAiTask(selected, 'owasp_cwe_map')}
                  disabled={aiLoading || aiCfg?.provider === 'none' || aiCfg?.master_ai_disabled}
                  className="px-3 py-1.5 rounded bg-zinc-800 hover:bg-zinc-700 disabled:opacity-50 text-zinc-200"
                >
                  AI CWE/OWASP Assist
                </button>
              </div>
              {aiErr && <div className="text-red-300">{aiErr}</div>}
              {aiResponse && <div className="p-2.5 rounded bg-[#050505] border border-violet-800/50 text-zinc-200 whitespace-pre-wrap">{aiResponse}</div>}
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
