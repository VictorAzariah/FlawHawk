import { useEffect, useState } from 'react'
import { FileCode2, KeyRound, Play, ShieldCheck, Upload } from 'lucide-react'
import { api } from '../api/client'
import { NoProjectBanner, ProjectProfileToolbar, RiskSelectorPanel, ToolPresetOverrideBox } from '../components/AssessmentWidgets'
import type { ApiAssessmentRecord, RiskLevel } from '../types'

export function ApiAssessmentPage({
  selectedProjectId,
  onSelectProject,
  onLaunched,
  onOpenHelp,
}: {
  selectedProjectId: string
  onSelectProject: (id: string) => void
  onLaunched: () => void
  onOpenHelp: (tool: string) => void
}) {
  const [targetUrl, setTargetUrl] = useState('')
  const [specFormat, setSpecFormat] = useState<'auto' | 'openapi' | 'postman' | 'wsdl'>('auto')
  const [specText, setSpecText] = useState('')
  const [authHeader, setAuthHeader] = useState('')
  const [secondaryAuthHeader, setSecondaryAuthHeader] = useState('')
  const [runKiterunner, setRunKiterunner] = useState(true)
  const [runJsDiscovery, setRunJsDiscovery] = useState(true)
  const [runNuclei, setRunNuclei] = useState(true)
  const [runSchemathesis, setRunSchemathesis] = useState(true)
  const [runPynt, setRunPynt] = useState(true)
  const [runSqliCheck, setRunSqliCheck] = useState(false)
  const [sqliEngine, setSqliEngine] = useState<'auto' | 'sqlmap' | 'ghauri'>('auto')
  const [customWordlist, setCustomWordlist] = useState('')
  const [customToolArgs, setCustomToolArgs] = useState<Record<string, string>>({})
  const [riskLevel, setRiskLevel] = useState<RiskLevel>('medium')
  const [approveHighRisk, setApproveHighRisk] = useState(false)
  const [history, setHistory] = useState<ApiAssessmentRecord[]>([])
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (selectedProjectId) {
      api.listApiAssessments(selectedProjectId).then(setHistory).catch(() => setHistory([]))
    }
  }, [selectedProjectId])

  const handleSpecUpload = async (file: File) => {
    const txt = await file.text()
    setSpecText(txt)
    if (file.name.toLowerCase().endsWith('.wsdl') || txt.includes('<wsdl:') || txt.includes('<definitions')) {
      setSpecFormat('wsdl')
    } else if (txt.includes('"item"') && txt.includes('"request"')) {
      setSpecFormat('postman')
    } else if (txt.includes('"openapi"') || txt.includes('"swagger"')) {
      setSpecFormat('openapi')
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-zinc-100 flex items-center gap-2">
            <FileCode2 className="w-6 h-6 text-cyan-400" /> Dedicated API Security Assessment
          </h1>
          <p className="text-sm text-zinc-400">
            OpenAPI, Postman, WSDL &amp; JavaScript endpoint enumeration, OWASP API Top 10 checks, Kiterunner route discovery &amp; dual-token BOLA/BFLA posture review.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <ProjectProfileToolbar
            selectedProjectId={selectedProjectId}
            onSelectProject={onSelectProject}
            showChecklist={false}
            onToggleChecklist={() => {}}
          />
          <button
            type="button"
            onClick={() => onOpenHelp('kiterunner')}
            className="px-2.5 py-1.5 rounded bg-[#101010] border border-zinc-800 text-xs text-cyan-300"
          >
            Kiterunner Help
          </button>
          <button
            type="button"
            onClick={() => onOpenHelp('offat')}
            className="px-2.5 py-1.5 rounded bg-[#101010] border border-zinc-800 text-xs text-cyan-300"
          >
            OFFAT Help
          </button>
          <button
            type="button"
            onClick={() => onOpenHelp('schemathesis')}
            className="px-2.5 py-1.5 rounded bg-[#101010] border border-zinc-800 text-xs text-cyan-300"
          >
            Schemathesis Help
          </button>
          <button
            type="button"
            onClick={() => onOpenHelp('pynt')}
            className="px-2.5 py-1.5 rounded bg-[#101010] border border-zinc-800 text-xs text-cyan-300"
          >
            Pynt Help
          </button>
        </div>
      </div>

      <NoProjectBanner selectedProjectId={selectedProjectId} />

      <RiskSelectorPanel
        module="api"
        riskLevel={riskLevel}
        onChangeRisk={setRiskLevel}
        approveHighRisk={approveHighRisk}
        onChangeApproveHighRisk={setApproveHighRisk}
      />

      <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-4 space-y-4 text-xs">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div className="md:col-span-2">
            <label className="block text-zinc-400 mb-1">Authorized API Base URL</label>
            <input
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              placeholder="https://api.authorized.example.com"
              className="w-full p-2.5 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100"
            />
          </div>
          <div>
            <label className="block text-zinc-400 mb-1">API Definition Format</label>
            <select
              value={specFormat}
              onChange={(e) => setSpecFormat(e.target.value as 'auto' | 'openapi' | 'postman' | 'wsdl')}
              className="w-full p-2.5 rounded bg-[#101010] border border-zinc-800 text-zinc-100"
            >
              <option value="auto">Auto-Detect (Spec / Discovery)</option>
              <option value="openapi">OpenAPI / Swagger JSON</option>
              <option value="postman">Postman Collection v2.x</option>
              <option value="wsdl">WSDL XML Service Spec</option>
            </select>
          </div>
        </div>

        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <label className="text-zinc-400">OpenAPI / Postman / WSDL Definition (Optional — Auto-probes well-known paths if blank)</label>
            <label className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#101010] border border-zinc-700 text-cyan-300 cursor-pointer">
              <Upload className="w-3.5 h-3.5" /> Import Spec File
              <input type="file" accept=".json,.xml,.wsdl,.txt" className="hidden" onChange={(e) => e.target.files?.[0] && handleSpecUpload(e.target.files[0])} />
            </label>
          </div>
          <textarea
            rows={4}
            value={specText}
            onChange={(e) => setSpecText(e.target.value)}
            placeholder='{"openapi": "3.0.1", "paths": {"/api/v1/users": {"get": ...}}}'
            className="w-full p-2.5 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100"
          />
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          <div>
            <label className="block text-zinc-400 mb-1 flex items-center gap-1">
              <KeyRound className="w-3.5 h-3.5 text-cyan-400" /> Primary Test Identity Header (Optional, Not Logged)
            </label>
            <input
              type="password"
              value={authHeader}
              onChange={(e) => setAuthHeader(e.target.value)}
              placeholder="Bearer <authorized-test-token-userA>"
              className="w-full p-2.5 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100"
            />
          </div>
          <div>
            <label className="block text-zinc-400 mb-1 flex items-center gap-1">
              <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" /> Secondary Test Identity Header (Dual-Token BOLA/BFLA Check)
            </label>
            <input
              type="password"
              value={secondaryAuthHeader}
              onChange={(e) => setSecondaryAuthHeader(e.target.value)}
              placeholder="Bearer <authorized-test-token-userB>"
              className="w-full p-2.5 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-4 text-zinc-300">
          <label className="flex items-center gap-1.5">
            <input type="checkbox" checked={runKiterunner} onChange={(e) => setRunKiterunner(e.target.checked)} />
            Kiterunner (<code className="text-cyan-300">routes-small.kite</code> / <code className="text-violet-300">routes-large.kite</code>)
          </label>
          <label className="flex items-center gap-1.5">
            <input type="checkbox" checked={runJsDiscovery} onChange={(e) => setRunJsDiscovery(e.target.checked)} />
            JS/TS Endpoint &amp; Secret Inspection
          </label>
          <label className="flex items-center gap-1.5">
            <input type="checkbox" checked={runNuclei} onChange={(e) => setRunNuclei(e.target.checked)} />
            Nuclei API Check
          </label>
          <label className="flex items-center gap-1.5">
            <input type="checkbox" checked={runSchemathesis} onChange={(e) => setRunSchemathesis(e.target.checked)} />
            Schemathesis OpenAPI Audit
          </label>
          <label className="flex items-center gap-1.5">
            <input type="checkbox" checked={runPynt} onChange={(e) => setRunPynt(e.target.checked)} />
            Pynt API Security
          </label>
          <label className="flex items-center gap-1.5">
            <input type="checkbox" checked={runSqliCheck} onChange={(e) => setRunSqliCheck(e.target.checked)} />
            Non-Destructive Parameter SQLi Validation
          </label>
          {runSqliCheck && (
            <select
              value={sqliEngine}
              onChange={(e) => setSqliEngine(e.target.value as 'auto' | 'sqlmap' | 'ghauri')}
              className="p-1.5 rounded bg-[#101010] border border-zinc-800 text-zinc-100"
            >
              <option value="auto">SQLMap -&gt; Ghauri Fallback</option>
              <option value="sqlmap">SQLMap Only</option>
              <option value="ghauri">Ghauri First</option>
            </select>
          )}
        </div>

        <div>
          <label className="block text-zinc-400 mb-1">Optional Kiterunner / API Wordlist Override (Defaults to bundled <code>wordlists/kiterunner/routes-small.kite</code>)</label>
          <div className="flex flex-wrap gap-2">
            <input
              value={customWordlist}
              onChange={(e) => setCustomWordlist(e.target.value)}
              placeholder="Leave empty for bundled routes-small.kite (or select routes-large.kite)"
              className="flex-1 min-w-[220px] p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100"
            />
            {['routes-small.kite', 'routes-large.kite'].map((wl) => (
              <button
                key={wl}
                type="button"
                onClick={() => setCustomWordlist(wl)}
                className={`px-2 py-1 rounded border text-[10px] font-mono ${
                  customWordlist === wl ? 'bg-cyan-950/60 border-cyan-500 text-cyan-300' : 'bg-[#101010] border-zinc-800 text-zinc-300'
                }`}
              >
                {wl}
              </button>
            ))}
          </div>
        </div>

        <ToolPresetOverrideBox
          tools={[
            'offat',
            'arjun',
            ...(runKiterunner ? ['kiterunner'] : []),
            ...(runNuclei ? ['nuclei'] : []),
            ...(runSchemathesis ? ['schemathesis'] : []),
            ...(runPynt ? ['pynt'] : []),
            ...(runSqliCheck ? (sqliEngine === 'sqlmap' ? ['sqlmap'] : sqliEngine === 'ghauri' ? ['ghauri'] : ['sqlmap', 'ghauri']) : []),
          ]}
          selectedProjectId={selectedProjectId}
          defaultTarget={targetUrl.trim() || 'http://127.0.0.1:8080'}
          customToolArgs={customToolArgs}
          onChangeCustomToolArgs={setCustomToolArgs}
          onOpenHelp={onOpenHelp}
        />

        {err && <div className="p-2.5 rounded bg-red-950/60 border border-red-800 text-red-200">{err}</div>}

        <div className="flex flex-wrap items-center gap-3">
          <button
            disabled={!selectedProjectId || !targetUrl.trim() || busy || (riskLevel === 'high' && !approveHighRisk)}
            onClick={async () => {
              setErr('')
              setBusy(true)
              try {
                await api.launchApiAssessment({
                  project_id: selectedProjectId,
                  target_url: targetUrl.trim(),
                  spec_text: specText,
                  spec_format: specFormat,
                  auth_header: authHeader,
                  secondary_auth_header: secondaryAuthHeader,
                  run_kiterunner: runKiterunner,
                  run_js_discovery: runJsDiscovery,
                  run_nuclei: runNuclei,
                  run_schemathesis: runSchemathesis,
                  run_pynt: runPynt,
                  run_sqli_check: runSqliCheck,
                  sqli_engine: sqliEngine,
                  risk_level: riskLevel,
                  approve_high_risk_intrusive: approveHighRisk,
                  custom_wordlist: customWordlist.trim() || undefined,
                  custom_tool_args: customToolArgs,
                })
                onLaunched()
              } catch (e) {
                setErr((e as Error).message)
              } finally {
                setBusy(false)
              }
            }}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 font-semibold text-white"
          >
            <Play className="w-3.5 h-3.5" /> {busy ? 'Launching API Assessment...' : 'Start API Security Assessment'}
          </button>

          {selectedProjectId && (
            <div className="inline-flex flex-wrap gap-1.5">
              {(['html', 'docx', 'pdf'] as const).map((fmt) => (
                <a
                  key={fmt}
                  href={`/api/projects/${encodeURIComponent(selectedProjectId)}/reports/${fmt}?module=api`}
                  target="_blank"
                  rel="noreferrer"
                  className="px-3 py-2 rounded bg-[#101010] border border-zinc-800 hover:border-cyan-600 text-cyan-300 uppercase text-[11px] font-semibold"
                >
                  API {fmt}
                </a>
              ))}
            </div>
          )}
        </div>
      </div>

      <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-4 space-y-3 text-xs">
        <h2 className="text-sm font-semibold text-zinc-100">Recorded API Assessments &amp; Endpoint Inventories</h2>
        {history.length === 0 ? (
          <div className="text-zinc-500">No API assessments recorded for this project yet.</div>
        ) : (
          <div className="space-y-3">
            {history.map((rec) => (
              <div key={rec.id} className="p-3 rounded bg-[#050505] border border-zinc-800 space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono font-semibold text-cyan-300">{rec.base_url}</span>
                  <span className="text-zinc-400">
                    Spec: {rec.spec_type} &bull; Auth: {rec.auth_mode} &bull; Endpoints: {rec.endpoints_count} &bull; Findings: {rec.findings_count}
                  </span>
                </div>
                {rec.endpoints.length > 0 && (
                  <div className="flex flex-wrap gap-1.5 pt-1">
                    {rec.endpoints.slice(0, 12).map((ep, idx) => (
                      <span key={idx} className="px-2 py-0.5 rounded bg-[#101010] border border-zinc-800 font-mono text-[10px] text-zinc-300">
                        {ep.method} {ep.path}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}
