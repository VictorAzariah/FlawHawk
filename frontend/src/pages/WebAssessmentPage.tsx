import { useEffect, useState } from 'react'
import { Bug, Globe, HelpCircle, ListTree, Play, RefreshCw, Search, SlidersHorizontal, Trash2 } from 'lucide-react'
import { api } from '../api/client'
import { CommandPreviewPanel, NoProjectBanner, PreScanChecklistPanel, ProjectProfileToolbar, RiskSelectorPanel, ToolPresetOverrideBox } from '../components/AssessmentWidgets'
import type { DiscoveredEndpointRecord, RiskLevel } from '../types'

const PARAM_CATEGORY_BADGES: Record<string, { label: string; cls: string }> = {
  sqli: { label: 'SQLi Review', cls: 'bg-red-950/60 border-red-800/70 text-red-300' },
  xss: { label: 'XSS Review', cls: 'bg-amber-950/60 border-amber-800/70 text-amber-300' },
  ssrf_redirect: { label: 'SSRF/Redirect', cls: 'bg-violet-950/60 border-violet-800/70 text-violet-300' },
  path_lfi: { label: 'Path/LFI', cls: 'bg-orange-950/60 border-orange-800/70 text-orange-300' },
  idor_authz: { label: 'IDOR/AuthZ', cls: 'bg-cyan-950/60 border-cyan-800/70 text-cyan-300' },
  cmd_review: { label: 'Cmd Review', cls: 'bg-rose-950/60 border-rose-800/70 text-rose-300' },
}

export function WebAssessmentPage({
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
  const [subTab, setSubTab] = useState<'mode3' | 'param_mine' | 'endpoints' | 'offat' | 'wapiti' | 'katana'>('mode3')
  const [showChecklist, setShowChecklist] = useState(true)
  const [urlsInput, setUrlsInput] = useState('')
  const [urlValidation, setUrlValidation] = useState<Record<string, unknown> | null>(null)
  const [confirmInvalidUrl, setConfirmInvalidUrl] = useState(false)
  const [dirToolPref, setDirToolPref] = useState('auto')
  const [burpProxy, setBurpProxy] = useState('')
  const [customWordlist, setCustomWordlist] = useState('')
  const [runNuclei, setRunNuclei] = useState(true)
  const [runKatana, setRunKatana] = useState(true)
  const [runWapiti, setRunWapiti] = useState(false)
  const [runWhatweb, setRunWhatweb] = useState(false)
  const [runNikto, setRunNikto] = useState(false)
  const [runOffatSpec, setRunOffatSpec] = useState(true)
  const [runDnsTls, setRunDnsTls] = useState(true)
  const [runJsAnalysis, setRunJsAnalysis] = useState(true)
  const [runParamMining, setRunParamMining] = useState(false)
  const [runPassiveArchive, setRunPassiveArchive] = useState(true)
  const [runSqliCheck, setRunSqliCheck] = useState(false)
  const [sqliEngine, setSqliEngine] = useState<'auto' | 'sqlmap' | 'ghauri'>('auto')
  const [riskLevel, setRiskLevel] = useState<RiskLevel>('medium')
  const [approveHighRisk, setApproveHighRisk] = useState(false)
  const [customToolArgs, setCustomToolArgs] = useState<Record<string, string>>({})

  // Standalone Parameter Mining
  const [pmUrls, setPmUrls] = useState('http://127.0.0.1:8080')
  const [pmUseArjun, setPmUseArjun] = useState(true)
  const [pmRate, setPmRate] = useState(3)

  // Discovered Endpoints & Suspected Parameters Inventory
  const [endpoints, setEndpoints] = useState<DiscoveredEndpointRecord[]>([])
  const [epSource, setEpSource] = useState('')
  const [epCat, setEpCat] = useState('')
  const [epWorkingOnly, setEpWorkingOnly] = useState(false)
  const [epCleanOnly, setEpCleanOnly] = useState(true)
  const [epQuery, setEpQuery] = useState('')
  const [epLoading, setEpLoading] = useState(false)

  const loadEndpoints = async () => {
    if (!selectedProjectId) return
    setEpLoading(true)
    try {
      const rows = await api.listDiscoveredEndpoints(selectedProjectId, {
        source: epSource || undefined,
        category: epCat || undefined,
        q: epQuery.trim() || undefined,
      })
      setEndpoints(rows)
    } catch {
      // ignore
    } finally {
      setEpLoading(false)
    }
  }

  useEffect(() => {
    if (subTab === 'endpoints') {
      loadEndpoints()
    }
  }, [subTab, selectedProjectId, epSource, epCat])

  // OFFAT
  const [offatTarget, setOffatTarget] = useState('http://127.0.0.1:8080')
  const [offatSpecUrl, setOffatSpecUrl] = useState('http://127.0.0.1:8080/openapi.json')
  const [offatSpecJson, setOffatSpecJson] = useState('')
  const [offatSourceDir, setOffatSourceDir] = useState('')
  const [offatApproveLive, setOffatApproveLive] = useState(false)

  // Wapiti standalone
  const [wapitiTarget, setWapitiTarget] = useState('http://127.0.0.1:8080')
  const [wapitiModules, setWapitiModules] = useState('http_headers,cookieflags,csp,htaccess,backup')
  const [wapitiApproveIntrusive, setWapitiApproveIntrusive] = useState(false)

  // Katana standalone
  const [katanaTarget, setKatanaTarget] = useState('http://127.0.0.1:8080')
  const [katanaDepth, setKatanaDepth] = useState(2)
  const [err, setErr] = useState('')

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-zinc-100">Web, API &amp; Crawler Security Assessment</h1>
          <p className="text-xs text-zinc-400">
            6-stage pipeline: `httpx` probing, safe `Nuclei`, `PathPlunderer` (`common.txt`), `Katana` JS crawl, `Wapiti` safe modules, and `OWASP OFFAT` API analysis.
          </p>
        </div>
        <ProjectProfileToolbar
          selectedProjectId={selectedProjectId}
          onSelectProject={onSelectProject}
          showChecklist={showChecklist}
          onToggleChecklist={() => setShowChecklist(!showChecklist)}
        />
      </div>

      <PreScanChecklistPanel
        show={showChecklist}
        filterIds={['web_tls_assessor', 'pathplunderer_dir', 'nuclei_safe', 'katana_crawl', 'offat_spec', 'wapiti_safe']}
        onOpenHelp={onOpenHelp}
      />

      <RiskSelectorPanel
        module="web"
        riskLevel={riskLevel}
        onChangeRisk={setRiskLevel}
        approveHighRisk={approveHighRisk}
        onChangeApproveHighRisk={setApproveHighRisk}
      />

      <div className="flex flex-wrap gap-2">
        {[
          { id: 'mode3' as const, label: 'Mode 3: Full Web Pipeline', icon: Globe },
          { id: 'param_mine' as const, label: 'Param Mining (Arjun)', icon: SlidersHorizontal },
          { id: 'endpoints' as const, label: 'Endpoints & Params', icon: ListTree },
          { id: 'offat' as const, label: 'OWASP OFFAT (API Security)', icon: Bug },
          { id: 'wapiti' as const, label: 'Wapiti Web Scanner', icon: Search },
          { id: 'katana' as const, label: 'Katana Web & JS Crawler', icon: Globe },
        ].map((tab) => {
          const Icon = tab.icon
          return (
            <button
              key={tab.id}
              onClick={() => {
                setSubTab(tab.id)
                setErr('')
              }}
              className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded text-xs font-medium border transition ${
                subTab === tab.id ? 'bg-cyan-950/50 border-cyan-500 text-cyan-300' : 'bg-[#0A0A0A] border-zinc-800 text-zinc-400 hover:text-zinc-200'
              }`}
            >
              <Icon className="w-3.5 h-3.5" /> {tab.label}
            </button>
          )
        })}
        {onOpenHelp && (
          <div className="flex flex-wrap gap-1 ml-auto">
            {['pathplunderer', 'nuclei', 'katana', 'arjun', 'wapiti', 'offat', 'httpx', 'whatweb', 'nikto'].map((tn) => (
              <button
                key={tn}
                onClick={() => onOpenHelp(tn)}
                className="inline-flex items-center gap-1 px-2 py-1 rounded bg-[#0A0A0A] border border-zinc-800 text-[11px] text-cyan-300 hover:border-cyan-600"
              >
                <HelpCircle className="w-3 h-3" /> {tn}
              </button>
            ))}
          </div>
        )}
      </div>

      {err && <div className="p-3 rounded border border-red-700/70 bg-red-950/50 text-red-300 text-xs">{err}</div>}

      <NoProjectBanner selectedProjectId={selectedProjectId} />

      {subTab === 'mode3' && (
        <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-5 space-y-4 text-xs">
          <div className="flex items-center gap-2">
            <Globe className="w-4 h-4 text-emerald-400" />
            <h2 className="text-sm font-semibold text-zinc-100">Mode 3: Web Application Targets (Domains / HTTP / HTTPS / Custom Ports)</h2>
          </div>
          <textarea
            rows={4}
            value={urlsInput}
            onChange={(e) => setUrlsInput(e.target.value)}
            placeholder={'http://127.0.0.1:8080\nhttps://app.example.com'}
            className="w-full p-3 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100 focus:border-cyan-500 outline-none"
          />
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <div>
              <label className="block text-zinc-400 mb-1">Directory Discovery Order</label>
              <select value={dirToolPref} onChange={(e) => setDirToolPref(e.target.value)} className="w-full p-2 rounded bg-[#101010] border border-zinc-800 text-zinc-100">
                <option value="auto">Auto (PathPlunderer → Gobuster → Feroxbuster → Built-in)</option>
                <option value="pathplunderer">Bundled PathPlunderer v4.3 (-m dir safe)</option>
                <option value="gobuster">Gobuster</option>
                <option value="feroxbuster">Feroxbuster</option>
                <option value="builtin">Built-in Rate-Governed Scanner</option>
              </select>
            </div>
            <div>
              <label className="block text-zinc-400 mb-1">Burp Proxy Override (Uses Burp Switch by Default)</label>
              <input value={burpProxy} onChange={(e) => setBurpProxy(e.target.value)} placeholder="Leave blank to use Burp page toggle" className="w-full p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100" />
            </div>
            <div>
              <label className="block text-zinc-400 mb-1">Custom Wordlist Path (Defaults to common.txt)</label>
              <input value={customWordlist} onChange={(e) => setCustomWordlist(e.target.value)} placeholder="Defaults to PathPlunderer common.txt" className="w-full p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100" />
            </div>
          </div>
          <div className="grid grid-cols-2 md:grid-cols-3 gap-2.5">
            <label className="flex items-center gap-2 text-zinc-200 cursor-pointer">
              <input type="checkbox" checked={runNuclei} onChange={(e) => setRunNuclei(e.target.checked)} className="accent-cyan-500" />
              Stage 2: Nuclei ({riskLevel === 'low' ? 'safe tags' : 'default CVE/vuln templates, non-DoS'})
            </label>
            <label className="flex items-center gap-2 text-zinc-200 cursor-pointer">
              <input type="checkbox" checked={runKatana} onChange={(e) => setRunKatana(e.target.checked)} className="accent-cyan-500" />
              Stage 4: Katana Web/JS crawl
            </label>
            <label className="flex items-center gap-2 text-zinc-200 cursor-pointer">
              <input type="checkbox" checked={runOffatSpec} onChange={(e) => setRunOffatSpec(e.target.checked)} className="accent-cyan-500" />
              Stage 5: OFFAT OpenAPI spec check
            </label>
            <label className="flex items-center gap-2 text-zinc-200 cursor-pointer">
              <input type="checkbox" checked={runWapiti} onChange={(e) => setRunWapiti(e.target.checked)} className="accent-cyan-500" />
              Stage 5: Wapiti ({riskLevel === 'low' ? 'safe modules' : 'default modules'})
            </label>
            <label className="flex items-center gap-2 text-zinc-200 cursor-pointer">
              <input type="checkbox" checked={runWhatweb} onChange={(e) => setRunWhatweb(e.target.checked)} className="accent-cyan-500" />
              WhatWeb (-a 1 fingerprint)
            </label>
            <label className="flex items-center gap-2 text-zinc-200 cursor-pointer">
              <input type="checkbox" checked={runNikto} onChange={(e) => setRunNikto(e.target.checked)} className="accent-cyan-500" />
              Nikto ({riskLevel === 'low' ? 'Tuning 12 safe' : 'Full non-DoS tuning'})
            </label>
            <label className="flex items-center gap-2 text-zinc-200 cursor-pointer">
              <input type="checkbox" checked={runDnsTls} onChange={(e) => setRunDnsTls(e.target.checked)} className="accent-cyan-500" />
              Include DNS/TLS posture
            </label>
            <label className="flex items-center gap-2 text-zinc-200 cursor-pointer">
              <input type="checkbox" checked={runJsAnalysis} onChange={(e) => setRunJsAnalysis(e.target.checked)} className="accent-cyan-500" />
              JS/TS &amp; SourceMap Secret Analysis
            </label>
            <label className="flex items-center gap-2 text-cyan-200 cursor-pointer">
              <input type="checkbox" checked={runParamMining} onChange={(e) => setRunParamMining(e.target.checked)} className="accent-cyan-500" />
              Parameter Mining (Arjun + review hints)
            </label>
            <label className="flex items-center gap-2 text-emerald-200 cursor-pointer">
              <input type="checkbox" checked={runPassiveArchive} onChange={(e) => setRunPassiveArchive(e.target.checked)} className="accent-emerald-500" />
              urlscan.io + Wayback CDX (public sites + live check)
            </label>
            <label className="flex items-center gap-2 text-zinc-200 cursor-pointer">
              <input type="checkbox" checked={runSqliCheck} onChange={(e) => setRunSqliCheck(e.target.checked)} className="accent-amber-500" />
              SQLMap / Ghauri Non-Destructive Check
            </label>
            {runSqliCheck && (
              <select value={sqliEngine} onChange={(e) => setSqliEngine(e.target.value as 'auto' | 'sqlmap' | 'ghauri')} className="p-1.5 rounded bg-[#101010] border border-zinc-800 text-zinc-100">
                <option value="auto">Engine: SQLMap -&gt; Ghauri Fallback</option>
                <option value="sqlmap">Engine: SQLMap Preferred</option>
                <option value="ghauri">Engine: Ghauri First</option>
              </select>
            )}
          </div>
          {urlValidation && (
            <div className="p-3 rounded bg-[#050505] border border-zinc-800 space-y-1">
              <div className="text-emerald-400">Valid URLs: {JSON.stringify(urlValidation.valid_urls)}</div>
              {Boolean(urlValidation.requires_confirmation) && (
                <label className="flex items-center gap-2 text-amber-300">
                  <input type="checkbox" checked={confirmInvalidUrl} onChange={(e) => setConfirmInvalidUrl(e.target.checked)} />
                  Confirm ignoring invalid/out-of-scope entries
                </label>
              )}
            </div>
          )}
          <ToolPresetOverrideBox
            tools={[
              'httpx',
              'pathplunderer',
              ...(runNuclei ? ['nuclei'] : []),
              ...(runKatana ? ['katana'] : []),
              ...(runOffatSpec ? ['offat'] : []),
              ...(runWapiti ? ['wapiti'] : []),
              ...(runWhatweb ? ['whatweb'] : []),
              ...(runNikto ? ['nikto'] : []),
              ...(runParamMining ? ['arjun'] : []),
              ...(runDnsTls ? ['sslscan', 'testssl'] : []),
              ...(runSqliCheck ? (sqliEngine === 'sqlmap' ? ['sqlmap'] : sqliEngine === 'ghauri' ? ['ghauri'] : ['sqlmap', 'ghauri']) : []),
            ]}
            selectedProjectId={selectedProjectId}
            defaultTarget={urlsInput.split(/[\s,]+/)[0] || 'http://127.0.0.1:8080'}
            customToolArgs={customToolArgs}
            onChangeCustomToolArgs={setCustomToolArgs}
            onOpenHelp={onOpenHelp}
          />
          <div className="flex gap-2">
            <button
              disabled={!selectedProjectId}
              onClick={async () => {
                setErr('')
                try {
                  setUrlValidation(await api.validateUrls(selectedProjectId, urlsInput))
                } catch (e) {
                  setErr((e as Error).message)
                }
              }}
              className="px-3.5 py-2 rounded bg-[#101010] hover:bg-zinc-900 disabled:opacity-50 border border-zinc-700 text-zinc-200"
            >
              Validate URLs
            </button>
            <button
              onClick={async () => {
                setErr('')
                try {
                  await api.launchMode3({
                    project_id: selectedProjectId,
                    raw_urls: urlsInput,
                    confirm_ignore_invalid: confirmInvalidUrl,
                    dir_tool_preference: dirToolPref,
                    burp_proxy_url: burpProxy,
                    custom_wordlist: customWordlist || null,
                    run_nuclei: runNuclei,
                    run_katana: runKatana,
                    run_wapiti: runWapiti,
                    run_whatweb: runWhatweb,
                    run_nikto: runNikto,
                    run_offat_spec: runOffatSpec,
                    run_dns_tls_audit: runDnsTls,
                    run_js_analysis: runJsAnalysis,
                    run_param_mining: runParamMining,
                    run_passive_archive: runPassiveArchive,
                    run_sqli_check: runSqliCheck,
                    sqli_engine: sqliEngine,
                    risk_level: riskLevel,
                    approve_high_risk_intrusive: approveHighRisk,
                    custom_tool_args: customToolArgs,
                  })
                  onLaunched()
                } catch (e) {
                  setErr((e as Error).message)
                }
              }}
              disabled={!selectedProjectId || (riskLevel === 'high' && !approveHighRisk)}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 font-semibold text-black"
            >
              <Play className="w-3.5 h-3.5" /> Start Web Assessment
            </button>
            {selectedProjectId && (
              <div className="inline-flex flex-wrap gap-1.5">
                {(['html', 'docx', 'pdf'] as const).map((fmt) => (
                  <a
                    key={fmt}
                    href={`/api/projects/${encodeURIComponent(selectedProjectId)}/reports/${fmt}?module=web`}
                    target="_blank"
                    rel="noreferrer"
                    className="px-3 py-2 rounded bg-[#101010] border border-zinc-800 hover:border-cyan-600 text-cyan-300 uppercase text-[11px] font-semibold"
                  >
                    Web {fmt}
                  </a>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {subTab === 'param_mine' && (
        <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-5 space-y-4 text-xs">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">HTTP Parameter Mining (Arjun + Passive URL Extraction)</h2>
              <p className="text-zinc-400">
                Discovers hidden query parameters and classifies suspected review candidates (SQLi, XSS, SSRF/Redirect, Path/LFI, IDOR/AuthZ, Command Exec) inside the Endpoints &amp; Params tab without sending exploit payloads.
              </p>
            </div>
            {onOpenHelp && (
              <button onClick={() => onOpenHelp('arjun')} className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#101010] border border-zinc-700 text-cyan-300">
                <HelpCircle className="w-3.5 h-3.5" /> Arjun Help
              </button>
            )}
          </div>
          <textarea
            rows={4}
            value={pmUrls}
            onChange={(e) => setPmUrls(e.target.value)}
            placeholder={'http://127.0.0.1:8080/search\nhttp://127.0.0.1:8080/api/items?id=1'}
            className="w-full p-3 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100 focus:border-cyan-500 outline-none"
          />
          <div className="flex flex-wrap items-center gap-4">
            <label className="flex items-center gap-2 text-zinc-200 cursor-pointer">
              <input type="checkbox" checked={pmUseArjun} onChange={(e) => setPmUseArjun(e.target.checked)} className="accent-cyan-500" />
              Run active Arjun hidden-parameter discovery
            </label>
            <label className="flex items-center gap-2 text-zinc-400">
              Rate (req/s):
              <input type="number" min={0.5} max={10} step={0.5} value={pmRate} onChange={(e) => setPmRate(Number(e.target.value) || 2)} className="w-20 p-1.5 rounded bg-[#050505] border border-zinc-800 text-zinc-100" />
            </label>
          </div>
          <div className="flex gap-2">
            <button
              disabled={!selectedProjectId}
              onClick={async () => {
                setErr('')
                try {
                  await api.launchParamMining({
                    project_id: selectedProjectId,
                    raw_urls: pmUrls,
                    use_arjun: pmUseArjun,
                    rate_limit_rps: pmRate,
                    custom_tool_args: customToolArgs,
                  })
                  onLaunched()
                } catch (e) {
                  setErr((e as Error).message)
                }
              }}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 font-semibold text-black"
            >
              <Play className="w-3.5 h-3.5" /> Start Parameter Mining
            </button>
            <button
              type="button"
              onClick={() => setSubTab('endpoints')}
              className="px-3.5 py-2 rounded bg-[#101010] border border-zinc-700 text-zinc-200"
            >
              View Endpoints &amp; Params →
            </button>
          </div>
        </div>
      )}

      {subTab === 'endpoints' && (
        <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-5 space-y-4 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">Discovered Endpoints &amp; Suspected Parameters ({endpoints.length})</h2>
              <p className="text-zinc-400">
                Aggregated from Katana crawling, directory discovery (`PathPlunderer` / `Gobuster` / `Feroxbuster`), JS analysis, HTML forms, and `Arjun` parameter mining. Suspected tags indicate manual review candidates only.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={loadEndpoints}
                disabled={epLoading || !selectedProjectId}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-black font-semibold"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${epLoading ? 'animate-spin' : ''}`} /> Refresh
              </button>
              <button
                type="button"
                disabled={!selectedProjectId || endpoints.length === 0}
                onClick={async () => {
                  await api.clearDiscoveredEndpoints(selectedProjectId)
                  setEndpoints([])
                }}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-[#101010] border border-zinc-700 text-zinc-300 hover:text-rose-300 disabled:opacity-40"
              >
                <Trash2 className="w-3.5 h-3.5" /> Clear
              </button>
            </div>
          </div>

          {(() => {
            const ppRows = endpoints.filter((e) => e.source.toLowerCase().includes('pathplunderer') || e.source.toLowerCase().includes('gobuster') || e.source.toLowerCase().includes('feroxbuster'))
            if (ppRows.length === 0) return null
            const okCnt = ppRows.filter((e) => e.status_code != null && e.status_code >= 200 && e.status_code < 300).length
            const redirCnt = ppRows.filter((e) => e.status_code != null && e.status_code >= 300 && e.status_code < 400).length
            return (
              <div className="bg-emerald-950/25 border border-emerald-700/50 rounded-lg p-3 flex flex-wrap items-center justify-between gap-2">
                <div className="text-xs text-emerald-100">
                  <strong>PathPlunderer / Directory Discovery Results:</strong>{' '}
                  <span className="font-mono text-emerald-300">{ppRows.length}</span> path(s) found
                  (<span className="text-emerald-300">{okCnt} 2xx</span>, <span className="text-cyan-300">{redirCnt} 3xx</span>) — click any URL below to inspect manually.
                </div>
                <button
                  type="button"
                  onClick={() => setEpSource(epSource === 'pathplunderer' ? '' : 'pathplunderer')}
                  className="px-2.5 py-1 rounded bg-emerald-800 hover:bg-emerald-700 text-white text-[11px] font-semibold"
                >
                  {epSource === 'pathplunderer' ? 'Show All Sources' : 'Filter PathPlunderer Only'}
                </button>
              </div>
            )
          })()}

          <div className="flex flex-wrap gap-2">
            <input
              value={epQuery}
              onChange={(e) => setEpQuery(e.target.value)}
              onKeyDown={(e) => { if (e.key === 'Enter') loadEndpoints() }}
              placeholder="Search URL, parameter, or tag..."
              className="flex-1 min-w-[200px] p-2 rounded bg-[#050505] border border-zinc-800 text-zinc-100"
            />
            <select value={epSource} onChange={(e) => setEpSource(e.target.value)} className="p-2 rounded bg-[#101010] border border-zinc-800 text-zinc-100">
              <option value="">All Sources</option>
              <option value="pathplunderer">pathplunderer</option>
              <option value="katana">katana</option>
              <option value="katana_js">katana_js</option>
              <option value="urlscan">urlscan</option>
              <option value="wayback_cdx">wayback_cdx</option>
              <option value="gobuster">gobuster</option>
              <option value="feroxbuster">feroxbuster</option>
              <option value="arjun">arjun</option>
              <option value="js_analyzer">js_analyzer</option>
              <option value="html_form">html_form</option>
              <option value="url_param_parser">url_param_parser</option>
            </select>
            <select value={epCat} onChange={(e) => setEpCat(e.target.value)} className="p-2 rounded bg-[#101010] border border-zinc-800 text-zinc-100">
              <option value="">All Suspected Categories</option>
              {Object.entries(PARAM_CATEGORY_BADGES).map(([k, v]) => (
                <option key={k} value={k}>{v.label}</option>
              ))}
            </select>
            <label className="flex items-center gap-1.5 px-2.5 py-1.5 rounded bg-[#050505] border border-zinc-800 text-emerald-300 cursor-pointer">
              <input type="checkbox" checked={epWorkingOnly} onChange={(e) => setEpWorkingOnly(e.target.checked)} className="accent-emerald-500" />
              Working (2xx/3xx)
            </label>
            <label className="flex items-center gap-1.5 px-2.5 py-1.5 rounded bg-[#050505] border border-zinc-800 text-cyan-300 cursor-pointer">
              <input type="checkbox" checked={epCleanOnly} onChange={(e) => setEpCleanOnly(e.target.checked)} className="accent-cyan-500" />
              Hide noisy archive URLs
            </label>
          </div>

          <div className="overflow-auto max-h-[460px] border border-zinc-800/80 rounded">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#050505] text-zinc-400 border-b border-zinc-800 sticky top-0">
                <tr>
                  <th className="p-2.5">Endpoint URL</th>
                  <th className="p-2.5">Method</th>
                  <th className="p-2.5">Source</th>
                  <th className="p-2.5">Status</th>
                  <th className="p-2.5">Parameters</th>
                  <th className="p-2.5">Suspected Review Categories</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/70">
                {(() => {
                  const visible = endpoints
                    .filter((ep) => !epWorkingOnly || (ep.status_code != null && ep.status_code >= 200 && ep.status_code < 400))
                    .filter((ep) => !epCleanOnly || ep.url.length <= 180)
                    .sort((a, b) => {
                      const aDir = a.source.toLowerCase().includes('pathplunderer') ? 0 : 1
                      const bDir = b.source.toLowerCase().includes('pathplunderer') ? 0 : 1
                      if (aDir !== bDir) return aDir - bDir
                      const aOk = a.status_code != null && a.status_code >= 200 && a.status_code < 400 ? 0 : 1
                      const bOk = b.status_code != null && b.status_code >= 200 && b.status_code < 400 ? 0 : 1
                      return aOk - bOk
                    })
                  if (visible.length === 0) {
                    return (
                      <tr>
                        <td colSpan={6} className="p-4 text-zinc-500 text-center">
                          No endpoints match current filter. Run Mode 3 Web Assessment, Katana Crawl, or Parameter Mining.
                        </td>
                      </tr>
                    )
                  }
                  return visible.map((ep) => (
                  <tr key={ep.id} className="hover:bg-[#101010]">
                    <td className="p-2.5 font-mono text-[11px] break-all max-w-md">
                      <a href={ep.url} target="_blank" rel="noreferrer" className="text-sky-300 hover:underline">{ep.url}</a>
                    </td>
                    <td className="p-2.5 font-mono text-[11px] text-cyan-300">{ep.method}</td>
                    <td className="p-2.5 text-[11px] text-zinc-400">{ep.source}</td>
                    <td className="p-2.5 font-mono text-[11px]">
                      {ep.status_code == null ? (
                        <span className="text-zinc-600">-</span>
                      ) : ep.status_code >= 200 && ep.status_code < 300 ? (
                        <span className="text-emerald-400">{ep.status_code}</span>
                      ) : ep.status_code >= 300 && ep.status_code < 400 ? (
                        <span className="text-cyan-400">{ep.status_code}</span>
                      ) : ep.status_code === 401 || ep.status_code === 403 ? (
                        <span className="text-amber-400">{ep.status_code}</span>
                      ) : (
                        <span className="text-rose-400">{ep.status_code}</span>
                      )}
                    </td>
                    <td className="p-2.5 font-mono text-[11px] text-emerald-300">
                      {ep.parameters.length > 0 ? ep.parameters.join(', ') : <span className="text-zinc-600">-</span>}
                    </td>
                    <td className="p-2.5">
                      <div className="flex flex-wrap gap-1">
                        {ep.suspected_categories.length === 0 && <span className="text-zinc-600">-</span>}
                        {ep.suspected_categories.map((cat) => {
                          const meta = PARAM_CATEGORY_BADGES[cat] || { label: cat, cls: 'bg-zinc-900 border-zinc-700 text-zinc-300' }
                          return (
                            <span key={cat} className={`px-1.5 py-0.5 rounded border text-[10px] font-medium ${meta.cls}`}>
                              {meta.label}
                            </span>
                          )
                        })}
                      </div>
                    </td>
                  </tr>
                ))
                })()}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {subTab === 'offat' && (
        <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-5 space-y-4 text-xs">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">OWASP OFFAT API Security Assessment</h2>
              <p className="text-zinc-400">Performs offline OpenAPI/Swagger specification analysis and optional source-route mapping; live testing requires explicit confirmation.</p>
            </div>
            {onOpenHelp && (
              <button onClick={() => onOpenHelp('offat')} className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#101010] border border-zinc-700 text-cyan-300">
                <HelpCircle className="w-3.5 h-3.5" /> OFFAT Help
              </button>
            )}
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div>
              <label className="block text-zinc-400 mb-1">API Server Target URL</label>
              <input value={offatTarget} onChange={(e) => setOffatTarget(e.target.value)} className="w-full p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100" />
            </div>
            <div>
              <label className="block text-zinc-400 mb-1">OpenAPI / Swagger Spec URL</label>
              <input value={offatSpecUrl} onChange={(e) => setOffatSpecUrl(e.target.value)} className="w-full p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100" />
            </div>
          </div>
          <div>
            <label className="block text-zinc-400 mb-1">Local Source Directory for Static Route Inventory (Optional)</label>
            <input value={offatSourceDir} onChange={(e) => setOffatSourceDir(e.target.value)} placeholder="Optional path to FastAPI/Express source tree" className="w-full p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100" />
          </div>
          <div>
            <label className="block text-zinc-400 mb-1">Or Paste OpenAPI JSON Spec Directly (Offline Mode)</label>
            <textarea rows={3} value={offatSpecJson} onChange={(e) => setOffatSpecJson(e.target.value)} placeholder='{"openapi":"3.0.0","paths":{"/users":{"get":{}}}}' className="w-full p-2.5 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100" />
          </div>
          <label className="flex items-center gap-2 text-amber-300 cursor-pointer">
            <input type="checkbox" checked={offatApproveLive} onChange={(e) => setOffatApproveLive(e.target.checked)} className="accent-amber-500" />
            Approve active live OFFAT HTTP API probing against authorized target (unchecked = spec/source-only static audit)
          </label>
          <ToolPresetOverrideBox
            tools={['offat']}
            selectedProjectId={selectedProjectId}
            defaultTarget={offatTarget || 'http://127.0.0.1:8080'}
            customToolArgs={customToolArgs}
            onChangeCustomToolArgs={setCustomToolArgs}
            onOpenHelp={onOpenHelp}
          />
          <button
            onClick={async () => {
              setErr('')
              try {
                await api.launchOffat({
                  project_id: selectedProjectId,
                  target_url: offatTarget,
                  spec_url: offatSpecJson.trim() ? '' : offatSpecUrl,
                  openapi_spec_json: offatSpecJson,
                  source_dir: offatSourceDir,
                  explicit_live_approval: offatApproveLive,
                  custom_tool_args: customToolArgs,
                })
                onLaunched()
              } catch (e) {
                setErr((e as Error).message)
              }
            }}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-cyan-600 hover:bg-cyan-500 font-semibold text-black"
          >
            <Play className="w-3.5 h-3.5" /> Run OFFAT Assessment
          </button>
        </div>
      )}

      {subTab === 'wapiti' && (
        <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-5 space-y-4 text-xs">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">Wapiti Modular Web Scanner</h2>
              <p className="text-zinc-400">Safe modules (`http_headers`, `cookieflags`, `csp`, `htaccess`, `backup`, `redirect`, `ssl`) run cleanly; intrusive modules (`xss`, `sql`, `file`, `ssrf`) require explicit approval.</p>
            </div>
            {onOpenHelp && (
              <button onClick={() => onOpenHelp('wapiti')} className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#101010] border border-zinc-700 text-cyan-300">
                <HelpCircle className="w-3.5 h-3.5" /> Wapiti Help
              </button>
            )}
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div>
              <label className="block text-zinc-400 mb-1">Authorized URL</label>
              <input value={wapitiTarget} onChange={(e) => setWapitiTarget(e.target.value)} className="w-full p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100" />
            </div>
            <div>
              <label className="block text-zinc-400 mb-1">Modules (Comma-Separated)</label>
              <input value={wapitiModules} onChange={(e) => setWapitiModules(e.target.value)} className="w-full p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100" />
            </div>
          </div>
          <label className="flex items-center gap-2 text-amber-300 cursor-pointer">
            <input type="checkbox" checked={wapitiApproveIntrusive} onChange={(e) => setWapitiApproveIntrusive(e.target.checked)} className="accent-amber-500" />
            Explicitly approve state-testing modules (`xss`, `sql`, `file`, `ssrf`, `csrf`)
          </label>
          <ToolPresetOverrideBox
            tools={['wapiti']}
            selectedProjectId={selectedProjectId}
            defaultTarget={wapitiTarget || 'http://127.0.0.1:8080'}
            customToolArgs={customToolArgs}
            onChangeCustomToolArgs={setCustomToolArgs}
            onOpenHelp={onOpenHelp}
          />
          <button
            onClick={async () => {
              setErr('')
              try {
                await api.launchWapiti({
                  project_id: selectedProjectId,
                  target_url: wapitiTarget,
                  modules: wapitiModules.split(',').map((s) => s.trim()).filter(Boolean),
                  approve_intrusive_modules: wapitiApproveIntrusive,
                  custom_tool_args: customToolArgs,
                })
                onLaunched()
              } catch (e) {
                setErr((e as Error).message)
              }
            }}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-cyan-600 hover:bg-cyan-500 font-semibold text-black"
          >
            <Play className="w-3.5 h-3.5" /> Run Wapiti Scan
          </button>
        </div>
      )}

      {subTab === 'katana' && (
        <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-5 space-y-4 text-xs">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">Katana Scope-Locked Web &amp; JS Endpoint Crawler</h2>
              <p className="text-zinc-400">Extracts endpoints, JavaScript API routes, forms, OpenAPI specs, WebSockets, robots.txt, and sitemap.xml strictly inside target host scope (`-fs fqdn`).</p>
            </div>
            {onOpenHelp && (
              <button onClick={() => onOpenHelp('katana')} className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#101010] border border-zinc-700 text-cyan-300">
                <HelpCircle className="w-3.5 h-3.5" /> Katana Help
              </button>
            )}
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div>
              <label className="block text-zinc-400 mb-1">Authorized Start URL</label>
              <input value={katanaTarget} onChange={(e) => setKatanaTarget(e.target.value)} className="w-full p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100" />
            </div>
            <div>
              <label className="block text-zinc-400 mb-1">Crawl Depth (1–4): {katanaDepth}</label>
              <input type="range" min={1} max={4} value={katanaDepth} onChange={(e) => setKatanaDepth(Number(e.target.value))} className="w-full accent-cyan-500" />
            </div>
          </div>
          <ToolPresetOverrideBox
            tools={['katana']}
            selectedProjectId={selectedProjectId}
            defaultTarget={katanaTarget || 'http://127.0.0.1:8080'}
            customToolArgs={customToolArgs}
            onChangeCustomToolArgs={setCustomToolArgs}
            onOpenHelp={onOpenHelp}
          />
          <button
            onClick={async () => {
              setErr('')
              try {
                await api.launchKatana({ project_id: selectedProjectId, target_url: katanaTarget, depth: katanaDepth, rate_limit_rps: 2.0, custom_tool_args: customToolArgs })
                onLaunched()
              } catch (e) {
                setErr((e as Error).message)
              }
            }}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-cyan-600 hover:bg-cyan-500 font-semibold text-black"
          >
            <Play className="w-3.5 h-3.5" /> Start Katana Crawl
          </button>
        </div>
      )}

      <CommandPreviewPanel selectedProjectId={selectedProjectId} defaultTool="pathplunderer" defaultTarget="http://127.0.0.1:8080" onOpenHelp={onOpenHelp} />
    </div>
  )
}
