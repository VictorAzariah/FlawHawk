import { useEffect, useState } from 'react'
import { Building2, Check, GitCompare, HelpCircle, Network, Play, ShieldAlert, Upload, XCircle } from 'lucide-react'
import { api } from '../api/client'
import { AssetGraph } from '../components/AssetGraph'
import { CommandPreviewPanel, PreScanChecklistPanel, ProjectProfileToolbar, RiskSelectorPanel, ToolPresetOverrideBox } from '../components/AssessmentWidgets'
import { VerificationBadge } from '../components/Badges'
import type { AssessmentRun, Asset, RiskLevel } from '../types'

export function RedTeamPage({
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
  const [rtPrimary, setRtPrimary] = useState('')
  const [rtCompany, setRtCompany] = useState('')
  const [rtExtra, setRtExtra] = useState('')
  const [rtIpRanges, setRtIpRanges] = useState('')
  const [rtActiveApprove, setRtActiveApprove] = useState(false)
  const [rtNmapProfile, setRtNmapProfile] = useState<'default_ports' | 'all_ports'>('default_ports')
  const [rtServiceEnum, setRtServiceEnum] = useState(true)
  const [rtNetAudit, setRtNetAudit] = useState(false)
  const [rtWebDiscovery, setRtWebDiscovery] = useState(true)
  const [rtWebAudit, setRtWebAudit] = useState(false)
  const [rtDirDiscovery, setRtDirDiscovery] = useState(false)
  const [rtNuclei, setRtNuclei] = useState(true)
  const [rtKatana, setRtKatana] = useState(false)

  const [subDomain, setSubDomain] = useState('')
  const [subActiveWl, setSubActiveWl] = useState(false)
  const [subApproval, setSubApproval] = useState(false)
  const [riskLevel, setRiskLevel] = useState<RiskLevel>('medium')
  const [approveHighRisk, setApproveHighRisk] = useState(false)
  const [customToolArgs, setCustomToolArgs] = useState<Record<string, string>>({})

  // Optional BloodHound AD recon & import
  const [bhStatus, setBhStatus] = useState<Record<string, unknown> | null>(null)
  const [sipStatus, setSipStatus] = useState<{ installed: boolean; version?: string | null } | null>(null)
  const [sipQuery, setSipQuery] = useState('')
  const [sipProviders, setSipProviders] = useState('urlscan,crtsh,hackertarget,certspotter')
  const [sipShodanKey, setSipShodanKey] = useState('')
  const [sipFofaKey, setSipFofaKey] = useState('')
  const [sipAuth, setSipAuth] = useState(false)
  const [bhDomain, setBhDomain] = useState('')
  const [bhNs, setBhNs] = useState('')
  const [bhUser, setBhUser] = useState('')
  const [bhPass, setBhPass] = useState('')
  const [bhApprove, setBhApprove] = useState(false)
  const [bhMsg, setBhMsg] = useState('')

  // Historical Scan Diff
  const [runs, setRuns] = useState<AssessmentRun[]>([])
  const [runA, setRunA] = useState('')
  const [runB, setRunB] = useState('')
  const [diffResult, setDiffResult] = useState<Record<string, unknown> | null>(null)

  const [unverified, setUnverified] = useState<Asset[]>([])
  const [graph, setGraph] = useState<{
    nodes: Array<{ id: string; label: string; type: string; verification_status: string; severity?: string }>
    edges: Array<{ id: string; source: string; target: string; relation: string }>
  }>({ nodes: [], edges: [] })
  const [err, setErr] = useState('')

  const loadReconSurface = async () => {
    if (!selectedProjectId) return
    try {
      const [g, uv, proj, bhs, sips] = await Promise.all([
        api.getAssetGraph(selectedProjectId),
        api.listAssets({ project_id: selectedProjectId, verification_status: 'unverified' }),
        api.getProject(selectedProjectId),
        api.getBloodHoundStatus().catch(() => null),
        api.getSurfaceIpStatus().catch(() => null),
      ])
      setGraph(g)
      setUnverified(uv)
      const rList = proj.runs || []
      setRuns(rList)
      if (rList.length >= 2) {
        setRunA(rList[1].id)
        setRunB(rList[0].id)
      }
      setBhStatus(bhs)
      setSipStatus(sips)
    } catch {
      // ignore
    }
  }

  useEffect(() => {
    loadReconSurface()
  }, [selectedProjectId])

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-zinc-100">Red Team Reconnaissance &amp; Attack Surface Intel</h1>
          <p className="text-xs text-zinc-400">
            9-Stage external attack surface inventory powered by bundled EndpointGalaxy v4.12.0, passive CT logs, cloud CNAME correlation, and strict asset review gating.
          </p>
        </div>
        <ProjectProfileToolbar
          selectedProjectId={selectedProjectId}
          onSelectProject={onSelectProject}
          showChecklist={showChecklist}
          onToggleChecklist={() => setShowChecklist(!showChecklist)}
        />
      </div>

      <PreScanChecklistPanel show={showChecklist} filterIds={['endpoint_galaxy_passive', 'subdomain_wordlist']} onOpenHelp={onOpenHelp} />

      <RiskSelectorPanel
        module="redteam"
        riskLevel={riskLevel}
        onChangeRisk={setRiskLevel}
        approveHighRisk={approveHighRisk}
        onChangeApproveHighRisk={setApproveHighRisk}
      />

      {err && <div className="p-3 rounded border border-red-700/70 bg-red-950/50 text-red-300 text-xs">{err}</div>}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-5 space-y-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Building2 className="w-4 h-4 text-violet-400" />
              <h2 className="text-sm font-semibold text-zinc-100">9-Stage Red Team Organizational Workflow</h2>
            </div>
            {onOpenHelp && (
              <div className="flex flex-wrap gap-1.5">
                {[
                  { id: 'endpoint_galaxy', label: 'EndpointGalaxy' },
                  { id: 'subfinder', label: 'Subfinder' },
                  { id: 'dnsx', label: 'dnsx' },
                  { id: 'amass', label: 'Amass' },
                  { id: 'pathplunderer', label: 'PathPlunderer' },
                ].map((t) => (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => onOpenHelp(t.id)}
                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#101010] border border-zinc-800 hover:border-cyan-600/60 text-zinc-300 hover:text-cyan-300"
                  >
                    <HelpCircle className="w-3 h-3" /> {t.label}
                  </button>
                ))}
              </div>
            )}
          </div>
          <p className="text-zinc-400">
            Organized phase-by-phase pipeline on verified in-scope targets. Unnecessary probes are skipped automatically when ports/web apps are absent.
          </p>
          <div className="flex flex-wrap gap-1.5 text-[10px]">
            {[
              { id: '1. Scope', on: true },
              { id: '2. Passive Recon', on: true },
              { id: '3. Approval Gate', on: rtActiveApprove },
              { id: '4. Port Discovery', on: rtActiveApprove && rtNetAudit },
              { id: '5. Per-Port Audit', on: rtActiveApprove && rtNetAudit },
              { id: '6. Web Discovery', on: rtActiveApprove && (rtWebDiscovery || rtWebAudit) },
              { id: '7. Safe Web/Vuln Checks', on: rtActiveApprove && rtWebAudit },
              { id: '8. Report', on: true },
            ].map((ph) => (
              <span
                key={ph.id}
                className={`px-2 py-0.5 rounded border ${
                  ph.on
                    ? 'bg-violet-950/50 border-violet-700/70 text-violet-200'
                    : 'bg-[#050505] border-zinc-800 text-zinc-500'
                }`}
              >
                {ph.id}
              </span>
            ))}
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
            <input value={rtPrimary} onChange={(e) => setRtPrimary(e.target.value)} placeholder="Primary company domain (e.g. lab.local)" className="p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100" />
            <input value={rtCompany} onChange={(e) => setRtCompany(e.target.value)} placeholder="Organization name" className="p-2 rounded bg-[#050505] border border-zinc-800 text-zinc-100" />
          </div>
          <input value={rtExtra} onChange={(e) => setRtExtra(e.target.value)} placeholder="Additional authorized domains (comma-separated)" className="w-full p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100" />
          <input value={rtIpRanges} onChange={(e) => setRtIpRanges(e.target.value)} placeholder="Optional authorized IPs/CIDRs (comma-separated, e.g. 127.0.0.1)" className="w-full p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100" />
          <div className="space-y-2 p-3 rounded bg-[#050505] border border-zinc-800/80">
            <label className="flex items-center gap-2 text-amber-300 font-medium">
              <input
                type="checkbox"
                checked={rtActiveApprove}
                onChange={(e) => {
                  const checked = e.target.checked
                  setRtActiveApprove(checked)
                  if (checked && !rtNetAudit && !rtWebAudit) {
                    setRtNetAudit(true)
                    setRtWebDiscovery(true)
                    setRtWebAudit(true)
                  }
                }}
                className="accent-violet-500"
              />
              Phase 3 Approval: Chain active assessment strictly on verified in-scope targets
            </label>
            {rtActiveApprove && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2 pt-1 pl-5">
                <label className="flex items-center gap-2 text-zinc-200">
                  <input type="checkbox" checked={rtNetAudit} onChange={(e) => setRtNetAudit(e.target.checked)} className="accent-cyan-500" />
                  Phase 4–5: Port Discovery &amp; Per-Port Audit
                </label>
                <label className="flex items-center gap-2 text-zinc-200">
                  <input type="checkbox" checked={rtServiceEnum} onChange={(e) => setRtServiceEnum(e.target.checked)} className="accent-cyan-500" />
                  Run Nmap Service/Version + CVE Intel
                </label>
                <label className="flex items-center gap-2 text-zinc-200">
                  <input type="checkbox" checked={rtWebDiscovery} onChange={(e) => setRtWebDiscovery(e.target.checked)} className="accent-cyan-500" />
                  Phase 6: Probe Open Ports for Web Apps
                </label>
                <label className="flex items-center gap-2 text-zinc-200">
                  <input type="checkbox" checked={rtWebAudit} onChange={(e) => setRtWebAudit(e.target.checked)} className="accent-cyan-500" />
                  Phase 7: Non-Destructive Web/Vuln Checks
                </label>
                {rtNetAudit && (
                  <div className="md:col-span-2 flex items-center gap-2">
                    <span className="text-zinc-400">Nmap Port Scope:</span>
                    <select
                      value={rtNmapProfile}
                      onChange={(e) => setRtNmapProfile(e.target.value as 'default_ports' | 'all_ports')}
                      className="p-1.5 rounded bg-[#101010] border border-zinc-800 text-zinc-100"
                    >
                      <option value="default_ports">Default Common Ports (fast)</option>
                      <option value="all_ports">All 65,535 TCP Ports</option>
                    </select>
                  </div>
                )}
                {rtWebAudit && (
                  <div className="md:col-span-2 flex flex-wrap gap-3 text-zinc-300">
                    <label className="flex items-center gap-1.5"><input type="checkbox" checked={rtNuclei} onChange={(e) => setRtNuclei(e.target.checked)} className="accent-violet-500" /> Nuclei (Default Non-DoS)</label>
                    <label className="flex items-center gap-1.5"><input type="checkbox" checked={rtDirDiscovery} onChange={(e) => setRtDirDiscovery(e.target.checked)} className="accent-violet-500" /> Dir Discovery</label>
                    <label className="flex items-center gap-1.5"><input type="checkbox" checked={rtKatana} onChange={(e) => setRtKatana(e.target.checked)} className="accent-violet-500" /> Katana Crawl</label>
                  </div>
                )}
              </div>
            )}
            <div className="text-[10px] text-zinc-500 pt-1">
              Policy: Automated exploitation, weaponized payloads, and credential attacks are disabled. Phase 7 performs strictly non-destructive verification and evidence capture.
            </div>
          </div>
          <ToolPresetOverrideBox
            tools={[
              'endpoint_galaxy',
              'subfinder',
              'dnsx',
              'amass',
              ...(rtActiveApprove ? ['pathplunderer'] : []),
              ...(rtNetAudit ? ['nmap', 'ssh_audit', 'sslscan', 'smbclient', 'ldapsearch'] : []),
              ...(rtWebAudit ? ['httpx', 'nuclei', 'pathplunderer', 'katana'] : []),
            ]}
            selectedProjectId={selectedProjectId}
            defaultTarget={rtPrimary.trim() || 'example.com'}
            customToolArgs={customToolArgs}
            onChangeCustomToolArgs={setCustomToolArgs}
            onOpenHelp={onOpenHelp}
          />
          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={async () => {
                setErr('')
                try {
                  await api.launchRedTeam({
                    project_id: selectedProjectId,
                    primary_domain: rtPrimary,
                    company_name: rtCompany,
                    additional_domains: rtExtra.split(',').map((s) => s.trim()).filter(Boolean),
                    company_ip_ranges: rtIpRanges.split(',').map((s) => s.trim()).filter(Boolean),
                    approve_active_recon: rtActiveApprove,
                    nmap_profile: rtNmapProfile,
                    run_service_enum: rtServiceEnum,
                    run_network_audit: rtNetAudit,
                    run_web_discovery: rtWebDiscovery,
                    run_web_assessment: rtWebAudit,
                    run_dir_discovery: rtDirDiscovery,
                    run_nuclei: rtNuclei,
                    run_katana: rtKatana,
                    risk_level: riskLevel,
                    approve_high_risk_intrusive: approveHighRisk,
                    custom_tool_args: customToolArgs,
                  })
                  onLaunched()
                } catch (e) {
                  setErr((e as Error).message)
                }
              }}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-violet-600 hover:bg-violet-500 font-semibold text-white"
            >
              <Play className="w-3.5 h-3.5" /> Launch Red Team Reconnaissance
            </button>
            {selectedProjectId && (
              <div className="inline-flex flex-wrap gap-1.5">
                {(['html', 'docx', 'pdf'] as const).map((fmt) => (
                  <a
                    key={fmt}
                    href={`/api/projects/${encodeURIComponent(selectedProjectId)}/reports/${fmt}?module=redteam`}
                    target="_blank"
                    rel="noreferrer"
                    className="px-3 py-2 rounded bg-[#101010] border border-zinc-800 hover:border-rose-500 text-rose-300 uppercase text-[11px] font-semibold"
                  >
                    Red Team {fmt}
                  </a>
                ))}
              </div>
            )}
          </div>
        </div>

        <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-5 space-y-3 text-xs">
          <div className="flex items-center gap-2">
            <Network className="w-4 h-4 text-cyan-400" />
            <h2 className="text-sm font-semibold text-zinc-100">Standalone Subdomain &amp; DNS Dangling-Record Recon</h2>
          </div>
          <p className="text-zinc-400">
            Queries CT logs, DNS A/AAAA/CNAME/MX/NS/TXT, wildcard detection, EndpointGalaxy, and flags potential dangling CNAMEs.
          </p>
          <input value={subDomain} onChange={(e) => setSubDomain(e.target.value)} placeholder="Target domain (e.g. example.com)" className="w-full p-2.5 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100" />
          <label className="flex items-center gap-2 text-zinc-300">
            <input type="checkbox" checked={subActiveWl} onChange={(e) => setSubActiveWl(e.target.checked)} className="accent-amber-500" />
            Enable Active Wordlist DNS Enumeration (bundled PathPlunderer)
          </label>
          {subActiveWl && (
            <label className="flex items-center gap-2 text-amber-300">
              <input type="checkbox" checked={subApproval} onChange={(e) => setSubApproval(e.target.checked)} />
              Confirm separate approval for active DNS queries
            </label>
          )}
          <ToolPresetOverrideBox
            tools={['endpoint_galaxy', 'subfinder', 'dnsx', 'amass', ...(subActiveWl ? ['pathplunderer'] : [])]}
            selectedProjectId={selectedProjectId}
            defaultTarget={subDomain.trim() || 'example.com'}
            customToolArgs={customToolArgs}
            onChangeCustomToolArgs={setCustomToolArgs}
            onOpenHelp={onOpenHelp}
          />
          <button
            onClick={async () => {
              setErr('')
              try {
                await api.launchSubdomain({
                  project_id: selectedProjectId,
                  domain: subDomain,
                  active_wordlist_scan: subActiveWl,
                  approval_confirmed: subApproval,
                  custom_tool_args: customToolArgs,
                })
                onLaunched()
              } catch (e) {
                setErr((e as Error).message)
              }
            }}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-cyan-600 hover:bg-cyan-500 font-semibold text-black"
          >
            <Play className="w-3.5 h-3.5" /> Start Subdomain Discovery
          </button>
        </div>
      </div>

      {unverified.length > 0 && (
        <div className="bg-[#0A0A0A] border border-amber-700/60 rounded-lg p-4 space-y-2.5 text-xs">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-amber-300">Unverified Discovery Review Queue ({unverified.length})</h3>
            <span className="text-zinc-400">Approve before running active scans on newly discovered assets.</span>
          </div>
          <div className="max-h-52 overflow-auto divide-y divide-zinc-800">
            {unverified.map((a) => (
              <div key={a.id} className="py-2 flex items-center justify-between gap-3">
                <div>
                  <span className="font-mono text-zinc-100">{a.value}</span>
                  <span className="ml-2 text-zinc-500">({a.asset_type} &bull; {a.discovery_source})</span>
                  <span className="ml-2"><VerificationBadge status={a.verification_status} /></span>
                </div>
                <div className="flex gap-1.5">
                  <button
                    onClick={() => api.reviewAssets(selectedProjectId, [a.id], 'approve', true).then(loadReconSurface)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-emerald-950/90 border border-emerald-700 text-emerald-300"
                  >
                    <Check className="w-3 h-3" /> Approve Scope
                  </button>
                  <button
                    onClick={() => api.reviewAssets(selectedProjectId, [a.id], 'exclude', false).then(loadReconSurface)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-red-950/80 border border-red-700 text-red-300"
                  >
                    <XCircle className="w-3 h-3" /> Exclude
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {selectedProjectId && <AssetGraph nodes={graph.nodes} edges={graph.edges} />}

      {/* Passive Surface IP Inventory OSINT Collector */}
      <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-4 space-y-3 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 font-semibold text-sm text-zinc-100">
            <Network className="w-4 h-4 text-emerald-400" /> Surface IP Inventory (Passive OSINT Collector)
          </div>
          <span className="text-[11px] text-zinc-400">
            surface-ip-inventory: {sipStatus?.installed ? `Installed (${sipStatus.version || 'ready'})` : 'Not Installed'}
          </span>
        </div>
        <p className="text-zinc-400">
          Collects, deduplicates, and scope-filters IPv4/IPv6 assets via official APIs (free keyless: <span className="font-mono text-zinc-300">urlscan, crtsh, hackertarget, certspotter</span>; optional API keys: <span className="font-mono text-zinc-300">shodan, fofa, censys, zoomeye</span>). API keys are passed ephemerally and never stored or logged.
        </p>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
          <input value={sipQuery} onChange={(e) => setSipQuery(e.target.value)} placeholder="Domain or provider query (e.g. example.com)" className="p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100" />
          <input value={sipProviders} onChange={(e) => setSipProviders(e.target.value)} placeholder="Providers (comma-separated)" className="p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100" />
          <input type="password" value={sipShodanKey} onChange={(e) => setSipShodanKey(e.target.value)} placeholder="Optional SHODAN_API_KEY (ephemeral)" className="p-2 rounded bg-[#050505] border border-zinc-800 text-zinc-100" />
          <input type="password" value={sipFofaKey} onChange={(e) => setSipFofaKey(e.target.value)} placeholder="Optional FOFA_KEY (ephemeral)" className="p-2 rounded bg-[#050505] border border-zinc-800 text-zinc-100" />
        </div>
        <label className="flex items-center gap-2 text-amber-300">
          <input type="checkbox" checked={sipAuth} onChange={(e) => setSipAuth(e.target.checked)} />
          Confirm authorization to query passive OSINT APIs for this project
        </label>
        <button
          disabled={!selectedProjectId || !sipQuery.trim() || !sipAuth}
          onClick={async () => {
            setErr('')
            try {
              await api.launchSurfaceIpInventory({
                project_id: selectedProjectId,
                query: sipQuery.trim(),
                providers: sipProviders.split(',').map((s) => s.trim()).filter(Boolean),
                explicit_authorization: sipAuth,
                shodan_api_key: sipShodanKey,
                fofa_key: sipFofaKey,
              })
              onLaunched()
            } catch (e) {
              setErr((e as Error).message)
            }
          }}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-black font-semibold"
        >
          <Play className="w-3.5 h-3.5" /> Run Surface IP Inventory
        </button>
      </div>

      {/* Optional BloodHound & bloodhound-python AD Reconnaissance */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
        <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-zinc-100 flex items-center gap-1.5">
              <ShieldAlert className="w-4 h-4 text-red-400" /> Optional BloodHound / AD Collector
            </h3>
            <span className="text-[11px] text-zinc-400">
              bloodhound-python: {((bhStatus?.bloodhound_python as { installed?: boolean } | undefined)?.installed) ? 'Installed' : 'Not Installed (Optional)'}
            </span>
          </div>
          <p className="text-zinc-400">
            Explicitly authorization-gated Active Directory collection &amp; BloodHound JSON/ZIP analysis (never auto-started).
          </p>
          <div className="grid grid-cols-2 gap-2">
            <input value={bhDomain} onChange={(e) => setBhDomain(e.target.value)} placeholder="AD Domain (corp.local)" className="p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100" />
            <input value={bhNs} onChange={(e) => setBhNs(e.target.value)} placeholder="DC Nameserver IP (Optional)" className="p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100" />
            <input value={bhUser} onChange={(e) => setBhUser(e.target.value)} placeholder="Test AD Username (Optional)" className="p-2 rounded bg-[#050505] border border-zinc-800 text-zinc-100" />
            <input type="password" value={bhPass} onChange={(e) => setBhPass(e.target.value)} placeholder="Password (Not Logged)" className="p-2 rounded bg-[#050505] border border-zinc-800 text-zinc-100" />
          </div>
          <label className="flex items-center gap-2 text-amber-300">
            <input type="checkbox" checked={bhApprove} onChange={(e) => setBhApprove(e.target.checked)} />
            Confirm explicit AD collection scope &amp; authorization
          </label>
          <div className="flex flex-wrap gap-2">
            <button
              disabled={!selectedProjectId || !bhDomain.trim() || !bhApprove}
              onClick={async () => {
                setErr('')
                try {
                  await api.launchBloodHound({
                    project_id: selectedProjectId,
                    domain: bhDomain.trim(),
                    nameserver: bhNs.trim(),
                    username: bhUser.trim(),
                    password: bhPass,
                    explicit_authorization: bhApprove,
                  })
                  onLaunched()
                } catch (e) {
                  setErr((e as Error).message)
                }
              }}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-red-800 hover:bg-red-700 disabled:opacity-50 text-white font-semibold"
            >
              <Play className="w-3 h-3" /> Collect AD Data
            </button>
            <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#101010] border border-zinc-700 text-cyan-300 cursor-pointer">
              <Upload className="w-3 h-3" /> Import BloodHound JSON / ZIP
              <input
                type="file"
                accept=".json,.zip"
                className="hidden"
                onChange={async (e) => {
                  const file = e.target.files?.[0]
                  if (!file || !selectedProjectId) return
                  try {
                    const r = await api.importBloodHoundFile(selectedProjectId, file)
                    setBhMsg(`Imported ${r.files_parsed} file(s); created ${r.findings_created} AD findings.`)
                  } catch (ex) {
                    setErr((ex as Error).message)
                  }
                }}
              />
            </label>
          </div>
          {bhMsg && <div className="text-emerald-300">{bhMsg}</div>}
        </div>

        {/* Historical Scan Comparison Diff */}
        <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-4 space-y-3">
          <div className="flex items-center gap-1.5 font-semibold text-sm text-zinc-100">
            <GitCompare className="w-4 h-4 text-cyan-400" /> Historical Scan Comparison (Diff)
          </div>
          <p className="text-zinc-400">Compare two assessment runs within this project to identify new ports, assets, and resolved findings.</p>
          <div className="grid grid-cols-2 gap-2">
            <select value={runA} onChange={(e) => setRunA(e.target.value)} className="p-2 rounded bg-[#101010] border border-zinc-800 text-zinc-100">
              <option value="">Baseline Run A...</option>
              {runs.map((r) => <option key={r.id} value={r.id}>{r.mode} ({r.started_at.slice(0, 16)})</option>)}
            </select>
            <select value={runB} onChange={(e) => setRunB(e.target.value)} className="p-2 rounded bg-[#101010] border border-zinc-800 text-zinc-100">
              <option value="">Comparison Run B...</option>
              {runs.map((r) => <option key={r.id} value={r.id}>{r.mode} ({r.started_at.slice(0, 16)})</option>)}
            </select>
          </div>
          <button
            disabled={!selectedProjectId || !runA || !runB}
            onClick={async () => {
              const d = await api.getProjectDiff(selectedProjectId, runA, runB)
              setDiffResult(d)
            }}
            className="px-3.5 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 font-semibold text-black"
          >
            Compare Selected Runs
          </button>
          {diffResult && (
            <div className="p-2.5 rounded bg-[#050505] border border-zinc-800 space-y-1 text-[11px]">
              <div>
                New Findings: <strong className="text-red-300">{String(diffResult.new_findings_count)}</strong> &bull;{' '}
                Resolved: <strong className="text-emerald-300">{String(diffResult.resolved_findings_count)}</strong> &bull;{' '}
                New Ports: <strong className="text-cyan-300">{String(diffResult.new_ports_count)}</strong>
              </div>
              {Array.isArray(diffResult.new_assets) && diffResult.new_assets.length > 0 && (
                <div className="text-zinc-400">New Assets: {(diffResult.new_assets as string[]).join(', ')}</div>
              )}
            </div>
          )}
        </div>
      </div>

      <CommandPreviewPanel selectedProjectId={selectedProjectId} defaultTool="endpointgalaxy" defaultTarget="lab.local" onOpenHelp={onOpenHelp} />
    </div>
  )
}
