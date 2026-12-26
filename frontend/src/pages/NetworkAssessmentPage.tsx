import { useEffect, useState } from 'react'
import { CheckCircle2, Download, FileCode2, Globe, HelpCircle, Network, Play, RefreshCw, Server, ShieldAlert, Upload } from 'lucide-react'
import { api } from '../api/client'
import {
  CommandPreviewPanel,
  NoProjectBanner,
  PreScanChecklistPanel,
  ProjectProfileToolbar,
  RiskSelectorPanel,
  ToolPresetOverrideBox,
} from '../components/AssessmentWidgets'
import type { DiscoveredPortRecord, ImportScanPreview, RiskLevel } from '../types'

const SERVICE_CHECKS = [
  { id: 'ssh', label: 'SSH / SFTP (KEX, ciphers, ssh-audit)' },
  { id: 'smb', label: 'SMB / NetBIOS (signing, smbclient)' },
  { id: 'ldap', label: 'LDAP / LDAPS (anon bind, rootDSE)' },
  { id: 'rdp', label: 'RDP (X.224 NLA enforcement)' },
  { id: 'winrm', label: 'WinRM (HTTP 5985 exposure)' },
  { id: 'ftp', label: 'FTP / FTPS (anon, AUTH TLS)' },
  { id: 'nfs', label: 'NFS / RPC (showmount, rpcinfo)' },
  { id: 'telnet', label: 'Telnet (cleartext exposure)' },
  { id: 'vnc', label: 'VNC (RFB SecurityType=None)' },
  { id: 'databases', label: 'Databases (MySQL/PG/MSSQL/Mongo/Redis/ES/Memcached)' },
  { id: 'messaging', label: 'Messaging (SMTP/POP3/IMAP/MQTT/AMQP/SIP)' },
  { id: 'infra_apis', label: 'Container & Infra APIs (Docker/Kubernetes)' },
  { id: 'tls', label: 'TLS Audit (sslscan / testssl)' },
  { id: 'snmp', label: 'SNMP (Explicit supplied strings only)' },
]

export function NetworkAssessmentPage({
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
  const [subTab, setSubTab] = useState<'mode1' | 'mode2' | 'network_audit' | 'import' | 'web_ports'>('mode1')
  const [showChecklist, setShowChecklist] = useState(true)
  const [err, setErr] = useState('')
  const [statusMsg, setStatusMsg] = useState('')
  const [specificCve, setSpecificCve] = useState('')
  const [customToolArgs, setCustomToolArgs] = useState<Record<string, string>>({})

  // Mode 1
  const [ipsInput, setIpsInput] = useState('')
  const [ipValidation, setIpValidation] = useState<Record<string, unknown> | null>(null)
  const [confirmInvalidIp, setConfirmInvalidIp] = useState(false)
  const [nmapProfile, setNmapProfile] = useState<'default_ports' | 'all_ports'>('default_ports')
  const [ratePps, setRatePps] = useState(10)
  const [ackElevatedRate, setAckElevatedRate] = useState(false)
  const [runUdp, setRunUdp] = useState(true)
  const [runKatana, setRunKatana] = useState(true)
  const [runWapiti, setRunWapiti] = useState(false)

  // Mode 2
  const [portsInput, setPortsInput] = useState('')
  const [portValidation, setPortValidation] = useState<Record<string, unknown> | null>(null)
  const [confirmInvalidPort, setConfirmInvalidPort] = useState(false)

  // Network Audit
  const [netTargets, setNetTargets] = useState('')
  const [netPorts, setNetPorts] = useState('21,22,23,25,80,110,111,139,143,161,389,443,445,636,1433,1883,2049,2375,3306,3389,5432,5900,5985,6379,8080,8443,9200,11211,27017')
  const [snmpComm, setSnmpComm] = useState('')
  const [selectedChecks, setSelectedChecks] = useState<string[]>(SERVICE_CHECKS.map((c) => c.id))
  const [riskLevel, setRiskLevel] = useState<RiskLevel>('medium')
  const [approveHighRisk, setApproveHighRisk] = useState(false)

  // Import Nmap / Nessus
  const [importRaw, setImportRaw] = useState('')
  const [importFormat, setImportFormat] = useState<'auto' | 'nmap_on' | 'nmap_xml' | 'nmap_gnmap' | 'nessus_csv' | 'nessus_xml'>('auto')
  const [importPreview, setImportPreview] = useState<ImportScanPreview | null>(null)
  const [importConfirmOutScope, setImportConfirmOutScope] = useState(false)
  const [importRunServiceEnum, setImportRunServiceEnum] = useState(false)
  const [importRunNetworkAudit, setImportRunNetworkAudit] = useState(true)
  const [importRunWebDiscovery, setImportRunWebDiscovery] = useState(true)
  const [importRunDirDiscovery, setImportRunDirDiscovery] = useState(true)
  const [importRunNuclei, setImportRunNuclei] = useState(true)
  const [importRunKatana, setImportRunKatana] = useState(true)
  const [importRunWapiti, setImportRunWapiti] = useState(false)

  // All-port Web Detection Results Table
  const [portFilter, setPortFilter] = useState('all')
  const [portRows, setPortRows] = useState<DiscoveredPortRecord[]>([])

  const loadDiscoveredPorts = async () => {
    if (!selectedProjectId) return
    try {
      setPortRows(await api.listDiscoveredPorts(selectedProjectId, portFilter))
    } catch {
      // ignore
    }
  }

  useEffect(() => {
    if (subTab === 'web_ports') loadDiscoveredPorts()
  }, [subTab, selectedProjectId, portFilter])

  const readFileText = (file: File | undefined, setter: (v: string) => void) => {
    if (!file) return
    const reader = new FileReader()
    reader.onload = () => setter(String(reader.result || ''))
    reader.readAsText(file)
  }

  const downloadValidationJson = (data: Record<string, unknown>, name: string) => {
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = name
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-zinc-100">Network, Deep Service &amp; All-Port Web Discovery</h1>
          <p className="text-xs text-zinc-400">
            Scope-validated IP enumeration (Nmap Profiles A &amp; B), 25+ protocol checks, and automatic HTTP/HTTPS detection across every open port.
          </p>
        </div>
        <ProjectProfileToolbar
          selectedProjectId={selectedProjectId}
          onSelectProject={onSelectProject}
          onProfileSelected={(p) => {
            if (p.profile_type === 'full') setNmapProfile('all_ports')
            if (p.profile_type === 'network') setSubTab('network_audit')
          }}
          showChecklist={showChecklist}
          onToggleChecklist={() => setShowChecklist(!showChecklist)}
        />
      </div>

      <PreScanChecklistPanel show={showChecklist} filterIds={['nmap_tcp', 'network_misconfig', 'web_tls_assessor', 'katana_crawl', 'wapiti_safe']} onOpenHelp={onOpenHelp} />

      <RiskSelectorPanel
        module="network"
        riskLevel={riskLevel}
        onChangeRisk={setRiskLevel}
        approveHighRisk={approveHighRisk}
        onChangeApproveHighRisk={setApproveHighRisk}
      />

      <NoProjectBanner selectedProjectId={selectedProjectId} />

      {selectedProjectId && (
        <div className="flex flex-wrap items-center justify-end gap-1.5 text-[11px]">
          <span className="text-zinc-500 mr-1">Network Report:</span>
          {(['html', 'docx', 'pdf'] as const).map((fmt) => (
            <a
              key={fmt}
              href={`/api/projects/${encodeURIComponent(selectedProjectId)}/reports/${fmt}?module=network`}
              target="_blank"
              rel="noreferrer"
              className="px-2.5 py-1.5 rounded bg-[#101010] border border-zinc-800 hover:border-teal-500 text-teal-300 uppercase font-semibold"
            >
              {fmt}
            </a>
          ))}
        </div>
      )}

      <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-3.5 grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
        <div>
          <label className="block text-zinc-400 mb-1">Optional Specific CVE Check (Nuclei <code className="text-cyan-300">-id</code>)</label>
          <input
            value={specificCve}
            onChange={(e) => setSpecificCve(e.target.value)}
            placeholder="e.g. CVE-2024-6387 or CVE-2021-44228"
            className="w-full p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100"
          />
        </div>
        <div className="md:col-span-2 flex items-end text-zinc-400">
          When supplied, Nuclei runs that verified CVE ID alongside every detected web service and HTTP endpoint in Mode 1, Mode 2, Deep Audit, and Import Follow-up.
        </div>
      </div>

      <div className="flex flex-wrap gap-2">
        {[
          { id: 'mode1' as const, label: 'Mode 1: IP Address List', icon: Server },
          { id: 'mode2' as const, label: 'Mode 2: Existing Port List', icon: Network },
          { id: 'network_audit' as const, label: 'Deep Service Posture (25+ Protocols)', icon: ShieldAlert },
          { id: 'import' as const, label: 'Import Nmap / Nessus', icon: FileCode2 },
          { id: 'web_ports' as const, label: 'All-Port Web Detection Table', icon: Globe },
        ].map((t) => {
          const Icon = t.icon
          return (
            <button
              key={t.id}
              onClick={() => {
                setSubTab(t.id)
                setErr('')
              }}
              className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded text-xs font-medium border transition ${
                subTab === t.id
                  ? 'bg-cyan-950/50 border-cyan-500 text-cyan-300'
                  : 'bg-[#0A0A0A] border-zinc-800 text-zinc-400 hover:text-zinc-200'
              }`}
            >
              <Icon className="w-3.5 h-3.5" /> {t.label}
            </button>
          )
        })}
      </div>

      {err && <div className="p-3 rounded border border-red-700/70 bg-red-950/50 text-red-300 text-xs">{err}</div>}
      {statusMsg && <div className="p-3 rounded border border-emerald-700/70 bg-emerald-950/40 text-emerald-300 text-xs">{statusMsg}</div>}

      {subTab === 'mode1' && (
        <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-5 space-y-4 text-xs">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100 flex items-center gap-2">
                Mode 1: Authorized IP List (Nmap Profiles A &amp; B)
                {onOpenHelp && (
                  <button onClick={() => onOpenHelp('nmap')} className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#101010] border border-zinc-700 text-[11px] text-cyan-300">
                    <HelpCircle className="w-3 h-3" /> Nmap Help
                  </button>
                )}
              </h2>
              <p className="text-zinc-400">
                Validates IPv4/IPv6 + scope, enumerates TCP &amp; UDP ports, runs `-sV -sC`, tests EVERY open TCP port for HTTP/HTTPS, and feeds web endpoints into the automatic pipeline.
              </p>
            </div>
            <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#101010] hover:bg-zinc-900 border border-zinc-800 cursor-pointer text-zinc-200">
              <Upload className="w-3.5 h-3.5 text-cyan-400" /> Upload TXT
              <input type="file" accept=".txt" className="hidden" onChange={(e) => readFileText(e.target.files?.[0], setIpsInput)} />
            </label>
          </div>
          <textarea
            rows={4}
            value={ipsInput}
            onChange={(e) => setIpsInput(e.target.value)}
            placeholder={'127.0.0.1\n192.0.2.10'}
            className="w-full p-3 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100 focus:border-cyan-500 outline-none"
          />
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div>
              <label className="block text-zinc-400 mb-1">Nmap Port Profile</label>
              <select
                value={nmapProfile}
                onChange={(e) => setNmapProfile(e.target.value as 'default_ports' | 'all_ports')}
                className="w-full p-2 rounded bg-[#101010] border border-zinc-800 text-zinc-100"
              >
                <option value="default_ports">Profile A: Default Top 1000 TCP</option>
                <option value="all_ports">Profile B: Full All Ports (-p-)</option>
              </select>
            </div>
            <div>
              <label className="block text-zinc-400 mb-1">Nmap Rate Limit (pps): {ratePps}</label>
              <input
                type="range"
                min={2}
                max={40}
                value={ratePps}
                onChange={(e) => setRatePps(Number(e.target.value))}
                className="w-full accent-cyan-500"
              />
              {ratePps > 15 && (
                <label className="flex items-center gap-1.5 text-amber-300 mt-1">
                  <input type="checkbox" checked={ackElevatedRate} onChange={(e) => setAckElevatedRate(e.target.checked)} />
                  Acknowledge elevated packet rate (&gt;15 pps)
                </label>
              )}
            </div>
            <div className="space-y-1.5 pt-1">
              <label className="flex items-center gap-2 text-zinc-200 cursor-pointer">
                <input type="checkbox" checked={runUdp} onChange={(e) => setRunUdp(e.target.checked)} className="accent-cyan-500" />
                Include important UDP ports
              </label>
              <label className="flex items-center gap-2 text-zinc-200 cursor-pointer">
                <input type="checkbox" checked={runKatana} onChange={(e) => setRunKatana(e.target.checked)} className="accent-cyan-500" />
                Run Katana crawl on detected web ports
              </label>
              <label className="flex items-center gap-2 text-zinc-200 cursor-pointer">
                <input type="checkbox" checked={runWapiti} onChange={(e) => setRunWapiti(e.target.checked)} className="accent-cyan-500" />
                Include Wapiti safe profile
              </label>
            </div>
          </div>

          {ipValidation && (
            <div className="p-3 rounded bg-[#050505] border border-zinc-800 space-y-1.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-emerald-400 font-semibold">Valid Targets: {JSON.stringify(ipValidation.valid_ips)}</span>
                <button
                  onClick={() => downloadValidationJson(ipValidation, 'ip_validation.json')}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#101010] border border-zinc-800 text-zinc-300"
                >
                  <Download className="w-3 h-3" /> Export Validation JSON
                </button>
              </div>
              {Boolean(ipValidation.requires_confirmation) && (
                <div className="space-y-1 text-amber-300">
                  <div>Invalid / Rejected Entries: {JSON.stringify(ipValidation.invalid_entries)}</div>
                  <div>Out-of-Scope Entries: {JSON.stringify(ipValidation.out_of_scope)}</div>
                  <label className="flex items-center gap-2">
                    <input type="checkbox" checked={confirmInvalidIp} onChange={(e) => setConfirmInvalidIp(e.target.checked)} />
                    Confirm running strictly against validated in-scope IP addresses only
                  </label>
                </div>
              )}
            </div>
          )}

          <ToolPresetOverrideBox
            tools={[
              'nmap',
              'nuclei',
              'pathplunderer',
              'httpx',
              ...(runKatana ? ['katana'] : []),
              ...(runWapiti ? ['wapiti'] : []),
              'ssh_audit',
              'sslscan',
              'testssl',
              'smbclient',
              'ldapsearch',
              'snmpwalk',
              'showmount',
              'rpcinfo',
              'netexec',
            ]}
            selectedProjectId={selectedProjectId}
            defaultTarget={ipsInput.split(/[\s,]+/)[0] || '127.0.0.1'}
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
                  setIpValidation(await api.validateIps(selectedProjectId, ipsInput))
                } catch (e) {
                  setErr((e as Error).message)
                }
              }}
              className="px-3.5 py-2 rounded bg-[#101010] hover:bg-zinc-900 disabled:opacity-50 border border-zinc-700 text-zinc-200"
            >
              Validate Input
            </button>
            <button
              onClick={async () => {
                setErr('')
                try {
                  await api.launchMode1({
                    project_id: selectedProjectId,
                    raw_ips: ipsInput,
                    confirm_ignore_invalid: confirmInvalidIp,
                    nmap_profile: nmapProfile,
                    rate_pps: ratePps,
                    acknowledge_elevated_rate: ackElevatedRate,
                    run_udp: runUdp,
                    run_katana: runKatana,
                    run_wapiti: runWapiti,
                    risk_level: riskLevel,
                    approve_high_risk_intrusive: approveHighRisk,
                    specific_cve: specificCve.trim(),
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
              <Play className="w-3.5 h-3.5" /> Start Network Scan
            </button>
          </div>
        </div>
      )}

      {subTab === 'mode2' && (
        <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-5 space-y-4 text-xs">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">Mode 2: Existing Port Enumeration Results (`IP|port1,port2`)</h2>
              <p className="text-zinc-400">Runs `-sV -sC`, deep protocol audits, and checks EVERY supplied TCP port for HTTP/HTTPS before auto-queuing web scans.</p>
            </div>
            <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#101010] border border-zinc-800 cursor-pointer text-zinc-200">
              <Upload className="w-3.5 h-3.5 text-cyan-400" /> Upload TXT/CSV
              <input type="file" accept=".txt,.csv" className="hidden" onChange={(e) => readFileText(e.target.files?.[0], setPortsInput)} />
            </label>
          </div>
          <textarea
            rows={4}
            value={portsInput}
            onChange={(e) => setPortsInput(e.target.value)}
            placeholder={'127.0.0.1|8080,8443\n192.0.2.10|22,80,443,445,6379'}
            className="w-full p-3 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100"
          />
          {portValidation && (
            <div className="p-3 rounded bg-[#050505] border border-zinc-800 space-y-1">
              <div className="text-emerald-400">Valid Records: {JSON.stringify(portValidation.valid_records)}</div>
              {Boolean(portValidation.requires_confirmation) && (
                <label className="flex items-center gap-2 text-amber-300 mt-1">
                  <input type="checkbox" checked={confirmInvalidPort} onChange={(e) => setConfirmInvalidPort(e.target.checked)} />
                  Confirm ignoring invalid/out-of-scope records ({JSON.stringify(portValidation.invalid_records)})
                </label>
              )}
            </div>
          )}
          <ToolPresetOverrideBox
            tools={[
              'nmap',
              'nuclei',
              'pathplunderer',
              'httpx',
              ...(runKatana ? ['katana'] : []),
              ...(runWapiti ? ['wapiti'] : []),
              'ssh_audit',
              'sslscan',
              'testssl',
              'smbclient',
              'ldapsearch',
              'snmpwalk',
              'showmount',
              'rpcinfo',
              'netexec',
            ]}
            selectedProjectId={selectedProjectId}
            defaultTarget="127.0.0.1"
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
                  setPortValidation(await api.validatePorts(selectedProjectId, portsInput))
                } catch (e) {
                  setErr((e as Error).message)
                }
              }}
              className="px-3.5 py-2 rounded bg-[#101010] hover:bg-zinc-900 disabled:opacity-50 border border-zinc-700 text-zinc-200"
            >
              Validate Port List
            </button>
            <button
              disabled={!selectedProjectId || (riskLevel === 'high' && !approveHighRisk)}
              onClick={async () => {
                setErr('')
                try {
                  await api.launchMode2({
                    project_id: selectedProjectId,
                    raw_records: portsInput,
                    confirm_ignore_invalid: confirmInvalidPort,
                    run_katana: runKatana,
                    run_wapiti: runWapiti,
                    risk_level: riskLevel,
                    approve_high_risk_intrusive: approveHighRisk,
                    specific_cve: specificCve.trim(),
                    custom_tool_args: customToolArgs,
                  })
                  onLaunched()
                } catch (e) {
                  setErr((e as Error).message)
                }
              }}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 font-semibold text-black"
            >
              <Play className="w-3.5 h-3.5" /> Start Port Follow-Up
            </button>
          </div>
        </div>
      )}

      {subTab === 'network_audit' && (
        <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-5 space-y-4 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">Deep Network Service Misconfiguration Assessment</h2>
              <p className="text-zinc-400">Select protocol modules below; probes adapt dynamically to detected services on any non-standard port.</p>
            </div>
            {onOpenHelp && (
              <div className="flex flex-wrap gap-1.5">
                {['ssh_audit', 'sslscan', 'smbclient', 'ldapsearch', 'showmount', 'netexec'].map((ht) => (
                  <button
                    key={ht}
                    onClick={() => onOpenHelp(ht)}
                    className="inline-flex items-center gap-1 px-2 py-1 rounded bg-[#101010] border border-zinc-800 text-[11px] text-cyan-300"
                  >
                    <HelpCircle className="w-3 h-3" /> {ht}
                  </button>
                ))}
              </div>
            )}
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="block text-zinc-400 mb-1">Authorized IPs / Hosts</label>
              <textarea
                rows={3}
                value={netTargets}
                onChange={(e) => setNetTargets(e.target.value)}
                placeholder={'127.0.0.1\n192.0.2.10'}
                className="w-full p-2.5 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100"
              />
            </div>
            <div className="space-y-3">
              <div>
                <label className="block text-zinc-400 mb-1">Ports to Audit</label>
                <input value={netPorts} onChange={(e) => setNetPorts(e.target.value)} className="w-full p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100" />
              </div>
              <div>
                <label className="block text-zinc-400 mb-1">Explicit Authorized SNMP Strings (Never Guessed)</label>
                <input value={snmpComm} onChange={(e) => setSnmpComm(e.target.value)} placeholder="Optional comma-separated read-only strings" className="w-full p-2 rounded bg-[#050505] border border-zinc-800 text-zinc-100" />
              </div>
            </div>
          </div>

          <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
            {SERVICE_CHECKS.map((sc) => (
              <label key={sc.id} className="flex items-start gap-2 p-2 rounded bg-[#050505] border border-zinc-800/80 text-zinc-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={selectedChecks.includes(sc.id)}
                  onChange={(e) =>
                    setSelectedChecks((prev) => (e.target.checked ? [...prev, sc.id] : prev.filter((x) => x !== sc.id)))
                  }
                  className="mt-0.5 accent-cyan-500"
                />
                <span>{sc.label}</span>
              </label>
            ))}
          </div>

          <ToolPresetOverrideBox
            tools={[
              'nmap',
              ...(selectedChecks.includes('ssh') ? ['ssh_audit'] : []),
              ...(selectedChecks.includes('smb') ? ['smbclient', 'netexec', 'enum4linux_ng'] : []),
              ...(selectedChecks.includes('ldap') ? ['ldapsearch'] : []),
              ...(selectedChecks.includes('nfs') ? ['showmount', 'rpcinfo'] : []),
              ...(selectedChecks.includes('tls') ? ['sslscan', 'testssl'] : []),
              ...(selectedChecks.includes('snmp') ? ['snmpwalk'] : []),
              'nuclei',
            ]}
            selectedProjectId={selectedProjectId}
            defaultTarget={netTargets.split(/[\s,]+/)[0] || '127.0.0.1'}
            customToolArgs={customToolArgs}
            onChangeCustomToolArgs={setCustomToolArgs}
            onOpenHelp={onOpenHelp}
          />

          <button
            onClick={async () => {
              setErr('')
              try {
                await api.launchNetworkAudit({
                  project_id: selectedProjectId,
                  targets: netTargets.split(/[\s,]+/).filter(Boolean),
                  ports: netPorts.split(',').map((s) => Number(s.trim())).filter(Boolean),
                  explicit_snmp_communities: snmpComm.split(',').map((s) => s.trim()).filter(Boolean),
                  checks: selectedChecks,
                  risk_level: riskLevel,
                  approve_high_risk_intrusive: approveHighRisk,
                  specific_cve: specificCve.trim(),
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
            <Play className="w-3.5 h-3.5" /> Run Deep Network Audit
          </button>
        </div>
      )}

      {subTab === 'import' && (
        <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-5 space-y-4 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">Import Nmap (<code>-oN</code> / <code>-oX</code> / <code>-oG</code>) or Nessus (<code>.csv</code> / <code>.nessus</code>)</h2>
              <p className="text-zinc-400">
                Ingests existing scan results, filters strictly against authorized project scope, imports existing Nessus/Nmap findings, and runs follow-up web, Nuclei, PathPlunderer, Katana &amp; 25+ protocol checks.
              </p>
            </div>
            <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#101010] border border-zinc-800 cursor-pointer text-zinc-200">
              <Upload className="w-3.5 h-3.5 text-cyan-400" /> Upload Scan File
              <input
                type="file"
                accept=".txt,.nmap,.xml,.gnmap,.csv,.nessus"
                className="hidden"
                onChange={(e) => readFileText(e.target.files?.[0], setImportRaw)}
              />
            </label>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <div>
              <label className="block text-zinc-400 mb-1">Input Format</label>
              <select
                value={importFormat}
                onChange={(e) => setImportFormat(e.target.value as typeof importFormat)}
                className="w-full p-2 rounded bg-[#101010] border border-zinc-800 text-zinc-100"
              >
                <option value="auto">Auto-Detect (Nmap -oN/-oX/-oG or Nessus CSV/XML)</option>
                <option value="nmap_on">Nmap Normal Output (-oN)</option>
                <option value="nmap_xml">Nmap XML Output (-oX)</option>
                <option value="nmap_gnmap">Nmap Grepable (-oG)</option>
                <option value="nessus_csv">Nessus Export (.csv)</option>
                <option value="nessus_xml">Nessus v2 XML (.nessus)</option>
              </select>
            </div>
            <div className="md:col-span-2 grid grid-cols-2 sm:grid-cols-4 gap-2 pt-4">
              <label className="flex items-center gap-1.5 text-zinc-200">
                <input type="checkbox" checked={importRunNetworkAudit} onChange={(e) => setImportRunNetworkAudit(e.target.checked)} /> Deep Protocol Audit
              </label>
              <label className="flex items-center gap-1.5 text-zinc-200">
                <input type="checkbox" checked={importRunWebDiscovery} onChange={(e) => setImportRunWebDiscovery(e.target.checked)} /> All-Port Web Detect
              </label>
              <label className="flex items-center gap-1.5 text-zinc-200">
                <input type="checkbox" checked={importRunNuclei} onChange={(e) => setImportRunNuclei(e.target.checked)} /> Nuclei Follow-up
              </label>
              <label className="flex items-center gap-1.5 text-zinc-200">
                <input type="checkbox" checked={importRunDirDiscovery} onChange={(e) => setImportRunDirDiscovery(e.target.checked)} /> PathPlunderer (common.txt)
              </label>
              <label className="flex items-center gap-1.5 text-zinc-200">
                <input type="checkbox" checked={importRunKatana} onChange={(e) => setImportRunKatana(e.target.checked)} /> Katana JS Crawl
              </label>
              <label className="flex items-center gap-1.5 text-zinc-200">
                <input type="checkbox" checked={importRunWapiti} onChange={(e) => setImportRunWapiti(e.target.checked)} /> Wapiti Safe
              </label>
              <label className="flex items-center gap-1.5 text-zinc-200">
                <input type="checkbox" checked={importRunServiceEnum} onChange={(e) => setImportRunServiceEnum(e.target.checked)} /> Re-run <code>-sVC</code>
              </label>
            </div>
          </div>

          <textarea
            rows={7}
            value={importRaw}
            onChange={(e) => setImportRaw(e.target.value)}
            placeholder={'Nmap scan report for 127.0.0.1\nPORT   STATE SERVICE VERSION\n80/tcp open  http    nginx 1.24\n\nOR paste Nessus CSV rows (Host,Protocol,Port,Name,Risk,Synopsis...)'}
            className="w-full p-3 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100"
          />

          {importPreview && (
            <div className="p-3 rounded bg-[#050505] border border-zinc-800 space-y-2">
              <div className="flex flex-wrap gap-4 text-emerald-400 font-semibold">
                <span>Detected Format: {importPreview.detected_format}</span>
                <span>In-Scope Hosts: {importPreview.in_scope_hosts.length}</span>
                <span>Open Ports: {importPreview.total_open_ports}</span>
                <span>Pre-Parsed Findings: {importPreview.total_imported_findings}</span>
              </div>
              {importPreview.in_scope_hosts.slice(0, 6).map((h) => (
                <div key={h.host} className="font-mono text-[11px] text-zinc-300">
                  {h.host} ({h.hostname || 'no-hostname'}) -&gt; ports [{h.ports.map((p) => `${p.port}/${p.protocol}`).join(', ')}] ({h.imported_findings.length} findings)
                </div>
              ))}
              {importPreview.requires_confirmation && (
                <label className="flex items-center gap-2 text-amber-300">
                  <input type="checkbox" checked={importConfirmOutScope} onChange={(e) => setImportConfirmOutScope(e.target.checked)} />
                  Out-of-scope hosts detected ({importPreview.out_of_scope_hosts.map((x) => x.host).join(', ')}). Confirm ignoring out-of-scope hosts.
                </label>
              )}
            </div>
          )}

          <ToolPresetOverrideBox
            tools={[
              ...(importRunServiceEnum ? ['nmap'] : []),
              ...(importRunNetworkAudit ? ['ssh_audit', 'sslscan', 'testssl', 'smbclient', 'ldapsearch', 'snmpwalk', 'showmount', 'rpcinfo', 'netexec'] : []),
              ...(importRunWebDiscovery ? ['httpx'] : []),
              ...(importRunNuclei ? ['nuclei'] : []),
              ...(importRunDirDiscovery ? ['pathplunderer'] : []),
              ...(importRunKatana ? ['katana'] : []),
              ...(importRunWapiti ? ['wapiti'] : []),
            ]}
            selectedProjectId={selectedProjectId}
            defaultTarget="127.0.0.1"
            customToolArgs={customToolArgs}
            onChangeCustomToolArgs={setCustomToolArgs}
            onOpenHelp={onOpenHelp}
          />

          <div className="flex gap-2">
            <button
              type="button"
              disabled={!selectedProjectId || !importRaw.trim()}
              onClick={async () => {
                setErr('')
                try {
                  setImportPreview(await api.previewImportedScan({ project_id: selectedProjectId, raw_content: importRaw, format: importFormat }))
                } catch (e) {
                  setErr((e as Error).message)
                }
              }}
              className="px-3.5 py-2 rounded bg-[#101010] hover:bg-zinc-900 disabled:opacity-50 border border-zinc-700 text-zinc-200"
            >
              Preview &amp; Scope-Validate Import
            </button>
            <button
              type="button"
              disabled={!selectedProjectId || !importRaw.trim() || (riskLevel === 'high' && !approveHighRisk)}
              onClick={async () => {
                setErr('')
                try {
                  const res = await api.launchImportedScan({
                    project_id: selectedProjectId,
                    raw_content: importRaw,
                    format: importFormat,
                    confirm_ignore_out_of_scope: importConfirmOutScope,
                    run_service_enum: importRunServiceEnum,
                    run_network_audit: importRunNetworkAudit,
                    run_web_discovery: importRunWebDiscovery,
                    run_dir_discovery: importRunDirDiscovery,
                    run_nuclei: importRunNuclei,
                    run_katana: importRunKatana,
                    run_wapiti: importRunWapiti,
                    risk_level: riskLevel,
                    approve_high_risk_intrusive: approveHighRisk,
                    specific_cve: specificCve.trim(),
                    custom_tool_args: customToolArgs,
                  })
                  const impHosts = res.parsed_summary?.in_scope_hosts?.length ?? 0
                  const impFindings = res.parsed_summary?.total_imported_findings ?? 0
                  setStatusMsg(`Imported ${impHosts} host(s), ${impFindings} finding(s), and launched follow-up assessment.`)
                  onLaunched()
                } catch (e) {
                  setErr((e as Error).message)
                }
              }}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 font-semibold text-black"
            >
              <Play className="w-3.5 h-3.5" /> Import &amp; Run Follow-Up Assessment
            </button>
          </div>
        </div>
      )}

      {subTab === 'web_ports' && (
        <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-5 space-y-4 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">All-Port Web Service Detection Table</h2>
              <p className="text-zinc-400">Every open TCP port audited by Mode 1 / Mode 2, showing web classification, banners, confidence, and manual verification.</p>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {[
                { id: 'all', label: 'All Discovered' },
                { id: 'web', label: 'Identified Web' },
                { id: 'unidentified', label: 'Unidentified / Pending' },
                { id: 'errors', label: 'Detection Errors' },
                { id: 'manual_web', label: 'Manually Verified' },
              ].map((f) => (
                <button
                  key={f.id}
                  onClick={() => setPortFilter(f.id)}
                  className={`px-2.5 py-1 rounded border text-[11px] ${
                    portFilter === f.id ? 'bg-cyan-950/60 border-cyan-500 text-cyan-300' : 'bg-[#050505] border-zinc-800 text-zinc-400'
                  }`}
                >
                  {f.label}
                </button>
              ))}
              <button onClick={loadDiscoveredPorts} className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#101010] border border-zinc-700 text-zinc-200">
                <RefreshCw className="w-3 h-3" /> Refresh
              </button>
            </div>
          </div>

          <div className="overflow-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#050505] text-zinc-400 border-b border-zinc-800">
                <tr>
                  <th className="p-2.5">IP</th>
                  <th className="p-2.5">Port</th>
                  <th className="p-2.5">Protocol</th>
                  <th className="p-2.5">Service / Server</th>
                  <th className="p-2.5">Web Server</th>
                  <th className="p-2.5">URL</th>
                  <th className="p-2.5">Confidence</th>
                  <th className="p-2.5">Manual Verify &amp; Scan</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/70">
                {portRows.length === 0 ? (
                  <tr>
                    <td colSpan={8} className="p-6 text-center text-zinc-500">
                      No port records for this project/filter yet. Run Mode 1 or Mode 2 against an authorized target.
                    </td>
                  </tr>
                ) : (
                  portRows.map((pr) => (
                    <tr key={pr.id} className="hover:bg-[#101010]">
                      <td className="p-2.5 font-mono text-zinc-200">{pr.ip_address}</td>
                      <td className="p-2.5 font-mono text-cyan-300">{pr.port}</td>
                      <td className="p-2.5 uppercase text-zinc-300">{pr.web_scheme || pr.protocol}</td>
                      <td className="p-2.5 text-zinc-300">
                        <div>{pr.web_server || pr.nmap_service || 'Unknown'}</div>
                        {pr.error_detail && <div className="text-[10px] text-amber-400 truncate max-w-[180px]">{pr.error_detail}</div>}
                      </td>
                      <td className="p-2.5">
                        {pr.web_status === 'yes' ? (
                          <span className="inline-flex items-center gap-1 text-emerald-400 font-semibold"><CheckCircle2 className="w-3.5 h-3.5" /> Yes</span>
                        ) : pr.web_status === 'no' ? (
                          <span className="text-zinc-500">No</span>
                        ) : pr.web_status === 'error' ? (
                          <span className="text-red-400">Error</span>
                        ) : (
                          <span className="text-amber-400">Pending</span>
                        )}
                      </td>
                      <td className="p-2.5 font-mono text-cyan-300 break-all">{pr.web_url || '—'}</td>
                      <td className="p-2.5 capitalize text-zinc-300">{pr.web_confidence}</td>
                      <td className="p-2.5">
                        <div className="flex gap-1">
                          <button
                            onClick={async () => {
                              const r = await api.verifyPortAsWeb(selectedProjectId, pr.id, { is_web: true, scheme: 'http', run_web_pipeline: true })
                              setStatusMsg(`Marked ${r.web_url} as HTTP Web Service & queued Web Assessment pipeline.`)
                              await loadDiscoveredPorts()
                            }}
                            className="px-2 py-1 rounded bg-[#101010] border border-zinc-700 text-cyan-300 text-[10px]"
                          >
                            HTTP + Scan
                          </button>
                          <button
                            onClick={async () => {
                              const r = await api.verifyPortAsWeb(selectedProjectId, pr.id, { is_web: true, scheme: 'https', run_web_pipeline: true })
                              setStatusMsg(`Marked ${r.web_url} as HTTPS Web Service & queued Web Assessment pipeline.`)
                              await loadDiscoveredPorts()
                            }}
                            className="px-2 py-1 rounded bg-[#101010] border border-zinc-700 text-emerald-300 text-[10px]"
                          >
                            HTTPS + Scan
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <CommandPreviewPanel selectedProjectId={selectedProjectId} defaultTool="nmap" defaultTarget="127.0.0.1" onOpenHelp={onOpenHelp} />
    </div>
  )
}
