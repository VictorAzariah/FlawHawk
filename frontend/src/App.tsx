import { useEffect, useState } from 'react'
import {
  Activity,
  BookOpen,
  Bot,
  Bug,
  Building2,
  Cloud,
  FileCode2,
  FileTerminal,
  FileText,
  FolderKanban,
  Globe,
  LayoutDashboard,
  Lock,
  Moon,
  Network,
  OctagonX,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Wrench,
} from 'lucide-react'
import { api } from './api/client'
import { FlawHawkLogo } from './components/FlawHawkLogo'
import { ToolHelpModal } from './components/ToolHelpModal'
import { AIAssistantPage } from './pages/AIAssistantPage'
import { ApiAssessmentPage } from './pages/ApiAssessmentPage'
import { BruteForcePage } from './pages/BruteForcePage'
import { BurpSuitePage } from './pages/BurpSuitePage'
import { CloudAssessmentPage } from './pages/CloudAssessmentPage'
import { EvidencePage } from './pages/EvidencePage'
import { LiveScannerPage } from './pages/LiveScannerPage'
import { NetworkAssessmentPage } from './pages/NetworkAssessmentPage'
import { OverviewPage } from './pages/OverviewPage'
import { ProjectsPage } from './pages/ProjectsPage'
import { RedTeamPage } from './pages/RedTeamPage'
import { ReportsPage } from './pages/ReportsPage'
import { SettingsPage } from './pages/SettingsPage'
import { ToolHelpPage } from './pages/ToolHelpPage'
import { ToolManagerPage } from './pages/ToolManagerPage'
import { VulnerabilitiesPage } from './pages/VulnerabilitiesPage'
import { WebAssessmentPage } from './pages/WebAssessmentPage'

const NAV_ITEMS = [
  { id: 'overview', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'projects', label: 'Projects', icon: FolderKanban },
  { id: 'network', label: 'Network Assessment', icon: Network },
  { id: 'web', label: 'Web Assessment', icon: Globe },
  { id: 'api', label: 'API Assessment', icon: FileCode2 },
  { id: 'redteam', label: 'Red Team Recon', icon: Building2 },
  { id: 'cloud', label: 'Cloud Assessment', icon: Cloud },
  { id: 'bruteforce', label: 'Brute Force', icon: Lock },
  { id: 'burp', label: 'Burp Suite', icon: ShieldCheck },
  { id: 'vulnerabilities', label: 'Vulnerabilities', icon: Bug },
  { id: 'evidence', label: 'Evidence', icon: FileTerminal },
  { id: 'reports', label: 'Reports', icon: FileText },
  { id: 'tools', label: 'Tool Manager', icon: Wrench },
  { id: 'tool-help', label: 'Tool Help & Docs', icon: BookOpen },
  { id: 'ai', label: 'AI Assistant', icon: Bot },
  { id: 'settings', label: 'Settings', icon: Settings },
]

export function App() {
  const [activeTab, setActiveTab] = useState('overview')
  const [selectedProjectId, setSelectedProjectId] = useState('')
  const [helpTool, setHelpTool] = useState<string | null>(null)
  const [runningCount, setRunningCount] = useState(0)
  const [theme, setTheme] = useState<'dark' | 'light'>(() => (localStorage.getItem('flawhawk_theme') === 'light' ? 'light' : 'dark'))
  const [privacyMode, setPrivacyMode] = useState<string>('local_only')
  const [health, setHealth] = useState<{ version?: string; os?: { system: string; db_backend?: string; install_mode?: string } }>({})

  useEffect(() => {
    document.documentElement.classList.toggle('theme-light', theme === 'light')
    localStorage.setItem('flawhawk_theme', theme)
  }, [theme])

  const refreshTelemetry = () => {
    fetch('/api/health')
      .then((r) => r.json())
      .then(setHealth)
      .catch(() => {})
    api.getAIPrivacyStatus()
      .then((p) => setPrivacyMode(p.privacy_mode || 'local_only'))
      .catch(() => {})
    api.listTasks()
      .then((list) => setRunningCount(list.filter((t) => ['queued', 'validating', 'running', 'paused'].includes(t.status)).length))
      .catch(() => {})
  }

  useEffect(() => {
    refreshTelemetry()
    api.listProjects().then((p) => {
      if (p[0]) setSelectedProjectId(p[0].id)
    }).catch(() => {})
    const timer = setInterval(refreshTelemetry, 5000)
    return () => clearInterval(timer)
  }, [])

  return (
    <div className="min-h-screen bg-[#000000] text-zinc-100 flex">
      <aside className="w-60 shrink-0 bg-[#050505] border-r border-zinc-800/90 flex flex-col">
        <div className="p-4 border-b border-zinc-800/90 flex items-center gap-2.5">
          <FlawHawkLogo className="w-10 h-10 shrink-0" />
          <div className="min-w-0">
            <div className="text-sm font-extrabold tracking-widest text-zinc-100 uppercase leading-tight">FLAWHAWK</div>
            <div className="text-[9.5px] tracking-normal text-zinc-400 leading-tight">Security Assessment Platform</div>
          </div>
          <button
            type="button"
            onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}
            aria-label="Toggle theme"
            title={theme === 'dark' ? 'Switch to Light Mode' : 'Switch to Dark Mode'}
            className="ml-auto p-1.5 rounded bg-[#101010] border border-zinc-800 text-zinc-300 hover:border-cyan-500"
          >
            {theme === 'dark' ? <Sun className="w-3.5 h-3.5 text-amber-300" /> : <Moon className="w-3.5 h-3.5 text-cyan-600" />}
          </button>
        </div>

        <nav className="flex-1 p-2.5 space-y-0.5 overflow-y-auto">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon
            const active = activeTab === item.id
            return (
              <button
                key={item.id}
                onClick={() => setActiveTab(item.id)}
                className={`w-full flex items-center gap-2.5 px-3 py-2 rounded text-xs font-medium transition ${
                  active
                    ? 'bg-[#101010] text-cyan-300 border border-cyan-600/50'
                    : 'text-zinc-400 hover:text-zinc-100 hover:bg-[#0A0A0A]'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span className="truncate">{item.label}</span>
              </button>
            )
          })}
        </nav>

        <div className="p-3 border-t border-zinc-800/90 space-y-2 text-[11px] text-zinc-500">
          <button
            onClick={() => setActiveTab('live-scanner')}
            className={`w-full inline-flex items-center justify-between px-3 py-2 rounded border text-xs font-medium transition ${
              activeTab === 'live-scanner'
                ? 'bg-emerald-950/60 border-emerald-500/60 text-emerald-300'
                : 'bg-[#0A0A0A] hover:bg-[#101010] border-zinc-800 text-zinc-200'
            }`}
          >
            <span className="inline-flex items-center gap-1.5">
              <Activity className="w-3.5 h-3.5 text-emerald-400" /> Live Scanner
            </span>
            <span className="px-1.5 py-0.5 rounded bg-black border border-zinc-800 text-[10px] font-mono text-cyan-300">
              {runningCount}
            </span>
          </button>
          <button
            onClick={() => api.emergencyStop().then(refreshTelemetry)}
            className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded bg-red-950/90 hover:bg-red-800 border border-red-700/70 text-red-200 text-xs font-semibold transition"
          >
            <OctagonX className="w-3.5 h-3.5" /> Emergency Stop All
          </button>
          <div className="flex items-center justify-between px-1 text-[10px]">
            <span className={privacyMode === 'external_openrouter' ? 'text-amber-300' : 'text-emerald-400'}>
              {privacyMode === 'external_openrouter' ? 'External AI Active' : privacyMode === 'disabled' ? 'AI Disabled (Safe)' : 'Local AI Only'}
            </span>
            <ShieldAlert className="w-3 h-3 text-zinc-500" />
          </div>
          <div className="flex items-center justify-between px-1 text-[10px]">
            <span>v{health.version || '2.3.0'}</span>
            <span>{health.os?.install_mode || 'direct'} &bull; {health.os?.db_backend || 'sqlite'}</span>
          </div>
          <div className="px-1 text-[10px] text-cyan-400/80 font-medium tracking-wide">
            Find the Flaw. Prove the Risk.
          </div>
        </div>
      </aside>

      <main className="flex-1 min-w-0 p-6 overflow-y-auto bg-[#000000]">
        <div className="max-w-7xl mx-auto">
          {activeTab === 'overview' && <OverviewPage onNavigate={setActiveTab} />}
          {activeTab === 'projects' && <ProjectsPage selectedProjectId={selectedProjectId} onSelectProject={setSelectedProjectId} />}
          {activeTab === 'network' && (
            <NetworkAssessmentPage
              selectedProjectId={selectedProjectId}
              onSelectProject={setSelectedProjectId}
              onLaunched={() => setActiveTab('live-scanner')}
              onOpenHelp={setHelpTool}
            />
          )}
          {activeTab === 'web' && (
            <WebAssessmentPage
              selectedProjectId={selectedProjectId}
              onSelectProject={setSelectedProjectId}
              onLaunched={() => setActiveTab('live-scanner')}
              onOpenHelp={setHelpTool}
            />
          )}
          {activeTab === 'api' && (
            <ApiAssessmentPage
              selectedProjectId={selectedProjectId}
              onSelectProject={setSelectedProjectId}
              onLaunched={() => setActiveTab('live-scanner')}
              onOpenHelp={(t) => setHelpTool(t)}
            />
          )}
          {activeTab === 'redteam' && (
            <RedTeamPage
              selectedProjectId={selectedProjectId}
              onSelectProject={setSelectedProjectId}
              onLaunched={() => setActiveTab('live-scanner')}
              onOpenHelp={setHelpTool}
            />
          )}
          {activeTab === 'cloud' && (
            <CloudAssessmentPage
              selectedProjectId={selectedProjectId}
              onSelectProject={setSelectedProjectId}
              onLaunched={() => setActiveTab('live-scanner')}
              onOpenHelp={setHelpTool}
            />
          )}
          {activeTab === 'bruteforce' && (
            <BruteForcePage
              selectedProjectId={selectedProjectId}
              onSelectProject={setSelectedProjectId}
              onLaunched={() => setActiveTab('live-scanner')}
              onOpenHelp={setHelpTool}
            />
          )}
          {activeTab === 'burp' && (
            <BurpSuitePage
              selectedProjectId={selectedProjectId}
              onSelectProject={setSelectedProjectId}
              onOpenHelp={setHelpTool}
            />
          )}
          {activeTab === 'live-scanner' && <LiveScannerPage onOpenHelp={setHelpTool} onNavigate={setActiveTab} />}
          {activeTab === 'vulnerabilities' && <VulnerabilitiesPage selectedProjectId={selectedProjectId} />}
          {activeTab === 'evidence' && <EvidencePage selectedProjectId={selectedProjectId} onSelectProject={setSelectedProjectId} />}
          {activeTab === 'reports' && <ReportsPage selectedProjectId={selectedProjectId} onSelectProject={setSelectedProjectId} />}
          {activeTab === 'tools' && <ToolManagerPage onOpenHelp={setHelpTool} onNavigate={setActiveTab} />}
          {activeTab === 'tool-help' && <ToolHelpPage />}
          {activeTab === 'ai' && <AIAssistantPage selectedProjectId={selectedProjectId} onSelectProject={setSelectedProjectId} onNavigate={setActiveTab} />}
          {activeTab === 'settings' && <SettingsPage />}
        </div>
      </main>
      <ToolHelpModal toolName={helpTool} onClose={() => setHelpTool(null)} />
    </div>
  )
}

export default App
