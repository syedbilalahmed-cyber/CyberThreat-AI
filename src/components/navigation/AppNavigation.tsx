import { ChevronDown, ChevronLeft, ChevronRight, FileText, History, LayoutDashboard, LogOut, Menu, Moon, Network, Radar, ScanSearch, Settings, Sparkles, Sun, UserRound } from 'lucide-react'
import { useState, type CSSProperties, type ReactNode } from 'react'
import { NavLink, useNavigate } from 'react-router-dom'
import { useAuth } from '../../hooks/useAuth'
import { useTheme } from '../../hooks/useTheme'
import { Brand } from './Brand'

const navigation = [['Dashboard','/dashboard',LayoutDashboard], ['Threat Scanner','/scanner',ScanSearch], ['Scan History','/history',History], ['Threat Intelligence','/intelligence',Radar], ['AI Analysis','/ai-analysis',Sparkles], ['Threat Graph','/threat-graph',Network], ['Reports','/reports',FileText], ['Settings','/settings',Settings]] as const

function HeaderThemeToggle() {
  const { mode, setMode } = useTheme()
  return <div className="flex items-center gap-0.5" aria-label="Theme preference"><button aria-label="Light theme" title="Light theme" onClick={() => setMode('light')} className={`rounded-md p-2 transition ${mode === 'light' ? 'text-primary' : 'text-muted hover:text-text'}`}><Sun size={18} /></button><button aria-label="Dark theme" title="Dark theme" onClick={() => setMode('dark')} className={`rounded-md p-2 transition ${mode === 'dark' ? 'text-primary' : 'text-muted hover:text-text'}`}><Moon size={18} /></button></div>
}

export function AppNavigation({ children }: { children: ReactNode }) {
  const [mobileOpen, setMobileOpen] = useState(false)
  const [collapsed, setCollapsed] = useState(false)
  const [profileOpen, setProfileOpen] = useState(false)
  const navigate = useNavigate()
  const { user, logout } = useAuth()
  const displayName = user?.full_name || 'Authenticated User'
  const displaySubtitle = user?.email || ''
  const handleLogout = async () => {
    setProfileOpen(false)
    await logout()
    navigate('/login', { replace: true })
  }
  const sidebar = (mobile = false) => {
    const iconOnly = !mobile && collapsed
    return <aside style={{ width: iconOnly ? '72px' : '16rem' }} className="relative flex h-full flex-col border-r bg-surface transition-[width] duration-200"><div className="flex h-16 items-center border-b px-4"><Brand compact={iconOnly} /></div>{!mobile && <button aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'} title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'} onClick={() => setCollapsed(value => !value)} className="absolute -right-3 top-5 z-40 hidden h-6 w-6 items-center justify-center rounded-full border bg-surface text-muted shadow-sm transition hover:text-primary lg:flex">{collapsed ? <ChevronRight size={15} /> : <ChevronLeft size={15} />}</button>}<nav className="flex-1 space-y-1 overflow-y-auto p-3">{navigation.map(([label, to, Icon]) => <NavLink onClick={() => mobile && setMobileOpen(false)} key={to} to={to} title={iconOnly ? label : undefined} aria-label={iconOnly ? label : undefined} className={({ isActive }) => `flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-semibold transition ${isActive ? 'bg-primarySoft text-primary' : 'text-muted hover:bg-surfaceAlt hover:text-text'}`}><Icon size={18} className="shrink-0" />{!iconOnly && <span>{label}</span>}</NavLink>)}</nav><div className={`m-3 rounded-lg bg-primarySoft p-3 text-xs text-muted ${iconOnly ? 'hidden' : ''}`}><p className="font-bold text-text truncate">{displayName}</p><p className="mt-1 flex items-center gap-1.5"><span className="status-dot bg-success" aria-hidden="true" />Private account workspace</p></div></aside>
  }
  return <div style={{ '--app-sidebar-width': collapsed ? '72px' : '16rem' } as CSSProperties} className="min-h-screen bg-bg"><div className="fixed inset-y-0 left-0 z-30 hidden lg:block">{sidebar()}</div>{mobileOpen && <><button aria-label="Close sidebar overlay" onClick={() => setMobileOpen(false)} className="fixed inset-0 z-40 bg-slate-950/40 lg:hidden" /><div className="fixed inset-y-0 left-0 z-50 lg:hidden">{sidebar(true)}</div></>}<main className="transition-[margin] duration-200 lg:ml-[var(--app-sidebar-width)]"><header className="sticky top-0 z-20 flex h-16 items-center border-b bg-bg/90 px-3 backdrop-blur sm:px-4 md:px-6"><div className="flex min-w-0 flex-1 items-center gap-1.5 lg:hidden"><Brand /><button aria-label="Open sidebar" onClick={() => setMobileOpen(true)} className="shrink-0 rounded-md p-2 text-muted hover:text-text"><Menu size={19} /></button></div><div className="hidden min-w-0 lg:block"><p className="truncate text-sm font-bold tracking-tight text-text">CyberThreat AI <span className="text-muted">– AI-Powered Autonomous Cyber Threat Detection System</span></p><p className="mt-0.5 truncate text-xs font-medium text-muted">Detect. Analyze. Correlate. Explain. Visualize. Report.</p></div><div className="relative ml-auto flex shrink-0 items-center gap-2 sm:gap-3"><HeaderThemeToggle /><div className="relative"><button aria-label="Open profile menu" aria-haspopup="menu" aria-expanded={profileOpen} onClick={() => setProfileOpen(value => !value)} className="inline-flex items-center gap-1.5 px-1 py-2 text-sm font-semibold text-text transition hover:text-primary sm:gap-2"><UserRound size={18} /><span className="hidden min-[390px]:inline">{user ? user.initials : 'Profile'}</span><ChevronDown size={15} className="text-muted" /></button>{profileOpen && <div role="menu" className="absolute right-0 mt-2 w-60 rounded-xl border bg-surface p-2 shadow-lg"><div className="border-b px-3 py-2"><p className="truncate text-sm font-bold">{displayName}</p><p className="mt-0.5 truncate text-xs text-muted">{displaySubtitle}</p></div><button role="menuitem" onClick={() => { setProfileOpen(false); navigate('/settings') }} className="mt-1 flex w-full items-center gap-2 rounded-lg px-3 py-2 text-left text-sm font-semibold hover:bg-surfaceAlt"><Settings size={16} />Profile & Settings</button><button role="menuitem" onClick={handleLogout} className="mt-1 flex w-full items-center gap-2 rounded-lg px-3 py-2 text-left text-sm font-semibold text-danger hover:bg-danger/10"><LogOut size={16} />Sign Out</button></div>}</div></div></header><div className="mx-auto max-w-[1600px] p-4 md:p-6">{children}</div></main></div>
}
