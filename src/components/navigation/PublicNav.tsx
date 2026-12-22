import { Menu, X } from 'lucide-react'
import { useState } from 'react'
import { Link, NavLink, useNavigate } from 'react-router-dom'
import { useAuth } from '../../hooks/useAuth'
import { ThemeToggle } from '../common/ThemeToggle'
import { Brand } from './Brand'
const links = ['Features', 'Solutions', 'How It Works', 'Threat Intelligence', 'Pricing', 'Docs']
export function PublicNav() {
  const [open, setOpen] = useState(false)
  const { user, isAuthenticated, logout } = useAuth()
  const navigate = useNavigate()
  const handleLogout = async () => {
    setOpen(false)
    await logout()
    navigate('/')
  }
  return <header className="sticky top-0 z-40 border-b bg-bg/90 backdrop-blur"><nav className="mx-auto flex h-16 max-w-7xl items-center justify-between px-4 sm:px-6"><Brand /><div className="hidden items-center gap-5 lg:flex">{links.map(link => <a className="text-sm font-medium text-muted hover:text-text" key={link} href={`#${link.toLowerCase().replaceAll(' ', '-')}`}>{link}</a>)}</div><div className="hidden items-center gap-3 md:flex"><ThemeToggle />{isAuthenticated && user ? <><button type="button" onClick={handleLogout} className="text-sm font-semibold text-muted hover:text-text">Logout</button><Link to="/dashboard" className="btn-primary">{user.initials} · Dashboard</Link></> : <><Link to="/login" className="text-sm font-semibold">Login</Link><Link to="/scanner" className="btn-primary">Get Started</Link></>}</div><button aria-label="Toggle navigation menu" className="rounded-lg p-2 md:hidden" onClick={() => setOpen(!open)}>{open ? <X /> : <Menu />}</button></nav>{open && <div className="border-t bg-surface px-4 py-4 md:hidden"><div className="flex flex-col gap-3">{links.map(link => <a key={link} onClick={() => setOpen(false)} href={`#${link.toLowerCase().replaceAll(' ', '-')}`} className="rounded-lg px-3 py-2 text-sm font-medium hover:bg-surfaceAlt">{link}</a>)}<div className="mt-2 flex items-center justify-between border-t pt-4"><ThemeToggle /><div className="flex gap-2">{isAuthenticated && user ? <><button type="button" onClick={handleLogout} className="btn-secondary">Logout</button><NavLink to="/dashboard" onClick={() => setOpen(false)} className="btn-primary">Dashboard</NavLink></> : <><NavLink to="/login" className="btn-secondary">Login</NavLink><NavLink to="/scanner" className="btn-primary">Get started</NavLink></>}</div></div></div></div>}</header>
}
