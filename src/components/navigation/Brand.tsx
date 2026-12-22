import { ShieldCheck } from 'lucide-react'
import { Link } from 'react-router-dom'
export function Brand({ compact = false }: { compact?: boolean }) { return <Link to="/" className="flex min-w-0 items-center gap-2.5"><span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-primary text-white"><ShieldCheck size={20} /></span>{!compact && <span className="min-w-0"><span className="block text-sm font-bold tracking-tight">CyberThreat AI</span><span className="block truncate text-[10px] font-medium text-muted">Smart Threat Intelligence</span></span>}</Link> }
