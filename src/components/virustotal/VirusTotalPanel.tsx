import { AnimatePresence, motion } from 'framer-motion'
import {
  AlertCircle,
  CheckCircle2,
  ExternalLink,
  KeyRound,
  Search,
  ShieldAlert,
  ShieldCheck,
  ThumbsDown,
  ThumbsUp,
  X,
} from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import type { ScanResult } from '../../types'

interface VendorResult {
  vendor: string
  category: string
  result: string
  method?: string
  engine_version?: string | null
}

interface KeyPoolItem {
  slot: string
  label: string
  used: number
  limit: number
  remaining: number
  exhausted: boolean
  reason?: string | null
}

interface VTDataShape {
  provider?: string
  status?: string
  available?: boolean
  error?: string | null
  malicious_votes?: number | null
  suspicious_votes?: number | null
  harmless_votes?: number | null
  undetected_votes?: number | null
  total_votes?: number | null
  reputation?: number | null
  permalink?: string | null
  key_slot_used?: string | null
  key_credits_used?: number | null
  key_credit_limit?: number | null
  all_keys_exhausted?: boolean
  raw_data?: {
    last_analysis_stats?: Record<string, number>
    last_analysis_results?: VendorResult[]
    total_votes?: { harmless?: number; malicious?: number }
    reputation?: number
    tags?: string[]
    categories?: Record<string, string>
    details?: Record<string, unknown>
    key_pool?: KeyPoolItem[]
  } | null
}

type VTSubTab = 'Detection' | 'Details' | 'Community'
type VendorFilter = 'all' | 'malicious' | 'suspicious' | 'harmless' | 'undetected'

function formatIso(val: unknown): string {
  if (!val || typeof val !== 'string') return 'Not available'
  const dt = new Date(val)
  if (Number.isNaN(dt.getTime())) return val
  return `${dt.toLocaleDateString('en-US', { month: 'short', day: '2-digit', year: 'numeric' })} · ${dt.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' })}`
}

function formatDetailLabel(key: string): string {
  return key
    .replaceAll('_', ' ')
    .replace(/\b\w/g, (char) => char.toUpperCase())
}

function getSafeVirusTotalPermalink(raw: unknown): string | null {
  if (!raw || typeof raw !== 'string') return null
  const trimmed = raw.trim()
  if (!trimmed.startsWith('https://www.virustotal.com/gui/')) return null
  // VirusTotal /gui/url/<id> requires a 64-char hex SHA-256 ID; base64url strings always return "Item not found"
  const urlMatch = trimmed.match(/\/gui\/url\/([^/?#]+)/)
  if (urlMatch && !/^[a-fA-F0-9]{64}$/.test(urlMatch[1])) {
    return null
  }
  return trimmed
}

function DetectionRing({ flagged, total }: { flagged: number; total: number }) {
  const radius = 38
  const circumference = 2 * Math.PI * radius
  const ratio = total > 0 ? Math.min(flagged / total, 1) : 0
  const dashOffset = circumference * (1 - ratio)
  const strokeColor = flagged > 0 ? 'var(--danger)' : 'var(--success)'

  return (
    <div className="relative flex h-24 w-24 shrink-0 items-center justify-center">
      <svg className="h-24 w-24 -rotate-90" viewBox="0 0 96 96" aria-hidden="true">
        <circle cx="48" cy="48" r={radius} stroke="var(--border)" strokeWidth="8" fill="none" />
        <circle
          cx="48"
          cy="48"
          r={radius}
          stroke={strokeColor}
          strokeWidth="8"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={dashOffset}
          fill="none"
        />
      </svg>
      <div className="absolute text-center">
        <p className={`text-xl font-bold leading-none ${flagged > 0 ? 'text-danger' : 'text-success'}`}>
          {flagged}
        </p>
        <p className="mt-1 text-[10px] font-semibold text-muted">/ {total}</p>
      </div>
    </div>
  )
}

export function VirusTotalPanel({
  scanResult,
  embedded = false,
}: {
  scanResult: ScanResult
  embedded?: boolean
}) {
  const vt = (scanResult.virustotal || {}) as VTDataShape
  const [subTab, setSubTab] = useState<VTSubTab>('Detection')
  const [vendorFilter, setVendorFilter] = useState<VendorFilter>('all')
  const [vendorSearch, setVendorSearch] = useState('')

  const mal = Number(vt.malicious_votes ?? 0)
  const susp = Number(vt.suspicious_votes ?? 0)
  const harmless = Number(vt.harmless_votes ?? 0)
  const undetected = Number(vt.undetected_votes ?? 0)
  const total = Number(vt.total_votes ?? mal + susp + harmless + undetected)
  const flagged = mal + susp

  const vendors = useMemo(
    () => (Array.isArray(vt.raw_data?.last_analysis_results) ? vt.raw_data!.last_analysis_results! : []),
    [vt.raw_data],
  )

  const filteredVendors = useMemo(() => {
    const q = vendorSearch.trim().toLowerCase()
    return vendors.filter((v) => {
      if (vendorFilter !== 'all' && v.category !== vendorFilter) return false
      if (q && !v.vendor.toLowerCase().includes(q) && !(v.result || '').toLowerCase().includes(q)) {
        return false
      }
      return true
    })
  }, [vendors, vendorFilter, vendorSearch])

  const detailsObj = vt.raw_data?.details || {}
  const categories = vt.raw_data?.categories || {}
  const tags = Array.isArray(vt.raw_data?.tags) ? vt.raw_data!.tags! : []
  const communityVotes = vt.raw_data?.total_votes || {}
  const safePermalink = getSafeVirusTotalPermalink(vt.permalink)

  const dnsRecords = Array.isArray(detailsObj.last_dns_records)
    ? (detailsObj.last_dns_records as Array<{ type?: string; value?: string; ttl?: number }>)
    : []

  const detailEntries = Object.entries(detailsObj).filter(
    ([key, value]) =>
      key !== 'last_dns_records' &&
      key !== 'redirection_chain' &&
      key !== 'names' &&
      key !== 'popular_threat_classification' &&
      value !== null &&
      value !== undefined &&
      value !== '',
  )

  return (
    <div className={embedded ? 'space-y-5' : 'space-y-5 p-5 sm:p-6'}>
      {/* Summary Header */}
      <div className="flex flex-col gap-5 rounded-xl border bg-surfaceAlt/50 p-5 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-center gap-4">
          {vt.available ? (
            <DetectionRing flagged={flagged} total={total} />
          ) : (
            <span className="flex h-16 w-16 shrink-0 items-center justify-center rounded-2xl border bg-surface text-warning">
              <ShieldAlert size={30} />
            </span>
          )}
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <span
                className={`rounded-full px-2.5 py-0.5 text-xs font-bold ${
                  !vt.available
                    ? 'bg-warning/15 text-warning'
                    : flagged > 0
                      ? 'bg-danger/15 text-danger'
                      : 'bg-success/15 text-success'
                }`}
              >
                {!vt.available
                  ? vt.all_keys_exhausted
                    ? 'ML Fallback Active'
                    : `Status: ${vt.status || 'unavailable'}`
                  : mal > 0
                    ? `${mal} security vendor${mal === 1 ? '' : 's'} flagged malicious`
                    : susp > 0
                      ? `${susp} vendor${susp === 1 ? '' : 's'} flagged suspicious`
                      : 'No security vendors flagged this target'}
              </span>
              {vt.key_slot_used && (
                <span className="inline-flex items-center gap-1 rounded-full border bg-surface px-2.5 py-0.5 text-[11px] font-semibold text-muted">
                  <KeyRound size={11} className="text-primary" />
                  {vt.key_slot_used === 'key_1' ? 'API Key 1' : vt.key_slot_used === 'key_2' ? 'API Key 2' : vt.key_slot_used}
                  {typeof vt.key_credits_used === 'number' && typeof vt.key_credit_limit === 'number'
                    ? ` · ${vt.key_credits_used}/${vt.key_credit_limit}`
                    : ''}
                </span>
              )}
            </div>
            <h3 className="mt-2 break-all text-base font-bold text-text">{scanResult.target}</h3>
            <p className="mt-1 text-xs text-muted">
              {vt.available
                ? `${scanResult.type} · Reputation score: ${vt.reputation ?? 0} · Source: Live VirusTotal v3 API`
                : vt.error || scanResult.fallback_reason || 'VirusTotal data is unavailable for this target.'}
            </p>
          </div>
        </div>

        <div className="flex shrink-0 flex-wrap gap-2">
          {safePermalink && (
            <a
              href={safePermalink}
              target="_blank"
              rel="noopener noreferrer"
              className="btn-primary inline-flex items-center gap-1.5 text-xs"
            >
              <ExternalLink size={14} /> Open on virustotal.com
            </a>
          )}
        </div>
      </div>

      {/* ML Fallback Engine Status */}
      <div className="rounded-lg border bg-surface px-4 py-3 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <span className="font-bold text-text">ML Fallback Engine</span>
            <p className="mt-0.5 text-[11px] text-muted">
              GradientBoostingClassifier activates automatically when VirusTotal credits are exhausted or unavailable.
            </p>
          </div>
          <span
            className={`rounded-full px-2.5 py-0.5 text-[10px] font-bold ${
              vt.all_keys_exhausted ? 'bg-primarySoft text-primary' : 'bg-surfaceAlt text-muted'
            }`}
          >
            {vt.all_keys_exhausted ? 'Active' : 'Standby'}
          </span>
        </div>
      </div>

      {/* Breakdown Metrics */}
      {vt.available && (
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
          {[
            ['Malicious', mal, mal > 0 ? 'text-danger' : 'text-success'],
            ['Suspicious', susp, susp > 0 ? 'text-warning' : 'text-text'],
            ['Harmless', harmless, 'text-success'],
            ['Undetected', undetected, 'text-muted'],
            ['Reputation', Number(vt.reputation ?? 0), 'text-primary'],
          ].map(([label, value, tone]) => (
            <div key={String(label)} className="rounded-lg border bg-surface p-3.5">
              <p className="text-[11px] font-medium text-muted">{label}</p>
              <p className={`mt-1 text-xl font-bold ${tone}`}>{String(value)}</p>
            </div>
          ))}
        </div>
      )}

      {/* Sub-tabs inside VirusTotal Interface */}
      {vt.available ? (
        <>
          <div className="flex gap-1 overflow-x-auto border-b">
            {(['Detection', 'Details', 'Community'] as const).map((t) => (
              <button
                key={t}
                type="button"
                onClick={() => setSubTab(t)}
                className={`shrink-0 border-b-2 px-4 py-2.5 text-sm font-bold transition ${
                  subTab === t ? 'border-primary text-primary' : 'border-transparent text-muted hover:text-text'
                }`}
              >
                {t}
                {t === 'Detection' && vendors.length > 0 ? ` (${vendors.length})` : ''}
              </button>
            ))}
          </div>

          {subTab === 'Detection' && (
            <div className="space-y-4">
              {vendors.length > 0 ? (
                <>
                  <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                    <div className="flex flex-wrap gap-1.5">
                      {([
                        ['all', `All (${vendors.length})`],
                        ['malicious', `Malicious (${mal})`],
                        ['suspicious', `Suspicious (${susp})`],
                        ['harmless', `Harmless (${harmless})`],
                        ['undetected', `Undetected (${undetected})`],
                      ] as const).map(([key, label]) => (
                        <button
                          key={key}
                          type="button"
                          onClick={() => setVendorFilter(key)}
                          className={`rounded-lg px-2.5 py-1.5 text-xs font-semibold transition ${
                            vendorFilter === key
                              ? 'bg-primarySoft text-primary'
                              : 'border bg-surface text-muted hover:text-text'
                          }`}
                        >
                          {label}
                        </button>
                      ))}
                    </div>
                    <label className="relative">
                      <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-muted" />
                      <input
                        className="input py-1.5 pl-8 text-xs sm:w-56"
                        value={vendorSearch}
                        onChange={(e) => setVendorSearch(e.target.value)}
                        placeholder="Search security vendor"
                      />
                    </label>
                  </div>

                  <div className="max-h-[420px] overflow-auto rounded-xl border bg-surface">
                    <table className="w-full min-w-[560px] text-left text-xs">
                      <thead className="sticky top-0 border-b bg-surfaceAlt text-[10px] uppercase tracking-wider text-muted">
                        <tr>
                          <th className="px-4 py-2.5">Security Vendor</th>
                          <th className="px-4 py-2.5">Result</th>
                          <th className="px-4 py-2.5">Category</th>
                          <th className="px-4 py-2.5">Method</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-border/60">
                        {filteredVendors.map((vendor) => (
                          <tr key={vendor.vendor} className="hover:bg-surfaceAlt/40">
                            <td className="px-4 py-2.5 font-semibold text-text">{vendor.vendor}</td>
                            <td className="px-4 py-2.5">
                              <span
                                className={`inline-flex items-center gap-1 font-bold capitalize ${
                                  vendor.category === 'malicious'
                                    ? 'text-danger'
                                    : vendor.category === 'suspicious'
                                      ? 'text-warning'
                                      : vendor.category === 'harmless'
                                        ? 'text-success'
                                        : 'text-muted'
                                }`}
                              >
                                {vendor.category === 'malicious' ? (
                                  <AlertCircle size={13} />
                                ) : vendor.category === 'harmless' ? (
                                  <CheckCircle2 size={13} />
                                ) : (
                                  <ShieldCheck size={13} />
                                )}
                                {vendor.result || vendor.category}
                              </span>
                            </td>
                            <td className="px-4 py-2.5 capitalize text-muted">{vendor.category}</td>
                            <td className="px-4 py-2.5 font-mono text-[11px] text-muted">
                              {vendor.method || 'blacklist'}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                    {filteredVendors.length === 0 && (
                      <p className="p-8 text-center text-xs text-muted">No security vendors match your filter.</p>
                    )}
                  </div>
                </>
              ) : (
                <div className="rounded-xl border bg-surface p-6 text-center text-xs text-muted">
                  Vendor-by-vendor rows were not included in this older saved scan. Rescan the target to view all 90+ live vendor results.
                </div>
              )}
            </div>
          )}

          {subTab === 'Details' && (
            <div className="space-y-4">
              <div className="grid gap-3 rounded-xl border bg-surface p-4 text-xs sm:grid-cols-2 lg:grid-cols-3">
                {detailEntries.length > 0 ? (
                  detailEntries.map(([key, value]) => (
                    <div key={key} className="min-w-0">
                      <span className="block font-medium text-muted">{formatDetailLabel(key)}</span>
                      <span className="mt-0.5 block break-all font-mono font-semibold text-text">
                        {key.endsWith('_date') ? formatIso(value) : String(value)}
                      </span>
                    </div>
                  ))
                ) : (
                  <p className="text-muted sm:col-span-2">No additional VirusTotal attributes returned for this target.</p>
                )}
              </div>

              {Object.keys(categories).length > 0 && (
                <div className="rounded-xl border bg-surface p-4 text-xs">
                  <p className="font-bold text-text">Vendor Categories</p>
                  <div className="mt-2.5 grid gap-2 sm:grid-cols-2">
                    {Object.entries(categories).map(([vendor, cat]) => (
                      <div key={vendor} className="flex justify-between gap-2 rounded-lg bg-surfaceAlt px-3 py-2">
                        <span className="font-semibold text-muted">{vendor}</span>
                        <span className="font-medium text-text">{cat}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {tags.length > 0 && (
                <div className="rounded-xl border bg-surface p-4 text-xs">
                  <p className="font-bold text-text">VirusTotal Tags</p>
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    {tags.map((tag) => (
                      <span key={tag} className="rounded-full border bg-primarySoft px-2.5 py-0.5 font-semibold text-primary">
                        {tag}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {dnsRecords.length > 0 && (
                <div className="rounded-xl border bg-surface p-4 text-xs">
                  <p className="mb-2 font-bold text-text">Last Passive DNS Records</p>
                  <div className="overflow-x-auto">
                    <table className="w-full min-w-[460px] text-left font-mono text-[11px]">
                      <thead className="border-b text-[10px] uppercase text-muted">
                        <tr>
                          <th className="py-2 pr-3">Type</th>
                          <th className="py-2 pr-3">Value</th>
                          <th className="py-2">TTL</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-border/50">
                        {dnsRecords.map((rec, idx) => (
                          <tr key={`${rec.type}-${rec.value}-${idx}`}>
                            <td className="py-2 pr-3 font-bold text-primary">{rec.type}</td>
                            <td className="break-all py-2 pr-3 text-text">{rec.value}</td>
                            <td className="py-2 text-muted">{rec.ttl ?? '—'}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>
          )}

          {subTab === 'Community' && (
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="rounded-xl border bg-surface p-5">
                <p className="text-xs font-semibold uppercase tracking-wide text-muted">Community Votes</p>
                <div className="mt-4 flex items-center gap-6">
                  <div className="flex items-center gap-2 text-success">
                    <ThumbsUp size={20} />
                    <div>
                      <p className="text-xl font-bold">{communityVotes.harmless ?? 0}</p>
                      <p className="text-[11px] text-muted">Harmless</p>
                    </div>
                  </div>
                  <div className="flex items-center gap-2 text-danger">
                    <ThumbsDown size={20} />
                    <div>
                      <p className="text-xl font-bold">{communityVotes.malicious ?? 0}</p>
                      <p className="text-[11px] text-muted">Malicious</p>
                    </div>
                  </div>
                </div>
              </div>

              <div className="rounded-xl border bg-surface p-5">
                <p className="text-xs font-semibold uppercase tracking-wide text-muted">Reputation & History</p>
                <dl className="mt-3 space-y-2 text-xs">
                  <div className="flex justify-between">
                    <dt className="text-muted">Reputation Score</dt>
                    <dd className="font-bold text-primary">{vt.reputation ?? 0}</dd>
                  </div>
                  <div className="flex justify-between">
                    <dt className="text-muted">Times Submitted</dt>
                    <dd className="font-semibold">{String(detailsObj.times_submitted ?? '—')}</dd>
                  </div>
                  <div className="flex justify-between">
                    <dt className="text-muted">Last Analysis</dt>
                    <dd className="font-semibold">{formatIso(detailsObj.last_analysis_date)}</dd>
                  </div>
                </dl>
              </div>
            </div>
          )}
        </>
      ) : (
        <div className="rounded-xl border border-warning/30 bg-warning/5 p-5 text-xs">
          <p className="font-bold text-text">
            {vt.all_keys_exhausted
              ? 'Both VirusTotal API Keys Exhausted — Shifted to GradientBoostingClassifier ML Model'
              : `VirusTotal Report Unavailable (${vt.status || 'unavailable'})`}
          </p>
          <p className="mt-2 leading-5 text-muted">
            {vt.error || scanResult.fallback_reason || 'No VirusTotal record was returned for this target.'}
          </p>
          {scanResult.prediction && (
            <p className="mt-3 font-semibold text-primary">
              Active ML Verdict: {scanResult.prediction.toUpperCase()} ({scanResult.riskScore}/100 risk score via {scanResult.engine}).
            </p>
          )}
        </div>
      )}
    </div>
  )
}

export function VirusTotalModal({
  open,
  onClose,
  scanResult,
}: {
  open: boolean
  onClose: () => void
  scanResult: ScanResult
}) {
  useEffect(() => {
    if (!open) return
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', handleKey)
    return () => window.removeEventListener('keydown', handleKey)
  }, [open, onClose])

  return (
    <AnimatePresence>
      {open && (
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/65 p-3 backdrop-blur-sm sm:p-6"
          onClick={onClose}
          role="dialog"
          aria-modal="true"
          aria-label="VirusTotal Threat Intelligence Report"
        >
          <motion.div
            initial={{ opacity: 0, scale: 0.97, y: 8 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.97, y: 8 }}
            transition={{ duration: 0.18 }}
            onClick={(e) => e.stopPropagation()}
            className="flex max-h-[92vh] w-full max-w-5xl flex-col overflow-hidden rounded-2xl border bg-surface shadow-2xl"
          >
            <div className="flex items-center justify-between border-b px-5 py-4">
              <div className="flex items-center gap-2.5">
                <span className="flex h-9 w-9 items-center justify-center rounded-lg bg-primarySoft text-primary">
                  <ShieldAlert size={19} />
                </span>
                <div>
                  <h2 className="text-base font-bold leading-tight">VirusTotal Report Interface</h2>
                  <p className="text-[11px] text-muted">Full real-time VirusTotal v3 vendor detections, details & key pool status</p>
                </div>
              </div>
              <button
                type="button"
                onClick={onClose}
                aria-label="Close VirusTotal interface"
                className="rounded-lg p-2 text-muted transition hover:bg-surfaceAlt hover:text-text"
              >
                <X size={18} />
              </button>
            </div>
            <div className="flex-1 overflow-y-auto">
              <VirusTotalPanel scanResult={scanResult} />
            </div>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  )
}

