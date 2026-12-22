import { AlertCircle, ExternalLink, Loader2, ScanSearch, Search, Trash2 } from 'lucide-react'
import { useCallback, useEffect, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { PageHeader, VerdictBadge } from '../components/common/UI'
import { useAuth } from '../hooks/useAuth'
import { hydrateScanRecord, scanHistoryService } from '../services/scanHistoryService'
import { SCAN_TYPES, type SavedScanRecord } from '../types'

function formatScanDate(iso: string) {
  const dt = new Date(iso)
  if (Number.isNaN(dt.getTime())) return iso
  return `${dt.toLocaleDateString('en-US', { month: 'short', day: '2-digit', year: 'numeric' })} · ${dt.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' })}`
}

export function HistoryPage() {
  const { user } = useAuth()
  const navigate = useNavigate()
  const [filter, setFilter] = useState('All')
  const [query, setQuery] = useState('')
  const [scans, setScans] = useState<SavedScanRecord[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [deletingId, setDeletingId] = useState<string | null>(null)

  const loadScans = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const res = await scanHistoryService.listScans({ type: filter, q: query, limit: 200 })
      setScans(res.scans)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load scan history.')
    } finally {
      setLoading(false)
    }
  }, [filter, query])

  useEffect(() => {
    const timer = window.setTimeout(() => {
      loadScans()
    }, 180)
    return () => window.clearTimeout(timer)
  }, [loadScans, user?.id])

  const handleView = (record: SavedScanRecord) => {
    const scanResult = hydrateScanRecord(record)
    if (scanResult) {
      navigate('/analysis', { state: { target: record.target, type: record.type, scanResult } })
    }
  }

  const handleDelete = async (record: SavedScanRecord) => {
    setDeletingId(record.id)
    try {
      await scanHistoryService.deleteScan(record.id)
      setScans((prev) => prev.filter((item) => item.id !== record.id))
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete scan.')
    } finally {
      setDeletingId(null)
    }
  }

  return (
    <div>
      <PageHeader
        title="Scan history"
        description="Search and review saved investigations belonging privately to your account."
        action={
          <Link to="/scanner" className="btn-primary inline-flex items-center gap-2">
            <ScanSearch size={16} /> New Scan
          </Link>
        }
      />

      <div className="card overflow-hidden">
        <div className="flex flex-col gap-4 border-b p-4 md:flex-row md:items-center md:justify-between">
          <div className="flex gap-2 overflow-auto">
            {['All', ...SCAN_TYPES].map((t) => (
              <button
                key={t}
                onClick={() => setFilter(t)}
                className={`shrink-0 rounded-lg px-3 py-2 text-sm font-bold ${
                  filter === t ? 'bg-primarySoft text-primary' : 'text-muted hover:bg-surfaceAlt'
                }`}
              >
                {t}
              </button>
            ))}
          </div>
          <label className="relative">
            <Search size={16} className="absolute left-3 top-1/2 -translate-y-1/2 text-muted" />
            <input
              aria-label="Search scan history"
              className="input py-2 pl-9"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search your targets"
            />
          </label>
        </div>

        {error && (
          <div className="flex items-center gap-2 border-b bg-danger/10 px-4 py-3 text-xs font-medium text-danger" role="alert">
            <AlertCircle size={15} />
            <span>{error}</span>
          </div>
        )}

        {loading ? (
          <div className="flex items-center justify-center gap-2 p-12 text-sm text-muted">
            <Loader2 size={18} className="animate-spin text-primary" />
            Loading your scan history…
          </div>
        ) : scans.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[740px] text-left text-sm">
              <thead className="border-b bg-surfaceAlt text-xs uppercase tracking-wide text-muted">
                <tr>
                  <th className="p-4">Target</th>
                  <th className="p-4">Type</th>
                  <th className="p-4">Verdict</th>
                  <th className="p-4">Risk Score</th>
                  <th className="p-4">Date</th>
                  <th className="p-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {scans.map((s) => (
                  <tr key={s.id} className="border-b last:border-0 hover:bg-surfaceAlt/40">
                    <td className="max-w-[260px] truncate p-4 font-semibold">{s.target}</td>
                    <td className="p-4">{s.type}</td>
                    <td className="p-4">
                      <VerdictBadge verdict={s.verdict} />
                    </td>
                    <td className="p-4 font-bold">{s.risk_score}/100</td>
                    <td className="p-4 text-xs text-muted">{formatScanDate(s.scanned_at)}</td>
                    <td className="p-4">
                      <div className="flex items-center justify-end gap-2">
                        <button
                          type="button"
                          onClick={() => handleView(s)}
                          className="inline-flex items-center gap-1 font-bold text-primary hover:underline"
                        >
                          View <ExternalLink size={14} />
                        </button>
                        <button
                          type="button"
                          onClick={() => handleDelete(s)}
                          disabled={deletingId === s.id}
                          aria-label={`Delete scan ${s.target}`}
                          className="rounded-md p-1.5 text-muted transition hover:bg-danger/10 hover:text-danger disabled:opacity-50"
                        >
                          {deletingId === s.id ? <Loader2 size={14} className="animate-spin" /> : <Trash2 size={14} />}
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="p-12 text-center">
            <ScanSearch className="mx-auto text-muted" size={32} />
            <p className="mt-3 text-sm font-semibold">No saved scans found</p>
            <p className="mt-1 text-xs text-muted">
              {filter !== 'All' || query
                ? 'Try clearing your filter or search query.'
                : 'Run a scan in the Threat Scanner to start building your private history.'}
            </p>
            <Link to="/scanner" className="btn-primary mt-5 inline-flex items-center gap-2 text-xs">
              <ScanSearch size={14} /> Go to Threat Scanner
            </Link>
          </div>
        )}
      </div>
    </div>
  )
}
