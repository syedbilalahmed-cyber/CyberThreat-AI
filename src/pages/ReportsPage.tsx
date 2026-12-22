import { AlertCircle, Download, Eye, FileText, Loader2, ScanSearch, Trash2 } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { PageHeader, VerdictBadge } from '../components/common/UI'
import { useAuth } from '../hooks/useAuth'
import { exportReportAsJson, exportReportAsPdf } from '../services/reportService'
import { hydrateReportRecord, scanHistoryService } from '../services/scanHistoryService'
import type { SavedReportRecord } from '../types'

export function ReportsPage() {
  const { user } = useAuth()
  const navigate = useNavigate()
  const [reports, setReports] = useState<SavedReportRecord[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [deletingId, setDeletingId] = useState<string | null>(null)

  useEffect(() => {
    let active = true
    setLoading(true)
    setError(null)
    scanHistoryService
      .listReports()
      .then((res) => {
        if (active) setReports(res.reports)
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : 'Failed to load reports.')
      })
      .finally(() => {
        if (active) setLoading(false)
      })
    return () => {
      active = false
    }
  }, [user?.id])

  const handleView = (report: SavedReportRecord) => {
    const scanResult = hydrateReportRecord(report)
    if (scanResult) {
      navigate('/analysis', {
        state: { target: report.target, type: report.target_type, scanResult },
      })
    }
  }

  const handleExportPdf = (report: SavedReportRecord) => {
    const scanResult = hydrateReportRecord(report)
    if (scanResult) exportReportAsPdf(scanResult)
  }

  const handleExportJson = (report: SavedReportRecord) => {
    const scanResult = hydrateReportRecord(report)
    if (scanResult) exportReportAsJson(scanResult)
  }

  const handleDelete = async (report: SavedReportRecord) => {
    setDeletingId(report.scan_id)
    try {
      await scanHistoryService.deleteScan(report.scan_id)
      setReports((prev) => prev.filter((item) => item.scan_id !== report.scan_id))
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete report.')
    } finally {
      setDeletingId(null)
    }
  }

  return (
    <div>
      <PageHeader
        eyebrow="Security Intelligence"
        title="Investigation Reports"
        description="Real-time, downloadable reports generated strictly from your account's saved scans."
        action={
          <Link to="/scanner" className="btn-primary inline-flex items-center gap-2">
            <ScanSearch size={16} /> New Investigation
          </Link>
        }
      />

      {error && (
        <div className="mb-4 flex items-center gap-2 rounded-lg border border-danger/30 bg-danger/10 px-4 py-3 text-xs font-medium text-danger" role="alert">
          <AlertCircle size={15} />
          <span>{error}</span>
        </div>
      )}

      <div className="card overflow-hidden">
        {loading ? (
          <div className="flex items-center justify-center gap-2 p-12 text-sm text-muted">
            <Loader2 size={18} className="animate-spin text-primary" />
            Loading your reports…
          </div>
        ) : reports.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] text-sm">
              <thead className="border-b bg-surfaceAlt text-left text-xs uppercase text-muted">
                <tr>
                  <th className="p-4">Report ID</th>
                  <th>Report Type</th>
                  <th>Target Indicator</th>
                  <th>Verdict</th>
                  <th>Risk Score</th>
                  <th>Date</th>
                  <th className="pr-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {reports.map((r) => (
                  <tr
                    className="border-b last:border-0 transition-colors hover:bg-surfaceAlt/40"
                    key={r.scan_id}
                  >
                    <td className="p-4 font-mono font-bold text-primary">{r.id}</td>
                    <td className="font-medium">{r.type}</td>
                    <td className="max-w-[220px] truncate font-mono text-xs font-semibold text-text">
                      {r.target}
                    </td>
                    <td>
                      <VerdictBadge verdict={r.verdict} />
                    </td>
                    <td className="font-bold">{r.risk}/100</td>
                    <td className="text-xs text-muted">{r.date}</td>
                    <td className="pr-4">
                      <div className="flex items-center justify-end gap-1.5">
                        <button
                          type="button"
                          onClick={() => handleView(r)}
                          title="Open analysis"
                          className="btn-secondary inline-flex items-center gap-1 px-2.5 py-1 text-xs"
                        >
                          <Eye size={13} /> View
                        </button>
                        <button
                          type="button"
                          onClick={() => handleExportPdf(r)}
                          title="Export PDF"
                          aria-label={`Export PDF for ${r.target}`}
                          className="rounded-md border bg-surface p-1.5 text-muted hover:text-primary"
                        >
                          <FileText size={13} />
                        </button>
                        <button
                          type="button"
                          onClick={() => handleExportJson(r)}
                          title="Export JSON"
                          aria-label={`Export JSON for ${r.target}`}
                          className="rounded-md border bg-surface p-1.5 text-muted hover:text-primary"
                        >
                          <Download size={13} />
                        </button>
                        <button
                          type="button"
                          onClick={() => handleDelete(r)}
                          disabled={deletingId === r.scan_id}
                          title="Delete report"
                          aria-label={`Delete report ${r.id}`}
                          className="rounded-md border bg-surface p-1.5 text-muted hover:border-danger/40 hover:text-danger disabled:opacity-50"
                        >
                          {deletingId === r.scan_id ? (
                            <Loader2 size={13} className="animate-spin" />
                          ) : (
                            <Trash2 size={13} />
                          )}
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
            <FileText className="mx-auto text-muted" size={32} />
            <p className="mt-3 text-sm font-semibold">No investigation reports yet</p>
            <p className="mt-1 text-xs text-muted">
              Every scan you run automatically generates a private report saved to your account.
            </p>
            <Link to="/scanner" className="btn-primary mt-5 inline-flex items-center gap-2 text-xs">
              <ScanSearch size={14} /> Run First Investigation
            </Link>
          </div>
        )}
      </div>
    </div>
  )
}
