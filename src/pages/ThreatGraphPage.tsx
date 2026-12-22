import { ArrowLeft, Loader2, ScanSearch } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link, useLocation } from 'react-router-dom'
import { PageHeader } from '../components/common/UI'
import { ThreatTopologyGraph } from '../components/topology/ThreatTopologyGraph'
import { useAuth } from '../hooks/useAuth'
import { hydrateScanRecord, scanHistoryService } from '../services/scanHistoryService'
import type { ScanResult } from '../types'

export function ThreatGraphPage() {
  const { user } = useAuth()
  const location = useLocation()
  const state = location.state as { scanResult?: ScanResult; target?: string } | null
  const [scanResult, setScanResult] = useState<ScanResult | null>(state?.scanResult || null)
  const [loading, setLoading] = useState(!state?.scanResult)

  useEffect(() => {
    if (state?.scanResult) {
      setScanResult(state.scanResult)
      setLoading(false)
      return
    }
    let active = true
    setLoading(true)
    scanHistoryService
      .listScans({ limit: 1 })
      .then((res) => {
        if (!active) return
        const latest = res.scans[0]
        setScanResult(latest ? hydrateScanRecord(latest) : null)
      })
      .catch(() => {
        if (active) setScanResult(null)
      })
      .finally(() => {
        if (active) setLoading(false)
      })
    return () => {
      active = false
    }
  }, [state?.scanResult, user?.id])

  return (
    <div>
      <PageHeader
        eyebrow="Investigation Topology"
        title="Threat Relationship Graph"
        description="Explore infrastructure, DNS resolution, BGP routing, TLS, and VirusTotal relationships from your saved scans."
        action={
          scanResult ? (
            <Link to="/analysis" state={{ scanResult }} className="btn-secondary">
              <ArrowLeft size={16} /> Back to Analysis
            </Link>
          ) : (
            <Link to="/scanner" className="btn-primary">
              <ScanSearch size={16} /> Scan New Target
            </Link>
          )
        }
      />

      {loading ? (
        <div className="card flex min-h-[320px] items-center justify-center gap-2 text-sm text-muted">
          <Loader2 size={18} className="animate-spin text-primary" />
          Loading latest threat graph for your account…
        </div>
      ) : (
        <div className="space-y-6">
          <ThreatTopologyGraph scanResult={scanResult} heightClass="min-h-[640px]" />
        </div>
      )}
    </div>
  )
}
