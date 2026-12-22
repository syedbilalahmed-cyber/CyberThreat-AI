import { useEffect, useState } from 'react'
import { useLocation } from 'react-router-dom'
import { AIChatbot } from '../components/chat/AIChatbot'
import { PageHeader } from '../components/common/UI'
import { useAuth } from '../hooks/useAuth'
import { hydrateScanRecord, scanHistoryService } from '../services/scanHistoryService'
import type { ScanResult } from '../types'

export function AIAnalysisPage() {
  const { user } = useAuth()
  const location = useLocation()
  const state = location.state as { scanResult?: ScanResult } | null
  const [scanResult, setScanResult] = useState<ScanResult | null>(state?.scanResult || null)

  useEffect(() => {
    if (state?.scanResult) {
      setScanResult(state.scanResult)
      return
    }
    let active = true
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
    return () => {
      active = false
    }
  }, [state?.scanResult, user?.id])

  return (
    <div>
      <PageHeader
        eyebrow="Explanation Layer"
        title="AI Security Analyst"
        description="Interactive, evidence-grounded threat investigation grounded in your account's real scans."
      />
      <div className="mx-auto max-w-4xl">
        <AIChatbot scanResult={scanResult} />
      </div>
    </div>
  )
}
