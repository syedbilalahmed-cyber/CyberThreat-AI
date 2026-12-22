import { api } from './api'
import { mapApiResponseToScanResult, type TargetAnalysisApiResponse } from './scannerService'
import type { DashboardStats, SavedReportRecord, SavedScanRecord, ScanResult } from '../types'

const API_BASE_URL = (import.meta.env.VITE_API_URL as string) || ''

export function hydrateScanRecord(record: SavedScanRecord): ScanResult | null {
  if (!record.raw_result) return null
  return mapApiResponseToScanResult(record.raw_result as unknown as TargetAnalysisApiResponse)
}

export function hydrateReportRecord(report: SavedReportRecord): ScanResult | null {
  if (!report.raw_result) return null
  return mapApiResponseToScanResult(report.raw_result as unknown as TargetAnalysisApiResponse)
}

export const scanHistoryService = {
  getDashboard: () => api.get<DashboardStats>('/api/scans/dashboard'),

  listScans: (params?: { type?: string; q?: string; limit?: number }) => {
    const query = new URLSearchParams()
    if (params?.type && params.type !== 'All') query.set('type', params.type)
    if (params?.q && params.q.trim()) query.set('q', params.q.trim())
    if (params?.limit) query.set('limit', String(params.limit))
    const suffix = query.toString() ? `?${query.toString()}` : ''
    return api.get<{ scans: SavedScanRecord[]; total: number }>(`/api/scans${suffix}`)
  },

  getScan: (scanId: string) =>
    api.get<{ scan: SavedScanRecord }>(`/api/scans/${encodeURIComponent(scanId)}`),

  listReports: () =>
    api.get<{ reports: SavedReportRecord[]; total: number }>('/api/scans/reports'),

  deleteScan: async (scanId: string): Promise<{ success: boolean; message: string }> => {
    const response = await fetch(`${API_BASE_URL}/api/scans/${encodeURIComponent(scanId)}`, {
      method: 'DELETE',
      credentials: 'include',
    })
    if (!response.ok) {
      throw new Error(`Failed to delete scan (${response.status})`)
    }
    return response.json()
  },

  clearAllScans: async (): Promise<{ success: boolean; deleted_count: number; message: string }> => {
    const response = await fetch(`${API_BASE_URL}/api/scans`, {
      method: 'DELETE',
      credentials: 'include',
    })
    if (!response.ok) {
      throw new Error(`Failed to clear scan history (${response.status})`)
    }
    return response.json()
  },

  exportAccountData: async (): Promise<void> => {
    const response = await fetch(`${API_BASE_URL}/api/scans/export`, {
      credentials: 'include',
    })
    if (!response.ok) {
      throw new Error(`Failed to export account data (${response.status})`)
    }
    const blob = await response.blob()
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = `cyberthreat_ai_account_export_${new Date().toISOString().slice(0, 10)}.json`
    document.body.appendChild(link)
    link.click()
    link.remove()
    URL.revokeObjectURL(url)
  },
}

