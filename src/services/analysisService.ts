import { api } from './api'
import type { ScanResult } from '../types'

export const analysisService = {
  getLatest: async (target: string, type: string = 'URL'): Promise<ScanResult> => {
    return api.post<ScanResult>('/api/v1/analyze/target', { target, type })
  },
}
