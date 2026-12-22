import { api } from './api'

export interface LiveProviderStatus {
  status: string
  connected: boolean
  message: string
}

export const threatIntelService = {
  checkVirusTotalStatus: () =>
    api.get<LiveProviderStatus>('/api/v1/analyze/virustotal/status'),
}
