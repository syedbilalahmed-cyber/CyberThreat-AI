import { api } from './api'
import type { ScanResult } from '../types'

export interface ChatMessage {
  role: 'user' | 'assistant' | 'system'
  content: string
}

export interface ChatResponse {
  reply: string
  model_used?: string
  status: 'success' | 'unavailable' | 'error'
  error?: string | null
  scanned_at: string
}

export interface FileUploadAnalysisResponse {
  filename: string
  size_bytes: number
  mime_type: string
  md5: string
  sha1: string
  sha256: string
  target_analysis: Record<string, unknown>
  ai_explanation?: string | null
  ai_status: 'success' | 'unavailable' | 'error'
  scanned_at: string
}

export interface AIStatusResponse {
  available: boolean
  status: string
  models?: string[]
  selected_model?: string
  error?: string
}

export const chatService = {
  sendMessage: async (
    messages: ChatMessage[],
    scanContext?: ScanResult | Record<string, unknown> | null
  ): Promise<ChatResponse> => {
    return api.post<ChatResponse>('/api/v1/chat', {
      messages,
      scan_context: scanContext || null,
    })
  },

  uploadFile: async (
    file: File,
    prompt?: string
  ): Promise<FileUploadAnalysisResponse> => {
    const formData = new FormData()
    formData.append('file', file)
    if (prompt) {
      formData.append('prompt', prompt)
    }
    return api.upload<FileUploadAnalysisResponse>('/api/v1/chat/upload-file', formData)
  },

  getStatus: async (): Promise<AIStatusResponse> => {
    return api.get<AIStatusResponse>('/api/v1/chat/status')
  },
}
