import type {
  ApiKeyItem,
  AuthMessageResponse,
  AuthResponse,
  AuthStatusResponse,
  ChangePasswordPayload,
  CreateApiKeyResponse,
  LoginPayload,
  RegisterPayload,
  UpdateProfilePayload,
} from '../types'

const API_BASE_URL = (import.meta.env.VITE_API_URL as string) || ''

export class AuthApiError extends Error {
  status: number
  code?: string

  constructor(message: string, status: number, code?: string) {
    super(message)
    this.name = 'AuthApiError'
    this.status = status
    this.code = code
  }
}

async function authRequest<T>(endpoint: string, options?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE_URL}${endpoint}`, {
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
      ...(options?.headers || {}),
    },
    ...options,
  })

  if (!response.ok) {
    let message = `Authentication request failed (${response.status})`
    let code: string | undefined
    try {
      const err = await response.json()
      if (err?.error?.message) {
        message = err.error.message
        code = err.error.code
      }
      const validationErrors = err?.error?.details?.errors
      if (Array.isArray(validationErrors) && validationErrors.length > 0) {
        const firstMsg = validationErrors[0]?.msg
        if (typeof firstMsg === 'string') {
          message = firstMsg.replace(/^Value error,\s*/i, '')
        }
      } else if (!err?.error?.message && err?.detail) {
        message = typeof err.detail === 'string' ? err.detail : JSON.stringify(err.detail)
      }
    } catch {
      // Keep default message
    }
    throw new AuthApiError(message, response.status, code)
  }

  return response.json()
}

export const authService = {
  status: () => authRequest<AuthStatusResponse>('/api/auth/status'),
  register: (payload: RegisterPayload) =>
    authRequest<AuthResponse>('/api/auth/register', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  login: (payload: LoginPayload) =>
    authRequest<AuthResponse>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  me: () => authRequest<AuthResponse>('/api/auth/me'),
  logout: () =>
    authRequest<AuthMessageResponse>('/api/auth/logout', {
      method: 'POST',
    }),
  updateProfile: (payload: UpdateProfilePayload) =>
    authRequest<AuthResponse>('/api/auth/profile', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  changePassword: (payload: ChangePasswordPayload) =>
    authRequest<AuthMessageResponse>('/api/auth/change-password', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteAccount: () =>
    authRequest<AuthMessageResponse>('/api/auth/account', {
      method: 'DELETE',
    }),
  listApiKeys: () => authRequest<ApiKeyItem[]>('/api/auth/api-keys'),
  createApiKey: (name: string) =>
    authRequest<CreateApiKeyResponse>('/api/auth/api-keys', {
      method: 'POST',
      body: JSON.stringify({ name }),
    }),
  revokeApiKey: (keyId: string) =>
    authRequest<AuthMessageResponse>(`/api/auth/api-keys/${encodeURIComponent(keyId)}`, {
      method: 'DELETE',
    }),
}

