/** Backend API HTTP client configured through environment variable or relative proxy. */
const API_BASE_URL = (import.meta.env.VITE_API_URL as string) || ''

export const api = {
  get: async <T>(endpoint: string): Promise<T> => {
    const response = await fetch(`${API_BASE_URL}${endpoint}`, {
      credentials: 'include',
    })
    if (!response.ok) {
      let message = `API request failed with status ${response.status}`
      try {
        const err = await response.json()
        if (err?.error?.message) {
          message = err.error.message
        } else if (err?.detail) {
          message = typeof err.detail === 'string' ? err.detail : JSON.stringify(err.detail)
        }
      } catch {
        // use default message
      }
      throw new Error(message)
    }
    return response.json()
  },
  post: async <T, B = unknown>(endpoint: string, body: B): Promise<T> => {
    const response = await fetch(`${API_BASE_URL}${endpoint}`, {
      method: 'POST',
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(body),
    })
    if (!response.ok) {
      let message = `API request failed with status ${response.status}`
      try {
        const err = await response.json()
        if (err?.error?.message) {
          message = err.error.message
        } else if (err?.detail) {
          message = typeof err.detail === 'string' ? err.detail : JSON.stringify(err.detail)
        }
      } catch {
        // use default message
      }
      throw new Error(message)
    }
    return response.json()
  },
  upload: async <T>(endpoint: string, formData: FormData): Promise<T> => {
    const response = await fetch(`${API_BASE_URL}${endpoint}`, {
      method: 'POST',
      credentials: 'include',
      body: formData,
    })
    if (!response.ok) {
      let message = `API upload failed with status ${response.status}`
      try {
        const err = await response.json()
        if (err?.error?.message) {
          message = err.error.message
        } else if (err?.detail) {
          message = typeof err.detail === 'string' ? err.detail : JSON.stringify(err.detail)
        }
      } catch {
        // use default message
      }
      throw new Error(message)
    }
    return response.json()
  },
}

