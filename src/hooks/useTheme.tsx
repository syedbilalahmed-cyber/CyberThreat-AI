import { createContext, useContext, useEffect, useState, type ReactNode } from 'react'
export type ThemeMode = 'light' | 'dark' | 'system'
const ThemeContext = createContext<{ mode: ThemeMode; setMode: (mode: ThemeMode) => void }>({ mode: 'light', setMode: () => undefined })
export function ThemeProvider({ children }: { children: ReactNode }) { const [mode, setMode] = useState<ThemeMode>(() => (localStorage.getItem('cta-theme') as ThemeMode) || 'light'); useEffect(() => { const dark = mode === 'dark' || (mode === 'system' && matchMedia('(prefers-color-scheme: dark)').matches); document.documentElement.classList.toggle('dark', dark); localStorage.setItem('cta-theme', mode) }, [mode]); return <ThemeContext.Provider value={{ mode, setMode }}>{children}</ThemeContext.Provider> }
export const useTheme = () => useContext(ThemeContext)
