import { AnimatePresence, motion } from 'framer-motion'
import type { ReactNode } from 'react'
import { BrowserRouter, Navigate, Route, Routes, useLocation } from 'react-router-dom'
import { ProtectedRoute } from './components/auth/ProtectedRoute'
import { AppLayout } from './layouts/AppLayout'
import { PublicLayout } from './layouts/PublicLayout'
import { AIAnalysisPage } from './pages/AIAnalysisPage'
import { AnalysisPage } from './pages/AnalysisPage'
import { DashboardPage } from './pages/DashboardPage'
import { HistoryPage } from './pages/HistoryPage'
import { IntelligencePage } from './pages/IntelligencePage'
import { LandingPage } from './pages/LandingPage'
import { LoginPage, RegisterPage } from './pages/AuthPages'
import { ReportsPage } from './pages/ReportsPage'
import { ScannerPage } from './pages/ScannerPage'
import { ScanProgressPage } from './pages/ScanProgressPage'
import { SettingsPage } from './pages/UtilityPages'
import { ThreatGraphPage } from './pages/ThreatGraphPage'

function Page({ children }: { children: ReactNode }) { return <motion.div initial={{ opacity: 0, y: 5 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -5 }} transition={{ duration: .18 }}>{children}</motion.div> }
function AnimatedRoutes() { const location = useLocation(); return <AnimatePresence mode="wait"><Routes location={location} key={location.pathname}><Route element={<PublicLayout />}><Route path="/" element={<LandingPage />} /></Route><Route element={<ProtectedRoute><AppLayout /></ProtectedRoute>}><Route path="/scanner" element={<Page><ScannerPage /></Page>} /><Route path="/scan-progress" element={<Page><ScanProgressPage /></Page>} /><Route path="/analysis" element={<Page><AnalysisPage /></Page>} /><Route path="/dashboard" element={<Page><DashboardPage /></Page>} /><Route path="/history" element={<Page><HistoryPage /></Page>} /><Route path="/intelligence" element={<Page><IntelligencePage /></Page>} /><Route path="/ai-analysis" element={<Page><AIAnalysisPage /></Page>} /><Route path="/threat-graph" element={<Page><ThreatGraphPage /></Page>} /><Route path="/reports" element={<Page><ReportsPage /></Page>} /><Route path="/settings" element={<Page><SettingsPage /></Page>} /></Route><Route path="/login" element={<LoginPage />} /><Route path="/register" element={<RegisterPage />} /><Route path="*" element={<Navigate to="/" replace />} /></Routes></AnimatePresence> }
export default function App() { return <BrowserRouter><AnimatedRoutes /></BrowserRouter> }
