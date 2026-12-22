import { AnimatePresence, motion } from 'framer-motion'
import {
  AlertCircle,
  ArrowLeft,
  ArrowRight,
  Check,
  CheckCircle2,
  Eye,
  EyeOff,
  Loader2,
  Lock,
  Mail,
  ShieldCheck,
  UserRound,
} from 'lucide-react'
import { useEffect, useMemo, useState, type FormEvent } from 'react'
import { Link, Navigate, useLocation, useNavigate } from 'react-router-dom'
import { ThemeToggle } from '../components/common/ThemeToggle'
import { Brand } from '../components/navigation/Brand'
import { useAuth } from '../hooks/useAuth'
import { useTheme } from '../hooks/useTheme'
import { authService } from '../services/authService'

type AuthMode = 'login' | 'register'

interface LocationFrom {
  pathname: string
  search?: string
  hash?: string
  state?: unknown
}

const PASSWORD_RULES = [
  { id: 'length', label: 'At least 8 characters', test: (v: string) => v.length >= 8 },
  { id: 'upper', label: 'One uppercase letter', test: (v: string) => /[A-Z]/.test(v) },
  { id: 'lower', label: 'One lowercase letter', test: (v: string) => /[a-z]/.test(v) },
  { id: 'number', label: 'One number', test: (v: string) => /\d/.test(v) },
  { id: 'special', label: 'One special character', test: (v: string) => /[^A-Za-z0-9\s]/.test(v) },
]

function useIsDarkMode() {
  const { mode } = useTheme()
  const [prefersDark, setPrefersDark] = useState(() =>
    typeof window !== 'undefined' ? window.matchMedia('(prefers-color-scheme: dark)').matches : false,
  )

  useEffect(() => {
    const media = window.matchMedia('(prefers-color-scheme: dark)')
    const listener = (event: MediaQueryListEvent) => setPrefersDark(event.matches)
    media.addEventListener('change', listener)
    return () => media.removeEventListener('change', listener)
  }, [])

  return mode === 'dark' || (mode === 'system' && prefersDark)
}

function isValidEmail(email: string) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())
}

function AuthView({ initialMode }: { initialMode: AuthMode }) {
  const navigate = useNavigate()
  const location = useLocation()
  const { login, register, isAuthenticated, isLoading } = useAuth()
  const isDark = useIsDarkMode()

  const [mode, setMode] = useState<AuthMode>(initialMode)
  const [showForgotPassword, setShowForgotPassword] = useState(false)
  const [dbWarning, setDbWarning] = useState<string | null>(null)

  // Login form state
  const [loginEmail, setLoginEmail] = useState('')
  const [loginPassword, setLoginPassword] = useState('')
  const [rememberMe, setRememberMe] = useState(false)
  const [showLoginPassword, setShowLoginPassword] = useState(false)

  // Register form state
  const [fullName, setFullName] = useState('')
  const [regEmail, setRegEmail] = useState('')
  const [regPassword, setRegPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [showRegPassword, setShowRegPassword] = useState(false)
  const [showConfirmPassword, setShowConfirmPassword] = useState(false)

  // Feedback state
  const [submitting, setSubmitting] = useState(false)
  const [errorMessage, setErrorMessage] = useState<string | null>(null)
  const [successMessage, setSuccessMessage] = useState<string | null>(null)

  useEffect(() => {
    setMode(initialMode)
    setShowForgotPassword(false)
    setErrorMessage(null)
    setSuccessMessage(null)
  }, [initialMode])

  useEffect(() => {
    let active = true
    authService
      .status()
      .then((res) => {
        if (!active) return
        if (!res.configured || !res.connected) {
          setDbWarning(res.message)
        } else {
          setDbWarning(null)
        }
      })
      .catch(() => {
        // Do not block the UI if the status check cannot reach the backend yet
      })
    return () => {
      active = false
    }
  }, [])

  const passwordChecks = useMemo(
    () => PASSWORD_RULES.map((rule) => ({ ...rule, passed: rule.test(regPassword) })),
    [regPassword],
  )
  const passedCount = passwordChecks.filter((rule) => rule.passed).length
  const strengthLabel =
    passedCount <= 1 ? 'Weak' : passedCount <= 3 ? 'Fair' : passedCount === 4 ? 'Good' : 'Strong'
  const strengthColor =
    passedCount <= 1
      ? 'bg-danger'
      : passedCount <= 3
        ? 'bg-warning'
        : passedCount === 4
          ? 'bg-primary'
          : 'bg-success'

  const redirectState = (location.state as { from?: LocationFrom } | null)?.from
  const redirectPath = redirectState
    ? `${redirectState.pathname}${redirectState.search ?? ''}${redirectState.hash ?? ''}`
    : '/dashboard'

  if (!isLoading && isAuthenticated && !successMessage) {
    return <Navigate to={redirectPath} replace state={redirectState?.state} />
  }

  const switchMode = (nextMode: AuthMode) => {
    setErrorMessage(null)
    setSuccessMessage(null)
    setShowForgotPassword(false)
    if (nextMode !== mode) {
      navigate(nextMode === 'login' ? '/login' : '/register', {
        replace: true,
        state: location.state,
      })
    }
  }

  const handleLogin = async (event: FormEvent) => {
    event.preventDefault()
    setErrorMessage(null)
    setSuccessMessage(null)

    const cleanEmail = loginEmail.trim().toLowerCase()
    if (!cleanEmail) {
      setErrorMessage('Please enter your email address.')
      return
    }
    if (!isValidEmail(cleanEmail)) {
      setErrorMessage('Please enter a valid email address.')
      return
    }
    if (!loginPassword) {
      setErrorMessage('Please enter your password.')
      return
    }

    setSubmitting(true)
    try {
      const response = await login({
        email: cleanEmail,
        password: loginPassword,
        remember_me: rememberMe,
      })
      setSuccessMessage(response.message || 'Signed in successfully. Redirecting…')
      window.setTimeout(() => {
        navigate(redirectPath, { replace: true, state: redirectState?.state })
      }, 350)
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Unable to sign in. Please try again.')
    } finally {
      setSubmitting(false)
    }
  }

  const handleRegister = async (event: FormEvent) => {
    event.preventDefault()
    setErrorMessage(null)
    setSuccessMessage(null)

    const cleanName = fullName.trim()
    const cleanEmail = regEmail.trim().toLowerCase()

    if (cleanName.length < 2) {
      setErrorMessage('Full name must be at least 2 characters long.')
      return
    }
    if (!cleanEmail || !isValidEmail(cleanEmail)) {
      setErrorMessage('Please enter a valid email address.')
      return
    }
    const missingRules = passwordChecks.filter((rule) => !rule.passed)
    if (missingRules.length > 0) {
      setErrorMessage(
        `Password must include ${missingRules.map((rule) => rule.label.toLowerCase()).join(', ')}.`,
      )
      return
    }
    if (regPassword !== confirmPassword) {
      setErrorMessage('Password and confirm password do not match.')
      return
    }

    setSubmitting(true)
    try {
      const response = await register({
        full_name: cleanName,
        email: cleanEmail,
        password: regPassword,
        confirm_password: confirmPassword,
      })
      setSuccessMessage(response.message || 'Account created successfully. Redirecting…')
      window.setTimeout(() => {
        navigate(redirectPath, { replace: true, state: redirectState?.state })
      }, 400)
    } catch (err) {
      setErrorMessage(
        err instanceof Error ? err.message : 'Unable to create account. Please try again.',
      )
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="relative isolate flex min-h-screen flex-col overflow-hidden bg-bg text-text transition-colors">
      {/* Subtle themed backdrop matching the landing page */}
      <div className="pointer-events-none fixed inset-0 -z-10 overflow-hidden" aria-hidden="true">
        <img
          src={isDark ? '/hero-bg-dark.jpg' : '/hero-bg-light.jpg'}
          alt=""
          className={`h-full w-full object-cover object-right transition-opacity duration-500 ${
            isDark ? 'opacity-70' : 'opacity-90'
          }`}
        />
        <div
          className={`absolute inset-0 ${
            isDark
              ? 'bg-gradient-to-br from-slate-950/90 via-slate-950/75 to-slate-950/60'
              : 'bg-gradient-to-br from-slate-50/90 via-slate-50/75 to-blue-50/55'
          }`}
        />
      </div>

      {/* Top minimal navigation bar */}
      <header className="relative z-10 border-b border-border/70 bg-bg/75 backdrop-blur-md">
        <div className="mx-auto flex h-16 max-w-7xl items-center justify-between px-4 sm:px-6">
          <Brand />
          <div className="flex items-center gap-3">
            <ThemeToggle />
            <Link to="/" className="btn-secondary hidden py-2 text-xs sm:inline-flex">
              <ArrowLeft size={14} />
              Back to Home
            </Link>
          </div>
        </div>
      </header>

      {/* Main auth content */}
      <main className="relative z-10 flex flex-1 items-center justify-center px-4 py-10 sm:px-6 lg:py-12">
        <div className="grid w-full max-w-5xl items-stretch gap-8 lg:grid-cols-[1.02fr_0.98fr] lg:gap-10">
          {/* Calm enterprise brand overview (desktop) */}
          <motion.section
            initial={{ opacity: 0, y: 14 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.35 }}
            className="hidden flex-col justify-between rounded-2xl border border-border/80 bg-surface/65 p-8 shadow-sm backdrop-blur-md lg:flex"
          >
            <div>
              <span className="inline-flex items-center gap-2 rounded-full border border-primary/25 bg-primarySoft px-3 py-1 text-[11px] font-bold uppercase tracking-[0.14em] text-primary">
                <ShieldCheck size={14} />
                Enterprise Access Control
              </span>
              <h2 className="mt-6 text-3xl font-bold leading-tight tracking-tight">
                Secure workspace for threat investigation and phishing detection.
              </h2>
              <p className="mt-4 text-sm leading-6 text-muted">
                Sign in to access your CyberThreat AI scanner, real-time ML phishing analysis,
                intelligence feeds, threat graph topology, and downloadable security reports.
              </p>

              <ul className="mt-8 space-y-4 text-sm">
                {[
                  ['Protected MongoDB Accounts', 'Unique verified accounts with salted bcrypt password hashing.'],
                  ['HTTP-Only Session Security', 'Signed JWT sessions kept outside browser JavaScript storage.'],
                  ['Persistent Sign-In', 'Use Remember Me to stay signed in securely across sessions.'],
                ].map(([title, copy]) => (
                  <li key={title} className="flex items-start gap-3">
                    <span className="mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-primarySoft text-primary">
                      <Check size={14} />
                    </span>
                    <div>
                      <p className="font-semibold text-text">{title}</p>
                      <p className="mt-0.5 text-xs leading-5 text-muted">{copy}</p>
                    </div>
                  </li>
                ))}
              </ul>
            </div>

            <div className="mt-8 flex items-center justify-between border-t border-border/70 pt-5 text-xs text-muted">
              <span>CyberThreat AI · Threat Intelligence</span>
              <span className="inline-flex items-center gap-1.5 font-semibold text-text">
                <span className="status-dot bg-success" aria-hidden="true" />
                Protected Workspace
              </span>
            </div>
          </motion.section>

          {/* Auth card */}
          <motion.section
            initial={{ opacity: 0, y: 14 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.35, delay: 0.05 }}
            className="card mx-auto w-full max-w-md border-border/90 bg-surface/95 p-6 shadow-xl backdrop-blur-md sm:p-8 lg:max-w-none"
          >
            {/* Mode Switcher */}
            <div
              role="tablist"
              aria-label="Authentication mode"
              className="grid grid-cols-2 rounded-xl border border-border bg-surfaceAlt p-1"
            >
              {([
                ['login', 'Login'],
                ['register', 'Register'],
              ] as const).map(([value, label]) => {
                const active = mode === value && !showForgotPassword
                return (
                  <button
                    key={value}
                    type="button"
                    role="tab"
                    aria-selected={active}
                    onClick={() => switchMode(value)}
                    className={`rounded-lg px-4 py-2 text-sm font-semibold transition ${
                      active
                        ? 'bg-surface text-text shadow-sm'
                        : 'text-muted hover:text-text'
                    }`}
                  >
                    {label}
                  </button>
                )
              })}
            </div>

            {dbWarning && (
              <div
                role="status"
                className="mt-4 flex items-start gap-2.5 rounded-lg border border-warning/30 bg-warning/10 px-3.5 py-2.5 text-xs text-text"
              >
                <AlertCircle size={15} className="mt-0.5 shrink-0 text-warning" aria-hidden="true" />
                <p className="leading-5">
                  <span className="font-semibold">Database setup required:</span> {dbWarning}
                </p>
              </div>
            )}

            {errorMessage && (
              <div
                role="alert"
                className="mt-4 flex items-start gap-2.5 rounded-lg border border-danger/30 bg-danger/10 px-3.5 py-2.5 text-xs text-danger"
              >
                <AlertCircle size={15} className="mt-0.5 shrink-0" aria-hidden="true" />
                <p className="leading-5 font-medium">{errorMessage}</p>
              </div>
            )}

            {successMessage && (
              <div
                role="status"
                className="mt-4 flex items-start gap-2.5 rounded-lg border border-success/30 bg-success/10 px-3.5 py-2.5 text-xs text-success"
              >
                <CheckCircle2 size={15} className="mt-0.5 shrink-0" aria-hidden="true" />
                <p className="leading-5 font-medium">{successMessage}</p>
              </div>
            )}

            <AnimatePresence mode="wait">
              {showForgotPassword ? (
                <motion.div
                  key="forgot"
                  initial={{ opacity: 0, x: 10 }}
                  animate={{ opacity: 1, x: 0 }}
                  exit={{ opacity: 0, x: -10 }}
                  transition={{ duration: 0.2 }}
                  className="mt-6"
                >
                  <p className="eyebrow">Account Recovery</p>
                  <h1 className="mt-2 text-2xl font-bold tracking-tight">Forgot your password?</h1>
                  <p className="mt-3 text-sm leading-6 text-muted">
                    Self-service email password reset links require an outbound SMTP mail provider
                    to be configured. Please contact your CyberThreat AI workspace administrator to
                    reset access for your account.
                  </p>
                  <div className="mt-5 rounded-xl border border-border bg-surfaceAlt p-4 text-xs leading-5 text-muted">
                    Include the email address registered with your workspace so an administrator can
                    verify your identity securely.
                  </div>
                  <button
                    type="button"
                    onClick={() => setShowForgotPassword(false)}
                    className="btn-primary mt-6 w-full"
                  >
                    <ArrowLeft size={16} />
                    Back to Login
                  </button>
                </motion.div>
              ) : mode === 'login' ? (
                <motion.form
                  key="login"
                  initial={{ opacity: 0, x: -10 }}
                  animate={{ opacity: 1, x: 0 }}
                  exit={{ opacity: 0, x: 10 }}
                  transition={{ duration: 0.2 }}
                  onSubmit={handleLogin}
                  noValidate
                  className="mt-6"
                >
                  <p className="eyebrow">Welcome back</p>
                  <h1 className="mt-2 text-2xl font-bold tracking-tight">Sign in to your account</h1>
                  <p className="mt-1.5 text-sm text-muted">
                    Enter your credentials to access the threat intelligence workspace.
                  </p>

                  <div className="mt-6 space-y-4">
                    <div>
                      <label htmlFor="login-email" className="block text-xs font-semibold text-text">
                        Email Address
                      </label>
                      <div className="relative mt-1.5">
                        <Mail
                          size={16}
                          className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-muted"
                          aria-hidden="true"
                        />
                        <input
                          id="login-email"
                          type="email"
                          autoComplete="email"
                          required
                          value={loginEmail}
                          onChange={(e) => setLoginEmail(e.target.value)}
                          placeholder="you@company.com"
                          className="input pl-9"
                        />
                      </div>
                    </div>

                    <div>
                      <label htmlFor="login-password" className="block text-xs font-semibold text-text">
                        Password
                      </label>
                      <div className="relative mt-1.5">
                        <Lock
                          size={16}
                          className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-muted"
                          aria-hidden="true"
                        />
                        <input
                          id="login-password"
                          type={showLoginPassword ? 'text' : 'password'}
                          autoComplete="current-password"
                          required
                          value={loginPassword}
                          onChange={(e) => setLoginPassword(e.target.value)}
                          placeholder="Enter your password"
                          className="input pl-9 pr-10"
                        />
                        <button
                          type="button"
                          onClick={() => setShowLoginPassword((prev) => !prev)}
                          aria-label={showLoginPassword ? 'Hide password' : 'Show password'}
                          className="absolute right-2.5 top-1/2 -translate-y-1/2 rounded-md p-1 text-muted transition hover:text-text"
                        >
                          {showLoginPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                        </button>
                      </div>
                    </div>

                    <div className="flex items-center justify-between gap-2 pt-0.5 text-xs">
                      <label className="inline-flex cursor-pointer items-center gap-2 font-medium text-muted hover:text-text">
                        <input
                          type="checkbox"
                          checked={rememberMe}
                          onChange={(e) => setRememberMe(e.target.checked)}
                          className="h-4 w-4 rounded border-border accent-primary"
                        />
                        Remember me
                      </label>
                      <button
                        type="button"
                        onClick={() => {
                          setErrorMessage(null)
                          setSuccessMessage(null)
                          setShowForgotPassword(true)
                        }}
                        className="font-semibold text-primary hover:underline"
                      >
                        Forgot password?
                      </button>
                    </div>
                  </div>

                  <button
                    type="submit"
                    disabled={submitting}
                    className="btn-primary mt-6 w-full py-2.5 disabled:cursor-not-allowed disabled:opacity-70"
                  >
                    {submitting ? (
                      <>
                        <Loader2 size={16} className="animate-spin" />
                        Signing in…
                      </>
                    ) : (
                      <>
                        Login
                        <ArrowRight size={16} />
                      </>
                    )}
                  </button>

                  <p className="mt-6 text-center text-sm text-muted">
                    New to CyberThreat AI?{' '}
                    <button
                      type="button"
                      onClick={() => switchMode('register')}
                      className="font-semibold text-primary hover:underline"
                    >
                      Create a new account
                    </button>
                  </p>
                </motion.form>
              ) : (
                <motion.form
                  key="register"
                  initial={{ opacity: 0, x: 10 }}
                  animate={{ opacity: 1, x: 0 }}
                  exit={{ opacity: 0, x: -10 }}
                  transition={{ duration: 0.2 }}
                  onSubmit={handleRegister}
                  noValidate
                  className="mt-6"
                >
                  <p className="eyebrow">Get started</p>
                  <h1 className="mt-2 text-2xl font-bold tracking-tight">Create your account</h1>
                  <p className="mt-1.5 text-sm text-muted">
                    Register securely with MongoDB-backed authentication.
                  </p>

                  <div className="mt-5 space-y-3.5">
                    <div>
                      <label htmlFor="register-name" className="block text-xs font-semibold text-text">
                        Full Name
                      </label>
                      <div className="relative mt-1.5">
                        <UserRound
                          size={16}
                          className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-muted"
                          aria-hidden="true"
                        />
                        <input
                          id="register-name"
                          type="text"
                          autoComplete="name"
                          required
                          value={fullName}
                          onChange={(e) => setFullName(e.target.value)}
                          placeholder="Alex Morgan"
                          className="input pl-9"
                        />
                      </div>
                    </div>

                    <div>
                      <label htmlFor="register-email" className="block text-xs font-semibold text-text">
                        Email Address
                      </label>
                      <div className="relative mt-1.5">
                        <Mail
                          size={16}
                          className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-muted"
                          aria-hidden="true"
                        />
                        <input
                          id="register-email"
                          type="email"
                          autoComplete="email"
                          required
                          value={regEmail}
                          onChange={(e) => setRegEmail(e.target.value)}
                          placeholder="you@company.com"
                          className="input pl-9"
                        />
                      </div>
                    </div>

                    <div>
                      <label htmlFor="register-password" className="block text-xs font-semibold text-text">
                        Password
                      </label>
                      <div className="relative mt-1.5">
                        <Lock
                          size={16}
                          className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-muted"
                          aria-hidden="true"
                        />
                        <input
                          id="register-password"
                          type={showRegPassword ? 'text' : 'password'}
                          autoComplete="new-password"
                          required
                          value={regPassword}
                          onChange={(e) => setRegPassword(e.target.value)}
                          placeholder="Create a strong password"
                          className="input pl-9 pr-10"
                        />
                        <button
                          type="button"
                          onClick={() => setShowRegPassword((prev) => !prev)}
                          aria-label={showRegPassword ? 'Hide password' : 'Show password'}
                          className="absolute right-2.5 top-1/2 -translate-y-1/2 rounded-md p-1 text-muted transition hover:text-text"
                        >
                          {showRegPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                        </button>
                      </div>

                      {regPassword.length > 0 && (
                        <div className="mt-2.5 rounded-lg border border-border bg-surfaceAlt p-2.5">
                          <div className="flex items-center justify-between text-[11px]">
                            <span className="font-medium text-muted">Password strength</span>
                            <span className="font-bold text-text">{strengthLabel}</span>
                          </div>
                          <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-border">
                            <div
                              className={`h-full transition-all duration-300 ${strengthColor}`}
                              style={{ width: `${(passedCount / PASSWORD_RULES.length) * 100}%` }}
                            />
                          </div>
                          <ul className="mt-2 grid grid-cols-1 gap-1 text-[11px] sm:grid-cols-2">
                            {passwordChecks.map((rule) => (
                              <li
                                key={rule.id}
                                className={`flex items-center gap-1.5 ${
                                  rule.passed ? 'text-success' : 'text-muted'
                                }`}
                              >
                                <Check size={12} className="shrink-0" aria-hidden="true" />
                                <span>{rule.label}</span>
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}
                    </div>

                    <div>
                      <label htmlFor="register-confirm" className="block text-xs font-semibold text-text">
                        Confirm Password
                      </label>
                      <div className="relative mt-1.5">
                        <Lock
                          size={16}
                          className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-muted"
                          aria-hidden="true"
                        />
                        <input
                          id="register-confirm"
                          type={showConfirmPassword ? 'text' : 'password'}
                          autoComplete="new-password"
                          required
                          value={confirmPassword}
                          onChange={(e) => setConfirmPassword(e.target.value)}
                          placeholder="Re-enter your password"
                          className="input pl-9 pr-10"
                        />
                        <button
                          type="button"
                          onClick={() => setShowConfirmPassword((prev) => !prev)}
                          aria-label={showConfirmPassword ? 'Hide confirm password' : 'Show confirm password'}
                          className="absolute right-2.5 top-1/2 -translate-y-1/2 rounded-md p-1 text-muted transition hover:text-text"
                        >
                          {showConfirmPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                        </button>
                      </div>
                      {confirmPassword.length > 0 && regPassword !== confirmPassword && (
                        <p className="mt-1 text-[11px] font-medium text-danger">
                          Passwords do not match.
                        </p>
                      )}
                      {confirmPassword.length > 0 && regPassword === confirmPassword && (
                        <p className="mt-1 inline-flex items-center gap-1 text-[11px] font-medium text-success">
                          <Check size={12} aria-hidden="true" />
                          Passwords match.
                        </p>
                      )}
                    </div>
                  </div>

                  <button
                    type="submit"
                    disabled={submitting}
                    className="btn-primary mt-6 w-full py-2.5 disabled:cursor-not-allowed disabled:opacity-70"
                  >
                    {submitting ? (
                      <>
                        <Loader2 size={16} className="animate-spin" />
                        Creating account…
                      </>
                    ) : (
                      <>
                        Create Account
                        <ArrowRight size={16} />
                      </>
                    )}
                  </button>

                  <p className="mt-6 text-center text-sm text-muted">
                    Already have an account?{' '}
                    <button
                      type="button"
                      onClick={() => switchMode('login')}
                      className="font-semibold text-primary hover:underline"
                    >
                      Login
                    </button>
                  </p>
                </motion.form>
              )}
            </AnimatePresence>
          </motion.section>
        </div>
      </main>
    </div>
  )
}

export const LoginPage = () => <AuthView initialMode="login" />
export const RegisterPage = () => <AuthView initialMode="register" />
