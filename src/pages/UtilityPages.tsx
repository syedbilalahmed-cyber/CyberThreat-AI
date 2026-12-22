import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  ClipboardCheck,
  Cloud,
  Copy,
  Download,
  KeyRound,
  Loader2,
  LockKeyhole,
  Monitor,
  SlidersHorizontal,
  Trash2,
  UserRound,
} from 'lucide-react'
import { useEffect, useState, type FormEvent, type ReactNode } from 'react'
import { useNavigate } from 'react-router-dom'
import { PageHeader } from '../components/common/UI'
import { useAuth } from '../hooks/useAuth'
import { useTheme } from '../hooks/useTheme'
import { authService } from '../services/authService'
import { scanHistoryService } from '../services/scanHistoryService'
import { threatIntelService } from '../services/threatIntelService'
import type { ApiKeyItem } from '../types'

function SettingsCard({
  title,
  icon: Icon,
  children,
}: {
  title: string
  icon: typeof UserRound
  children: ReactNode
}) {
  return (
    <section className="card p-5">
      <div className="flex items-center gap-2">
        <Icon size={19} className="text-primary" />
        <h2 className="font-bold">{title}</h2>
      </div>
      <div className="mt-4 space-y-3">{children}</div>
    </section>
  )
}

export function SettingsPage() {
  const { mode, setMode } = useTheme()
  const { user, updateProfile, deleteAccount } = useAuth()
  const navigate = useNavigate()

  const [fullName, setFullName] = useState(user?.full_name || '')
  const [organization, setOrganization] = useState(user?.organization || '')
  const [profileSaving, setProfileSaving] = useState(false)
  const [profileMsg, setProfileMsg] = useState<{ type: 'ok' | 'err'; text: string } | null>(null)

  const [currentPassword, setCurrentPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [pwSaving, setPwSaving] = useState(false)
  const [pwMsg, setPwMsg] = useState<{ type: 'ok' | 'err'; text: string } | null>(null)

  const [vtStatus, setVtStatus] = useState<string>('Checking…')
  const [vtConnected, setVtConnected] = useState<boolean | null>(null)
  const [privacyMsg, setPrivacyMsg] = useState<{ type: 'ok' | 'err'; text: string } | null>(null)
  const [busyAction, setBusyAction] = useState<string | null>(null)

  const [apiKeys, setApiKeys] = useState<ApiKeyItem[]>([])
  const [newKeyName, setNewKeyName] = useState('')
  const [creatingKey, setCreatingKey] = useState(false)
  const [createdKeySecret, setCreatedKeySecret] = useState<string | null>(null)
  const [keyCopied, setKeyCopied] = useState(false)
  const [apiKeyMsg, setApiKeyMsg] = useState<{ type: 'ok' | 'err'; text: string } | null>(null)
  const [revokingId, setRevokingId] = useState<string | null>(null)

  useEffect(() => {
    let active = true
    authService
      .listApiKeys()
      .then((items) => {
        if (active) setApiKeys(items)
      })
      .catch(() => {
        if (active) setApiKeys([])
      })
    return () => {
      active = false
    }
  }, [user?.id])

  const handleCreateApiKey = async (e: FormEvent) => {
    e.preventDefault()
    setApiKeyMsg(null)
    setCreatedKeySecret(null)
    const clean = newKeyName.trim()
    if (clean.length < 2) {
      setApiKeyMsg({ type: 'err', text: 'Enter a key name (at least 2 characters).' })
      return
    }
    setCreatingKey(true)
    try {
      const created = await authService.createApiKey(clean)
      setCreatedKeySecret(created.api_key)
      setNewKeyName('')
      setKeyCopied(false)
      setApiKeys((prev) => [
        {
          id: created.id,
          name: created.name,
          key_prefix: created.key_prefix,
          is_active: created.is_active,
          created_at: created.created_at,
          last_used_at: created.last_used_at,
        },
        ...prev,
      ])
      setApiKeyMsg({ type: 'ok', text: 'API key generated. Copy it now — it will not be shown again.' })
    } catch (err) {
      setApiKeyMsg({
        type: 'err',
        text: err instanceof Error ? err.message : 'Unable to generate API key.',
      })
    } finally {
      setCreatingKey(false)
    }
  }

  const handleCopyApiKey = async () => {
    if (!createdKeySecret) return
    try {
      await navigator.clipboard.writeText(createdKeySecret)
      setKeyCopied(true)
      window.setTimeout(() => setKeyCopied(false), 2000)
    } catch {
      // Ignore clipboard failures
    }
  }

  const handleRevokeApiKey = async (keyId: string) => {
    setApiKeyMsg(null)
    setRevokingId(keyId)
    try {
      await authService.revokeApiKey(keyId)
      setApiKeys((prev) => prev.filter((k) => k.id !== keyId))
      setApiKeyMsg({ type: 'ok', text: 'API key revoked.' })
    } catch (err) {
      setApiKeyMsg({
        type: 'err',
        text: err instanceof Error ? err.message : 'Unable to revoke API key.',
      })
    } finally {
      setRevokingId(null)
    }
  }

  useEffect(() => {
    setFullName(user?.full_name || '')
    setOrganization(user?.organization || '')
  }, [user?.full_name, user?.organization])

  useEffect(() => {
    let active = true
    threatIntelService
      .checkVirusTotalStatus()
      .then((res) => {
        if (!active) return
        setVtConnected(res.connected)
        setVtStatus(res.connected ? 'Connected (Live API v3)' : res.message)
      })
      .catch(() => {
        if (!active) return
        setVtConnected(false)
        setVtStatus('Unable to check status')
      })
    return () => {
      active = false
    }
  }, [])

  const handleSaveProfile = async (e: FormEvent) => {
    e.preventDefault()
    setProfileMsg(null)
    setProfileSaving(true)
    try {
      await updateProfile({ full_name: fullName, organization })
      setProfileMsg({ type: 'ok', text: 'Profile updated successfully.' })
    } catch (err) {
      setProfileMsg({
        type: 'err',
        text: err instanceof Error ? err.message : 'Unable to update profile.',
      })
    } finally {
      setProfileSaving(false)
    }
  }

  const handleChangePassword = async (e: FormEvent) => {
    e.preventDefault()
    setPwMsg(null)
    setPwSaving(true)
    try {
      const res = await authService.changePassword({
        current_password: currentPassword,
        new_password: newPassword,
        confirm_password: confirmPassword,
      })
      setCurrentPassword('')
      setNewPassword('')
      setConfirmPassword('')
      setPwMsg({ type: 'ok', text: res.message })
    } catch (err) {
      setPwMsg({
        type: 'err',
        text: err instanceof Error ? err.message : 'Unable to change password.',
      })
    } finally {
      setPwSaving(false)
    }
  }

  const handleExport = async () => {
    setPrivacyMsg(null)
    setBusyAction('export')
    try {
      await scanHistoryService.exportAccountData()
      setPrivacyMsg({ type: 'ok', text: 'Your account scan data was exported.' })
    } catch (err) {
      setPrivacyMsg({
        type: 'err',
        text: err instanceof Error ? err.message : 'Export failed.',
      })
    } finally {
      setBusyAction(null)
    }
  }

  const handleClearHistory = async () => {
    if (!window.confirm('Delete all saved scans and reports from your account? This cannot be undone.')) {
      return
    }
    setPrivacyMsg(null)
    setBusyAction('clear')
    try {
      const res = await scanHistoryService.clearAllScans()
      setPrivacyMsg({ type: 'ok', text: res.message })
    } catch (err) {
      setPrivacyMsg({
        type: 'err',
        text: err instanceof Error ? err.message : 'Failed to clear history.',
      })
    } finally {
      setBusyAction(null)
    }
  }

  const handleDeleteAccount = async () => {
    if (
      !window.confirm(
        'Permanently delete your account and all saved scans? This action cannot be undone.',
      )
    ) {
      return
    }
    setBusyAction('delete')
    try {
      await deleteAccount()
      navigate('/login', { replace: true })
    } catch (err) {
      setPrivacyMsg({
        type: 'err',
        text: err instanceof Error ? err.message : 'Failed to delete account.',
      })
      setBusyAction(null)
    }
  }

  return (
    <div>
      <PageHeader
        title="Settings"
        description="Manage your private CyberThreat AI account, security, appearance, and saved data."
      />
      <div className="grid gap-5 xl:grid-cols-2">
        <SettingsCard title="Profile" icon={UserRound}>
          <form onSubmit={handleSaveProfile} className="space-y-3">
            <div>
              <label className="text-xs font-semibold text-muted" htmlFor="settings-email">
                Email Address
              </label>
              <input
                id="settings-email"
                className="input mt-1 opacity-75"
                value={user?.email || ''}
                disabled
              />
            </div>
            <div>
              <label className="text-xs font-semibold text-muted" htmlFor="settings-name">
                Full Name
              </label>
              <input
                id="settings-name"
                className="input mt-1"
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                required
              />
            </div>
            <div>
              <label className="text-xs font-semibold text-muted" htmlFor="settings-org">
                Organization / Workspace
              </label>
              <input
                id="settings-org"
                className="input mt-1"
                value={organization}
                onChange={(e) => setOrganization(e.target.value)}
              />
            </div>
            {profileMsg && (
              <p className={`flex items-center gap-1.5 text-xs font-medium ${profileMsg.type === 'ok' ? 'text-success' : 'text-danger'}`}>
                {profileMsg.type === 'ok' ? <CheckCircle2 size={14} /> : <AlertCircle size={14} />}
                {profileMsg.text}
              </p>
            )}
            <button type="submit" disabled={profileSaving} className="btn-primary text-xs">
              {profileSaving ? <><Loader2 size={14} className="animate-spin" /> Saving…</> : 'Save Profile'}
            </button>
          </form>
        </SettingsCard>

        <SettingsCard title="Security" icon={LockKeyhole}>
          <form onSubmit={handleChangePassword} className="space-y-3">
            <div>
              <label className="text-xs font-semibold text-muted" htmlFor="pw-current">
                Current Password
              </label>
              <input
                id="pw-current"
                type="password"
                autoComplete="current-password"
                className="input mt-1"
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                required
              />
            </div>
            <div>
              <label className="text-xs font-semibold text-muted" htmlFor="pw-new">
                New Password
              </label>
              <input
                id="pw-new"
                type="password"
                autoComplete="new-password"
                className="input mt-1"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                placeholder="8+ chars, upper, lower, number, special"
                required
              />
            </div>
            <div>
              <label className="text-xs font-semibold text-muted" htmlFor="pw-confirm">
                Confirm New Password
              </label>
              <input
                id="pw-confirm"
                type="password"
                autoComplete="new-password"
                className="input mt-1"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                required
              />
            </div>
            {pwMsg && (
              <p className={`flex items-center gap-1.5 text-xs font-medium ${pwMsg.type === 'ok' ? 'text-success' : 'text-danger'}`}>
                {pwMsg.type === 'ok' ? <CheckCircle2 size={14} /> : <AlertCircle size={14} />}
                {pwMsg.text}
              </p>
            )}
            <button type="submit" disabled={pwSaving} className="btn-primary text-xs">
              {pwSaving ? <><Loader2 size={14} className="animate-spin" /> Updating…</> : 'Change Password'}
            </button>
          </form>
        </SettingsCard>

        <SettingsCard title="Appearance" icon={Monitor}>
          <p className="text-xs text-muted">Choose your preferred interface theme.</p>
          <div className="flex flex-wrap gap-2">
            {(['light', 'dark', 'system'] as const).map((m) => (
              <button
                type="button"
                onClick={() => setMode(m)}
                className={`rounded-lg border px-3.5 py-2 text-sm font-bold transition ${
                  mode === m ? 'border-primary bg-primarySoft text-primary' : 'hover:bg-surfaceAlt'
                }`}
                key={m}
              >
                {m[0].toUpperCase() + m.slice(1)}
              </button>
            ))}
          </div>
        </SettingsCard>

        <SettingsCard title="Connected Engines" icon={SlidersHorizontal}>
          <div className="flex items-center justify-between border-b pb-3 text-sm">
            <div>
              <p className="font-semibold">URL Phishing ML Model</p>
              <p className="text-xs text-muted">GradientBoostingClassifier (30 UCI features)</p>
            </div>
            <span className="rounded-full bg-success/10 px-2.5 py-0.5 text-xs font-bold text-success">
              Active
            </span>
          </div>
          <div className="flex items-center justify-between border-b pb-3 text-sm">
            <div>
              <p className="font-semibold">VirusTotal v3 API</p>
              <p className="text-xs text-muted">{vtStatus}</p>
            </div>
            <span
              className={`rounded-full px-2.5 py-0.5 text-xs font-bold ${
                vtConnected === true
                  ? 'bg-success/10 text-success'
                  : vtConnected === false
                    ? 'bg-warning/10 text-warning'
                    : 'bg-surfaceAlt text-muted'
              }`}
            >
              {vtConnected === true ? 'Connected' : vtConnected === false ? 'Offline' : 'Checking'}
            </span>
          </div>
          <div className="flex items-center justify-between text-sm">
            <div>
              <p className="font-semibold">MongoDB Account Isolation</p>
              <p className="text-xs text-muted">All scans and reports are private to your account</p>
            </div>
            <span className="rounded-full bg-primarySoft px-2.5 py-0.5 text-xs font-bold text-primary">
              Isolated
            </span>
          </div>
        </SettingsCard>

        <SettingsCard title="Privacy & Data" icon={Cloud}>
          <button
            type="button"
            onClick={handleExport}
            disabled={busyAction !== null}
            className="flex w-full items-center justify-between rounded-lg border px-3.5 py-2.5 text-sm font-semibold hover:bg-surfaceAlt disabled:opacity-60"
          >
            <span>Export My Scan Data (JSON)</span>
            {busyAction === 'export' ? <Loader2 size={16} className="animate-spin" /> : <Download size={16} />}
          </button>
          <button
            type="button"
            onClick={handleClearHistory}
            disabled={busyAction !== null}
            className="flex w-full items-center justify-between rounded-lg border border-danger/30 px-3.5 py-2.5 text-sm font-semibold text-danger hover:bg-danger/10 disabled:opacity-60"
          >
            <span>Clear My Scan History</span>
            {busyAction === 'clear' ? <Loader2 size={16} className="animate-spin" /> : <Trash2 size={16} />}
          </button>
          {privacyMsg && (
            <p className={`flex items-center gap-1.5 text-xs font-medium ${privacyMsg.type === 'ok' ? 'text-success' : 'text-danger'}`}>
              {privacyMsg.type === 'ok' ? <CheckCircle2 size={14} /> : <AlertCircle size={14} />}
              {privacyMsg.text}
            </p>
          )}
        </SettingsCard>

        <SettingsCard title="Account" icon={AlertTriangle}>
          <div className="text-sm">
            <p className="font-semibold">Role: <span className="capitalize">{user?.role || 'analyst'}</span></p>
            <p className="mt-1 text-xs text-muted">
              Deleting your account permanently removes your profile and every scan belonging to it.
            </p>
          </div>
          <button
            type="button"
            onClick={handleDeleteAccount}
            disabled={busyAction !== null}
            className="flex w-full items-center justify-between rounded-lg border border-danger/40 bg-danger/5 px-3.5 py-2.5 text-sm font-semibold text-danger hover:bg-danger/10 disabled:opacity-60"
          >
            <span>Delete My Account</span>
            {busyAction === 'delete' ? <Loader2 size={16} className="animate-spin" /> : <Trash2 size={16} />}
          </button>
        </SettingsCard>

        <section className="card p-5 xl:col-span-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <KeyRound size={19} className="text-primary" />
              <h2 className="font-bold">Backend API Keys</h2>
            </div>
            <a
              href="/docs"
              target="_blank"
              rel="noopener noreferrer"
              className="text-xs font-semibold text-primary hover:underline"
            >
              Open Swagger Docs (/docs)
            </a>
          </div>
          <p className="mt-1.5 text-xs text-muted">
            Generate personal <code className="font-mono text-text">ctai_…</code> keys to access the CyberThreat AI backend API from scripts, curl, or Postman. All requests made with your key stay isolated to your account.
          </p>

          <form onSubmit={handleCreateApiKey} className="mt-4 flex flex-col gap-2 sm:flex-row">
            <input
              aria-label="API key name"
              className="input flex-1 text-sm"
              value={newKeyName}
              onChange={(e) => setNewKeyName(e.target.value)}
              placeholder="Key name (e.g., My Python Script, CI Scanner)"
              maxLength={60}
            />
            <button type="submit" disabled={creatingKey} className="btn-primary shrink-0 text-xs">
              {creatingKey ? <><Loader2 size={14} className="animate-spin" /> Generating…</> : 'Generate API Key'}
            </button>
          </form>

          {apiKeyMsg && (
            <p className={`mt-3 flex items-center gap-1.5 text-xs font-medium ${apiKeyMsg.type === 'ok' ? 'text-success' : 'text-danger'}`}>
              {apiKeyMsg.type === 'ok' ? <CheckCircle2 size={14} /> : <AlertCircle size={14} />}
              {apiKeyMsg.text}
            </p>
          )}

          {createdKeySecret && (
            <div className="mt-3 rounded-xl border border-primary/30 bg-primarySoft/50 p-3.5 text-xs">
              <p className="font-bold text-text">Copy your new API key now (shown only once):</p>
              <div className="mt-2 flex flex-col gap-2 sm:flex-row sm:items-center">
                <code className="flex-1 break-all rounded-lg border bg-surface px-3 py-2 font-mono text-[12px] text-text">
                  {createdKeySecret}
                </code>
                <button type="button" onClick={handleCopyApiKey} className="btn-primary shrink-0 text-xs">
                  {keyCopied ? <><ClipboardCheck size={14} /> Copied!</> : <><Copy size={14} /> Copy Key</>}
                </button>
              </div>
            </div>
          )}

          <div className="mt-5 overflow-x-auto rounded-lg border">
            <table className="w-full min-w-[520px] text-left text-xs">
              <thead className="border-b bg-surfaceAlt uppercase tracking-wide text-muted">
                <tr>
                  <th className="px-3.5 py-2.5">Name</th>
                  <th className="px-3.5 py-2.5">Key Prefix</th>
                  <th className="px-3.5 py-2.5">Created</th>
                  <th className="px-3.5 py-2.5">Last Used</th>
                  <th className="px-3.5 py-2.5 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y">
                {apiKeys.length > 0 ? (
                  apiKeys.map((item) => (
                    <tr key={item.id}>
                      <td className="px-3.5 py-2.5 font-semibold text-text">{item.name}</td>
                      <td className="px-3.5 py-2.5 font-mono text-muted">{item.key_prefix}</td>
                      <td className="px-3.5 py-2.5 text-muted">
                        {item.created_at ? new Date(item.created_at).toLocaleDateString() : '—'}
                      </td>
                      <td className="px-3.5 py-2.5 text-muted">
                        {item.last_used_at ? new Date(item.last_used_at).toLocaleString() : 'Never'}
                      </td>
                      <td className="px-3.5 py-2.5 text-right">
                        <button
                          type="button"
                          onClick={() => handleRevokeApiKey(item.id)}
                          disabled={revokingId === item.id}
                          className="rounded-md border border-danger/30 px-2.5 py-1 text-[11px] font-semibold text-danger hover:bg-danger/10 disabled:opacity-50"
                        >
                          {revokingId === item.id ? 'Revoking…' : 'Revoke'}
                        </button>
                      </td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan={5} className="px-3.5 py-6 text-center text-muted">
                      No API keys yet. Generate one above to access the backend API.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          <div className="mt-4 rounded-lg border bg-surfaceAlt p-3.5 text-[11px]">
            <p className="font-bold text-text">Usage Example (curl)</p>
            <pre className="mt-1.5 overflow-x-auto font-mono text-muted">{`curl -X POST http://127.0.0.1:8000/api/v1/analyze/target \\
  -H "Content-Type: application/json" \\
  -H "X-API-Key: YOUR_API_KEY" \\
  -d '{"target": "https://google.com", "type": "URL"}'`}</pre>
          </div>
        </section>
      </div>
    </div>
  )
}
