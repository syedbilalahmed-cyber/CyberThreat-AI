import { Activity, AlertCircle, ArrowUpRight, BrainCircuit, Loader2, ScanSearch, ShieldAlert } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { Area, AreaChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { Metric, PageHeader, VerdictBadge } from '../components/common/UI'
import { useAuth } from '../hooks/useAuth'
import { hydrateScanRecord, scanHistoryService } from '../services/scanHistoryService'
import type { DashboardStats, SavedScanRecord } from '../types'

const colors = ['#2563EB', '#D97706', '#DC2626', '#16A34A', '#64748B']

export function DashboardPage() {
  const { user } = useAuth()
  const navigate = useNavigate()
  const [stats, setStats] = useState<DashboardStats | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    let active = true
    setLoading(true)
    setError(null)
    scanHistoryService
      .getDashboard()
      .then((data) => {
        if (active) setStats(data)
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : 'Failed to load dashboard data.')
      })
      .finally(() => {
        if (active) setLoading(false)
      })
    return () => {
      active = false
    }
  }, [user?.id])

  const openScan = (record: SavedScanRecord) => {
    const scanResult = hydrateScanRecord(record)
    if (scanResult) {
      navigate('/analysis', { state: { target: record.target, type: record.type, scanResult } })
    }
  }

  if (loading) {
    return (
      <div className="flex min-h-[360px] flex-col items-center justify-center gap-3 text-muted" role="status">
        <Loader2 className="h-7 w-7 animate-spin text-primary" />
        <p className="text-sm font-medium">Loading your live security workspace…</p>
      </div>
    )
  }

  if (error || !stats) {
    return (
      <div>
        <PageHeader
          title="Security overview"
          description="Real-time threat metrics scoped strictly to your account."
          action={<Link to="/scanner" className="btn-primary">New scan</Link>}
        />
        <div className="card p-8 text-center">
          <AlertCircle className="mx-auto text-danger" size={28} />
          <p className="mt-3 font-bold">Unable to load dashboard analytics</p>
          <p className="mt-1 text-sm text-muted">{error || 'Please try again shortly.'}</p>
        </div>
      </div>
    )
  }

  const cleanPct = stats.total_scans > 0 ? Math.round((stats.clean_count / stats.total_scans) * 1000) / 10 : 0
  const scoreTone =
    stats.security_score === null
      ? 'text-muted'
      : stats.security_score >= 85
        ? 'text-success'
        : stats.security_score >= 65
          ? 'text-warning'
          : 'text-danger'

  return (
    <div>
      <PageHeader
        title="Security overview"
        description={`Real-time threat intelligence metrics for ${user?.full_name || 'your account'}.`}
        action={<Link to="/scanner" className="btn-primary">New scan</Link>}
      />

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Metric
          label="Total Scans"
          value={stats.total_scans.toLocaleString()}
          hint={`${stats.scans_last_7_days} in last 7 days`}
        />
        <Metric
          label="Malicious"
          value={stats.malicious_count.toLocaleString()}
          tone="text-danger"
          hint={stats.high_risk_count > 0 ? `${stats.high_risk_count} high-risk total` : 'No malicious detections'}
        />
        <Metric
          label="Suspicious"
          value={stats.suspicious_count.toLocaleString()}
          tone="text-warning"
          hint={`${stats.scans_today} scanned today`}
        />
        <Metric
          label="Clean"
          value={stats.clean_count.toLocaleString()}
          tone="text-success"
          hint={stats.total_scans > 0 ? `${cleanPct}% of scanned indicators` : 'No scans yet'}
        />
      </div>

      <div className="mt-5 grid gap-5 xl:grid-cols-[1.4fr_.6fr]">
        <section className="card p-5">
          <div className="flex items-start justify-between">
            <div>
              <h2 className="font-bold">Threat Activity</h2>
              <p className="mt-1 text-sm text-muted">Your scan volume and threat signals over the last 7 days</p>
            </div>
            <Activity size={20} className="text-primary" />
          </div>
          <div className="mt-5 h-72">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={stats.activity_data}>
                <defs>
                  <linearGradient id="scans" x1="0" x2="0" y1="0" y2="1">
                    <stop offset="0%" stopColor="#2563EB" stopOpacity={0.25} />
                    <stop offset="100%" stopColor="#2563EB" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid vertical={false} stroke="var(--border)" />
                <XAxis dataKey="name" tickLine={false} axisLine={false} tick={{ fill: 'var(--muted)', fontSize: 12 }} />
                <YAxis allowDecimals={false} tickLine={false} axisLine={false} tick={{ fill: 'var(--muted)', fontSize: 12 }} />
                <Tooltip contentStyle={{ background: 'var(--surface)', border: '1px solid var(--border)', borderRadius: 10 }} />
                <Area dataKey="scans" name="Scans" stroke="#2563EB" fill="url(#scans)" strokeWidth={2} />
                <Area dataKey="threats" name="Threats" stroke="#DC2626" fill="transparent" strokeWidth={2} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </section>

        <section className="card p-5">
          <h2 className="font-bold">Security Score</h2>
          <p className="mt-1 text-sm text-muted">Calculated from your saved scans</p>
          <div className="mt-7 text-center">
            <p className={`text-6xl font-bold ${scoreTone}`}>
              {stats.security_score !== null ? stats.security_score : '—'}
            </p>
            <p className="mt-2 text-sm font-bold">{stats.security_status}</p>
            <p className="mt-2 text-xs text-muted">
              {stats.total_scans > 0
                ? `Based on ${stats.total_scans} real scan${stats.total_scans === 1 ? '' : 's'}`
                : 'Run your first scan to calculate score'}
            </p>
          </div>
          <div className="mt-7 border-t pt-4 text-sm">
            <div className="flex justify-between">
              <span className="text-muted">Malicious detections</span>
              <span className="font-bold text-danger">{stats.malicious_count}</span>
            </div>
            <div className="mt-3 flex justify-between">
              <span className="text-muted">High risk scans (≥70)</span>
              <span className="font-bold text-warning">{stats.high_risk_count}</span>
            </div>
          </div>
        </section>
      </div>

      <div className="mt-5 grid gap-5 xl:grid-cols-[.8fr_1.2fr]">
        <section className="card p-5">
          <h2 className="font-bold">Indicator Breakdown</h2>
          {stats.threat_types.length > 0 ? (
            <>
              <div className="mt-4 h-52">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie data={stats.threat_types} dataKey="value" innerRadius={52} outerRadius={76} paddingAngle={3}>
                      {stats.threat_types.map((e, i) => (
                        <Cell key={e.name} fill={colors[i % colors.length]} />
                      ))}
                    </Pie>
                    <Tooltip contentStyle={{ background: 'var(--surface)', border: '1px solid var(--border)', borderRadius: 10 }} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
              <div className="grid grid-cols-2 gap-2 text-xs">
                {stats.threat_types.map((item, i) => (
                  <span key={item.name} className="flex items-center gap-2">
                    <i className="h-2 w-2 rounded-full" style={{ background: colors[i % colors.length] }} />
                    {item.name} <b>{item.value}%</b>
                  </span>
                ))}
              </div>
            </>
          ) : (
            <div className="flex h-56 flex-col items-center justify-center text-center text-xs text-muted">
              <ScanSearch size={28} className="mb-2 opacity-60" />
              <p>No indicator breakdown yet.</p>
            </div>
          )}
        </section>

        <section className="card overflow-hidden">
          <div className="flex items-center justify-between p-5">
            <div>
              <h2 className="font-bold">Recent Scans</h2>
              <p className="mt-1 text-sm text-muted">Latest investigations in your private workspace</p>
            </div>
            <Link to="/history" className="text-sm font-bold text-primary">View all</Link>
          </div>
          {stats.recent_scans.length > 0 ? (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[560px] text-sm">
                <thead className="border-y bg-surfaceAlt text-left text-xs uppercase text-muted">
                  <tr>
                    <th className="px-5 py-3">Target</th>
                    <th>Type</th>
                    <th>Verdict</th>
                    <th className="pr-5 text-right">Risk</th>
                  </tr>
                </thead>
                <tbody>
                  {stats.recent_scans.slice(0, 4).map((scan) => (
                    <tr
                      key={scan.id}
                      onClick={() => openScan(scan)}
                      className="cursor-pointer border-b transition hover:bg-surfaceAlt/60"
                    >
                      <td className="max-w-[240px] truncate px-5 py-3 font-semibold">{scan.target}</td>
                      <td>{scan.type}</td>
                      <td><VerdictBadge verdict={scan.verdict} /></td>
                      <td className="pr-5 text-right font-bold">{scan.risk_score}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="border-t p-10 text-center">
              <p className="text-sm font-semibold">No scans in your account yet</p>
              <p className="mt-1 text-xs text-muted">Every scan you run is saved privately to your account only.</p>
              <Link to="/scanner" className="btn-primary mt-4 inline-flex items-center gap-2 text-xs">
                <ScanSearch size={14} /> Start First Scan
              </Link>
            </div>
          )}
        </section>
      </div>

      <div className="mt-5 grid gap-5 lg:grid-cols-2">
        <section className="card p-5">
          <div className="flex items-center gap-2">
            <BrainCircuit className="text-primary" size={19} />
            <h2 className="font-bold">AI Security Insights</h2>
          </div>
          <div className="mt-5 rounded-lg bg-primarySoft p-4">
            <p className="text-sm font-bold">{stats.ai_insight.headline}</p>
            <p className="mt-2 text-sm text-muted">{stats.ai_insight.detail}</p>
            <Link className="mt-4 inline-flex items-center gap-1 text-sm font-bold text-primary" to="/ai-analysis">
              Open AI analyst <ArrowUpRight size={15} />
            </Link>
          </div>
        </section>

        <section className="card p-5">
          <div className="flex items-center gap-2">
            <ShieldAlert className="text-danger" size={19} />
            <h2 className="font-bold">Your Threat Alerts</h2>
          </div>
          {stats.alerts.length > 0 ? (
            <div className="mt-3 divide-y">
              {stats.alerts.slice(0, 4).map((a) => (
                <div className="flex items-center justify-between gap-3 py-3" key={a.id}>
                  <div className="min-w-0">
                    <p className="text-sm font-semibold">{a.title}</p>
                    <p className="truncate text-xs text-muted">{a.target} · {a.time}</p>
                  </div>
                  <span
                    className={`status-dot shrink-0 ${
                      a.severity === 'Critical' ? 'bg-danger' : 'bg-warning'
                    }`}
                  />
                </div>
              ))}
            </div>
          ) : (
            <p className="mt-5 text-sm text-muted">
              No active malicious or suspicious alerts for your account.
            </p>
          )}
        </section>
      </div>
    </div>
  )
}
