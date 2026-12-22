import { AlertTriangle, ArrowLeft, CheckCircle2, Circle, LoaderCircle, ScanSearch } from 'lucide-react'
import { motion } from 'framer-motion'
import { useEffect, useRef, useState } from 'react'
import { Link, useLocation, useNavigate } from 'react-router-dom'
import { scannerService } from '../services/scannerService'
import type { ScanResult, TargetType } from '../types'

const stagesByType: Record<TargetType, string[]> = {
  URL: ['Resolving Domain & IP Signals', 'Extracting 30 URL Features', 'Running GradientBoostingClassifier Inference', 'Generating Threat Intelligence Report'],
  Domain: ['Querying VirusTotal FIRST', 'Collecting RDAP & DNS Records', 'Probing Live TLS & HTTP Responses', 'Compiling Domain Threat Report'],
  IP: ['Querying VirusTotal FIRST', 'Resolving Public ASN & Geolocation', 'Checking Scope & Routing', 'Compiling IP Threat Report'],
  File: ['Calculating MD5, SHA-1 & SHA-256', 'Checking VirusTotal Hash Database', 'Uploading & Scanning File on VirusTotal (if new)', 'Compiling File Threat Report'],
  Hash: ['Validating Cryptographic Hash Format', 'Querying VirusTotal FIRST', 'Querying Threat Intelligence', 'Compiling Hash Threat Report'],
}

export function ScanProgressPage() {
  const navigate = useNavigate()
  const location = useLocation()
  const [stage, setStage] = useState(0)
  const [error, setError] = useState<string | null>(null)
  const [scanResult, setScanResult] = useState<ScanResult | null>(null)
  const state = location.state as { target?: string; type?: TargetType; file?: File } | null
  const target = state?.target || 'https://google.com'
  const type: TargetType = state?.type || 'URL'
  const file = state?.file
  const stages = stagesByType[type] || stagesByType.URL

  // Start real API request immediately on mount
  useEffect(() => {
    let isMounted = true
    const scanPromise = file
      ? scannerService.analyzeFile(file)
      : scannerService.analyze(target, type)

    scanPromise
      .then(res => {
        if (isMounted) {
          setScanResult(res)
        }
      })
      .catch(err => {
        if (isMounted) {
          setError(err.message || 'Failed to connect to threat detection backend.')
        }
      })

    return () => {
      isMounted = false
    }
  }, [target, type, file])

  // Progress through stages smoothly
  useEffect(() => {
    if (error) return

    if (stage < stages.length) {
      const id = setTimeout(() => setStage(s => s + 1), 500)
      return () => clearTimeout(id)
    }
  }, [stage, error])

  // Navigate to /analysis once stages complete and scanResult is available
  useEffect(() => {
    if (stage >= stages.length && scanResult) {
      const done = setTimeout(() => {
        navigate('/analysis', {
          state: { target, type, scanResult, error: null },
        })
      }, 300)
      return () => clearTimeout(done)
    }
  }, [stage, scanResult, navigate, target, type])

  const progress = Math.min((stage / stages.length) * 100, 100)


  if (error) {
    return (
      <div className="mx-auto max-w-2xl py-10">
        <div className="card overflow-hidden border-danger/30">
          <div className="border-b bg-danger/5 p-7 text-center">
            <span className="mx-auto flex h-14 w-14 items-center justify-center rounded-2xl bg-danger/10 text-danger">
              <AlertTriangle size={28} />
            </span>
            <h1 className="mt-4 text-xl font-bold text-danger">Threat Scan Failed</h1>
            <p className="mt-2 text-sm text-muted break-all">{target}</p>
          </div>
          <div className="p-7">
            <div className="rounded-lg bg-danger/10 p-4 text-sm text-danger">
              <p className="font-semibold">Backend Connection Error:</p>
              <p className="mt-1 text-xs">{error}</p>
            </div>
            <div className="mt-6 flex justify-center">
              <Link to="/scanner" className="btn-secondary inline-flex items-center gap-2">
                <ArrowLeft size={16} /> Return to Threat Scanner
              </Link>
            </div>
          </div>
        </div>
      </div>
    )
  }

  return (
    <div className="mx-auto max-w-2xl py-10">
      <div className="card overflow-hidden">
        <div className="border-b bg-surfaceAlt p-7 text-center">
          <motion.span
            animate={{ rotate: 360 }}
            transition={{ repeat: Infinity, duration: 3, ease: 'linear' }}
            className="mx-auto flex h-14 w-14 items-center justify-center rounded-2xl bg-primary text-white"
          >
            <ScanSearch size={27} />
          </motion.span>
          <h1 className="mt-5 text-2xl font-bold">Analyzing Threat...</h1>
          <p className="mt-2 text-sm text-muted break-all">
            {target} · {type === 'URL' ? 'Live ML Inference' : 'Live Threat Intelligence'}
          </p>
        </div>
        <div className="p-7">
          <div className="mb-7 h-2 overflow-hidden rounded-full bg-surfaceAlt">
            <motion.div
              className="h-full bg-primary"
              animate={{ width: `${progress}%` }}
              transition={{ duration: 0.4 }}
            />
          </div>
          <ol className="space-y-5">
            {stages.map((item, i) => (
              <li
                key={item}
                className={`flex items-center gap-3 text-sm font-semibold ${
                  i <= stage ? 'text-text' : 'text-muted'
                }`}
              >
                {i < stage ? (
                  <CheckCircle2 className="text-success" size={20} />
                ) : i === stage && stage < stages.length ? (
                  <LoaderCircle className="animate-spin text-primary" size={20} />
                ) : (
                  <Circle size={20} />
                )}
                <span>{item}</span>
                {i === stage && stage < stages.length && (
                  <span className="ml-auto text-xs font-medium text-primary">In progress</span>
                )}
              </li>
            ))}
          </ol>
          <p className="mt-8 rounded-lg bg-primarySoft p-3 text-center text-xs text-muted">
            Executing real threat analysis via FastAPI backend (<code className="text-primary font-mono">/api/v1/analyze/target</code>).
          </p>
        </div>
      </div>
    </div>
  )
}

