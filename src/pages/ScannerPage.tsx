import { ArrowRight, FileCode, Globe2, Hash, ScanSearch, Upload, Wifi } from 'lucide-react'
import { useRef, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { PageHeader } from '../components/common/UI'
import { SCAN_TYPES as scanTypes, type TargetType } from '../types'

const icons = { URL: Globe2, IP: Wifi, Domain: Globe2, File: Upload, Hash }

export function ScannerPage() {
  const navigate = useNavigate()
  const location = useLocation()
  const navState = location.state as { target?: string; type?: TargetType } | null
  const initialType: TargetType =
    navState?.type && scanTypes.includes(navState.type) ? navState.type : 'URL'
  const [type, setType] = useState<TargetType>(initialType)
  const [target, setTarget] = useState(navState?.target || '')
  const [selectedFile, setSelectedFile] = useState<File | null>(null)
  const [validationError, setValidationError] = useState<string | null>(null)
  const fileInputRef = useRef<HTMLInputElement>(null)

  const labels: Record<TargetType, string> = {
    URL: 'Paste a URL to investigate (e.g. https://google.com)',
    IP: 'Enter an IPv4 or IPv6 address (e.g. 8.8.8.8)',
    Domain: 'Enter a domain name (e.g. example.com)',
    File: 'Select a file for safe static hashing (MD5, SHA-1, SHA-256)',
    Hash: 'Paste a SHA-256, SHA-1 or MD5 hash digest',
  }

  const handleFileSelect = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files[0]) {
      const file = e.target.files[0]
      setSelectedFile(file)
      setTarget(file.name)
      setValidationError(null)
    }
  }

  const submit = () => {
    const cleanTarget = target.trim()
    if (!cleanTarget) {
      setValidationError(`Please enter a valid ${type.toLowerCase()} target to scan.`)
      return
    }
    setValidationError(null)
    navigate('/scan-progress', { state: { target: cleanTarget, type, file: selectedFile } })
  }

  return (
    <div>
      <PageHeader
        eyebrow="Threat scanner"
        title="Start a focused investigation"
        description="Select an indicator type and submit it for real-time intelligence collection."
      />
      <div className="mx-auto max-w-4xl">
        <div className="card overflow-hidden">
          <div className="grid grid-cols-5 border-b">
            {scanTypes.map(item => {
              const Icon = icons[item]
              return (
                <button
                  onClick={() => {
                    setType(item)
                    setValidationError(null)
                  }}
                  key={item}
                  className={`flex flex-col items-center gap-2 border-b-2 px-2 py-4 text-xs font-bold sm:flex-row sm:justify-center sm:text-sm ${
                    type === item
                      ? 'border-primary bg-primarySoft text-primary'
                      : 'border-transparent text-muted hover:bg-surfaceAlt'
                  }`}
                >
                  <Icon size={17} />
                  {item}
                </button>
              )
            })}
          </div>
          <div className="p-5 sm:p-8">
            <div className="mx-auto max-w-2xl">
              <span className="flex h-12 w-12 items-center justify-center rounded-xl bg-primarySoft text-primary">
                <ScanSearch size={24} />
              </span>
              <h2 className="mt-5 text-xl font-bold">
                Analyze {type === 'IP' ? 'an IP address' : `a ${type.toLowerCase()}`}
              </h2>
              <p className="mt-2 text-sm text-muted">{labels[type]}</p>
              <label className="mt-7 block text-sm font-bold" htmlFor="target">
                Target Indicator
              </label>

              {type === 'File' ? (
                <div>
                  <input
                    type="file"
                    ref={fileInputRef}
                    onChange={handleFileSelect}
                    className="hidden"
                    id="scanner-file-input"
                  />
                  <button
                    type="button"
                    onClick={() => fileInputRef.current?.click()}
                    className="mt-2 flex w-full flex-col items-center rounded-xl border border-dashed p-8 text-muted hover:bg-surfaceAlt transition-colors"
                  >
                    <Upload size={28} className="text-primary" />
                    <span className="mt-3 text-sm font-semibold text-text">
                      {selectedFile ? selectedFile.name : 'Click to select local file'}
                    </span>
                    <span className="mt-1 text-xs text-muted">
                      {selectedFile
                        ? `${(selectedFile.size / 1024).toFixed(1)} KB · Ready for static hash extraction`
                        : 'Safe static processing only — files are never executed.'}
                    </span>
                  </button>
                </div>
              ) : (
                <input
                  id="target"
                  className="input mt-2"
                  value={target}
                  onChange={e => {
                    setTarget(e.target.value)
                    setValidationError(null)
                  }}
                  onKeyDown={e => {
                    if (e.key === 'Enter') submit()
                  }}
                  placeholder={labels[type]}
                />
              )}

              {validationError && (
                <p className="mt-2 text-xs font-semibold text-danger">{validationError}</p>
              )}

              <button onClick={submit} className="btn-primary mt-6 w-full py-3">
                Analyze Target <ArrowRight size={17} />
              </button>
              <p className="mt-4 text-center text-xs text-muted">
                {type === 'URL'
                  ? 'URL targets are evaluated by the GradientBoostingClassifier ML model & real live intelligence.'
                  : `${type} targets query VirusTotal FIRST with automatic authoritative open-source fallback.`}
              </p>
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
