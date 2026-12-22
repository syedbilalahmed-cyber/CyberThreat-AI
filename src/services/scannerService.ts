import { api } from './api'
import type {
  DNSData,
  DomainIntelligenceData,
  HTTPIntelligenceData,
  IPIntelligenceData,
  ScanResult,
  TargetType,
  ThreatIntelligence,
  TLSIntelligenceData,
  Verdict,
} from '../types'

export interface TargetAnalysisApiResponse {
  scan_id?: string | null
  target: string
  target_type: 'URL' | 'DOMAIN' | 'IP' | 'FILE' | 'HASH'
  scanned_at: string
  engine: string
  verdict: Verdict
  provider_attempted?: string | null
  provider_status?: string | null
  provider_used?: string | null
  fallback_reason?: string | null
  ml_prediction?: {
    prediction: 'legitimate' | 'phishing'
    prediction_value: number
    phishing_probability: number | null
    legitimate_probability: number | null
    model: string
    features_used: number
    features: number[]
  } | null
  virustotal?: Record<string, unknown> | null
  domain_intelligence?: DomainIntelligenceData | null
  dns?: DNSData | null
  ips?: string[]
  ip_intelligence?: IPIntelligenceData[]
  tls_intelligence?: TLSIntelligenceData | null
  http_intelligence?: HTTPIntelligenceData | null
  file_metadata?: Record<string, unknown> | null
  hash_intelligence?: Record<string, unknown> | null
}

export function mapApiResponseToScanResult(response: TargetAnalysisApiResponse): ScanResult {
  const ml = response.ml_prediction
  const isPhishing = ml ? ml.prediction === 'phishing' : response.verdict === 'Malicious'
  const phishProb = ml?.phishing_probability ?? (isPhishing ? 1.0 : 0.0)
  const legitProb = ml?.legitimate_probability ?? (isPhishing ? 0.0 : 1.0)
  const riskScore = ml
    ? Math.round(phishProb * 100)
    : response.verdict === 'Malicious'
    ? 95
    : response.verdict === 'Suspicious'
    ? 60
    : response.verdict === 'Clean'
    ? 5
    : 50
  const confidence = ml ? Math.round((isPhishing ? phishProb : legitProb) * 100) : 90
  const verdict = response.verdict

  const now = new Date(response.scanned_at || new Date())
  const scannedAt = `${now.toLocaleDateString('en-US', {
    month: 'short',
    day: '2-digit',
    year: 'numeric',
  })} · ${now.toLocaleTimeString('en-US', {
    hour: '2-digit',
    minute: '2-digit',
  })}`

  const domainIntel = response.domain_intelligence
  const dnsData = response.dns
  const resolvedIps = response.ips || []
  const ipIntel = response.ip_intelligence || []
  const tlsIntel = response.tls_intelligence
  const httpIntel = response.http_intelligence
  const vtData = response.virustotal

  const intelligenceItems: ThreatIntelligence[] = []
  const vtMalVotes = Number(vtData?.malicious_votes ?? 0)
  const vtSuspVotes = Number(vtData?.suspicious_votes ?? 0)
  const vtHarmlessVotes = Number(vtData?.harmless_votes ?? 0)
  const vtUndetectedVotes = Number(vtData?.undetected_votes ?? 0)
  const vtTotalVotes = Number(
    vtData?.total_votes ?? vtMalVotes + vtSuspVotes + vtHarmlessVotes + vtUndetectedVotes,
  )

  // 1. Primary Engine / Provider attribution
  if (ml) {
    intelligenceItems.push({
      source: `${ml.model} Classifier`,
      status: 'Live ML Model',
      score: riskScore,
      summary: `Evaluated ${ml.features_used} UCI features. Phishing probability: ${(phishProb * 100).toFixed(1)}%, Legitimate probability: ${(legitProb * 100).toFixed(1)}%.`,
    })
  }

  if (vtData && vtData.available) {
    intelligenceItems.push({
      source: 'VirusTotal Threat Intelligence',
      status: 'VirusTotal v3',
      score: vtMalVotes > 0 ? 90 : vtSuspVotes > 0 ? 60 : 10,
      summary: `Detections: ${vtMalVotes} malicious, ${vtSuspVotes} suspicious, ${vtHarmlessVotes} harmless out of ${vtTotalVotes} security vendors.`,
    })
  } else if (!ml) {
    intelligenceItems.push({
      source: response.provider_used || 'Open-Source Threat Intelligence',
      status: response.provider_status || 'Open-Source Fallback',
      score: verdict === 'Clean' ? 10 : 50,
      summary: response.fallback_reason || 'Collected authoritative open-source intelligence.',
    })
  }

  // 2. Domain & RDAP
  if (domainIntel && domainIntel.domain) {
    const registrarInfo = domainIntel.registrar || 'Not available'
    const ageInfo = domainIntel.domain_age_days !== null && domainIntel.domain_age_days !== undefined
      ? `${domainIntel.domain_age_days} days`
      : 'Not available'
    intelligenceItems.push({
      source: 'Authoritative RDAP Registry',
      status: 'Authoritative RDAP',
      score: verdict === 'Malicious' ? 80 : 15,
      summary: `Registrar: ${registrarInfo} · Domain Age: ${ageInfo} · Nameservers: ${domainIntel.nameservers.length}`,
    })
  }

  // 3. DNS
  if (dnsData) {
    const aCount = dnsData.A.length
    const aaaaCount = dnsData.AAAA.length
    const mxCount = dnsData.MX.length
    intelligenceItems.push({
      source: 'Public DNS Resolution',
      status: 'Public DNS',
      score: verdict === 'Malicious' ? 75 : 10,
      summary: `Resolved ${aCount} IPv4 (A), ${aaaaCount} IPv6 (AAAA), ${mxCount} MX, ${dnsData.TXT.length} TXT records.`,
    })
  }

  // 4. TLS Live Connection
  if (tlsIntel && tlsIntel.status) {
    const tlsStatus = tlsIntel.status === 'valid' ? 'Valid Certificate' : tlsIntel.status
    const certIssuer = tlsIntel.issuer_organization || tlsIntel.certificate_issuer || 'Unknown Issuer'
    intelligenceItems.push({
      source: 'TLS Live Connection',
      status: tlsIntel.connection_success ? 'TLS Connected' : 'TLS Error',
      score: tlsIntel.connection_success ? 10 : 40,
      summary: tlsIntel.connection_success
        ? `Protocol: ${tlsIntel.tls_version || 'TLS'} · Issuer: ${certIssuer} · Days Remaining: ${tlsIntel.days_remaining ?? 'N/A'}`
        : `TLS connection failed: ${tlsIntel.certificate_error || tlsIntel.error || 'Unreachable'}`,
    })
  }

  // 5. HTTP Live Response
  if (httpIntel && httpIntel.status) {
    const statusText = httpIntel.status_code ? `HTTP ${httpIntel.status_code}` : 'HTTP Unreachable'
    intelligenceItems.push({
      source: 'HTTP Live Response',
      status: httpIntel.status === 'reachable' ? 'HTTP Probed' : 'HTTP Error',
      score: httpIntel.status === 'reachable' ? 10 : 30,
      summary: httpIntel.status === 'reachable'
        ? `Status: ${statusText} · Server: ${httpIntel.server || 'Not available'} · Security Headers: ${httpIntel.headers_present_count || 0}/7`
        : `HTTP request failed: ${httpIntel.timeout_or_error || httpIntel.error || 'Connection failed'}`,
    })
  }

  // 6. File Metadata
  const fileMeta = response.file_metadata
  if (fileMeta) {
    const sizeStr = fileMeta.size_bytes !== null && fileMeta.size_bytes !== undefined ? `${fileMeta.size_bytes} bytes` : 'Not available'
    intelligenceItems.push({
      source: 'Static File Analysis',
      status: 'Cryptographic Hashes',
      score: verdict === 'Malicious' ? 85 : 15,
      summary: `MIME: ${fileMeta.mime_type || 'Unknown'} · Size: ${sizeStr} · SHA-256: ${fileMeta.sha256 ? `${String(fileMeta.sha256).slice(0, 16)}...` : 'Not available'}`,
    })
  }

  // 7. Hash Intelligence
  const hashIntel = response.hash_intelligence
  if (hashIntel) {
    intelligenceItems.push({
      source: 'Cryptographic Hash Analysis',
      status: hashIntel.is_valid ? 'Valid Format' : 'Invalid Format',
      score: verdict === 'Malicious' ? 85 : 15,
      summary: `Algorithm: ${hashIntel.algorithm} · Length: ${hashIntel.length} hex chars · Format: ${hashIntel.is_valid ? 'Valid' : 'Invalid'}`,
    })
  }

  // Findings list
  const findings: string[] = []
  if (ml) {
    findings.push(`ML Model Classification: ${ml.prediction.toUpperCase()} (Value: ${ml.prediction_value})`)
    findings.push(`Evaluated ${ml.features_used} structural URL features`)
    findings.push(`Phishing probability: ${(phishProb * 100).toFixed(2)}%`)
  } else {
    findings.push(`Target Indicator Type: ${response.target_type}`)
    findings.push(`Provider Used: ${response.provider_used || response.engine}`)
    if (response.fallback_reason) {
      findings.push(`Fallback: ${response.fallback_reason}`)
    }
  }

  if (domainIntel?.registrar) findings.push(`Registrar: ${domainIntel.registrar}`)
  if (domainIntel?.domain_age_days !== null && domainIntel?.domain_age_days !== undefined) {
    findings.push(`Domain Age: ${domainIntel.domain_age_days} days`)
  }
  if (resolvedIps.length > 0) findings.push(`Resolved IP Addresses: ${resolvedIps.join(', ')}`)
  if (tlsIntel?.connection_success) {
    findings.push(`TLS Certificate: ${tlsIntel.common_name || tlsIntel.certificate_subject || 'Valid'} (${tlsIntel.tls_version || 'TLS'})`)
    findings.push(`TLS Issuer: ${tlsIntel.issuer_organization || tlsIntel.certificate_issuer || 'N/A'}`)
  }
  if (httpIntel?.status_code) {
    findings.push(`HTTP Response: ${httpIntel.status_code} (${httpIntel.server || 'Server unadvertised'})`)
  }
  if (fileMeta) {
    if (fileMeta.filename) findings.push(`File Name: ${fileMeta.filename}`)
    if (fileMeta.size_bytes !== null && fileMeta.size_bytes !== undefined) findings.push(`File Size: ${fileMeta.size_bytes} bytes (${(Number(fileMeta.size_bytes) / 1024).toFixed(1)} KB)`)
    if (fileMeta.mime_type) findings.push(`MIME Content Type: ${fileMeta.mime_type}`)
    if (fileMeta.sha256) findings.push(`SHA-256 Digest: ${fileMeta.sha256}`)
    if (fileMeta.sha1) findings.push(`SHA-1 Digest: ${fileMeta.sha1}`)
    if (fileMeta.md5) findings.push(`MD5 Digest: ${fileMeta.md5}`)
  }
  if (hashIntel) {
    if (hashIntel.algorithm) findings.push(`Detected Hash Algorithm: ${hashIntel.algorithm}`)
    if (hashIntel.length) findings.push(`Hash Length: ${hashIntel.length} characters`)
    findings.push(`Format Validity: ${hashIntel.is_valid ? 'Valid cryptographic format' : 'Invalid format'}`)
  }

  const recommendations: string[] = verdict === 'Malicious'
    ? [
        'Block the target indicator at network firewalls and endpoint security gateways',
        'Do not navigate to or submit sensitive data to this destination',
        'Review connected infrastructure topology for lateral threat associations',
      ]
    : [
        'Target indicator evaluated as clean / legitimate based on current evidence',
        'Standard network and security access policies apply',
      ]

  return {
    target: response.target,
    type: response.target_type as TargetType,
    verdict,
    riskScore,
    confidence,
    scannedAt,
    engine: response.engine,
    summary:
      verdict === 'Malicious'
        ? `High risk security threat identified for ${response.target}. Evidence patterns indicate malicious activity.`
        : verdict === 'Suspicious'
          ? `Suspicious indicators detected for ${response.target}. Review the VirusTotal and Threat Guide tabs before interacting.`
          : verdict === 'Clean'
            ? `Target ${response.target} evaluated as clean with no malicious detections in current evidence.`
            : `Reputation for ${response.target} is currently unknown. Review the available file/hash metadata and VirusTotal status before trusting it.`,
    prediction: ml?.prediction,
    predictionValue: ml?.prediction_value,
    phishingProbability: phishProb,
    legitimateProbability: legitProb,
    featuresUsed: ml?.features_used,
    features: ml?.features,
    domainIntelligence: domainIntel,
    domain_intelligence: domainIntel,
    dns: dnsData,
    ips: resolvedIps,
    ipIntelligence: ipIntel,
    ip_intelligence: ipIntel,
    tlsIntelligence: tlsIntel,
    tls_intelligence: tlsIntel,
    httpIntelligence: httpIntel,
    http_intelligence: httpIntel,
    fileMetadata: response.file_metadata as any,
    file_metadata: response.file_metadata as any,
    hashIntelligence: response.hash_intelligence as any,
    hash_intelligence: response.hash_intelligence as any,
    virustotal: vtData,
    target_type: response.target_type as TargetType,
    scanned_at: response.scanned_at,
    provider_attempted: response.provider_attempted || undefined,
    provider_status: response.provider_status || undefined,
    provider_used: response.provider_used || undefined,
    fallback_reason: response.fallback_reason || undefined,
    findings,
    recommendations,
    detections: [
      {
        vendor: response.engine,
        category: response.target_type === 'URL' ? 'Phishing ML Classifier' : 'Threat Intelligence Provider',
        verdict,
        detail: ml
          ? `Prediction: ${ml.prediction} (Phishing Prob: ${(phishProb * 100).toFixed(1)}%)`
          : `Provider: ${response.provider_used || response.engine}, Verdict: ${verdict}`,
      },
      ...(vtData && vtData.available && response.target_type === 'URL'
        ? [
            {
              vendor: 'VirusTotal v3 API',
              category: 'Multi-Vendor Reputation',
              verdict: (vtMalVotes > 0 ? 'Malicious' : vtSuspVotes > 0 ? 'Suspicious' : 'Clean') as Verdict,
              detail: `${vtMalVotes} malicious, ${vtSuspVotes} suspicious, ${vtHarmlessVotes} harmless, ${vtUndetectedVotes} undetected (${vtTotalVotes} vendors)`,
            },
          ]
        : []),
    ],
    intelligence: intelligenceItems,
  }
}

export const scannerService = {
  analyze: async (target: string, type: TargetType = 'URL'): Promise<ScanResult> => {
    const rawType = (type || 'URL').toUpperCase() as 'URL' | 'DOMAIN' | 'IP' | 'FILE' | 'HASH'
    
    const response = await api.post<TargetAnalysisApiResponse>('/api/v1/analyze/target', {
      target,
      type: rawType,
    })

    return mapApiResponseToScanResult(response)
  },

  analyzeFile: async (file: File): Promise<ScanResult> => {
    const formData = new FormData()
    formData.append('file', file)

    const response = await api.upload<TargetAnalysisApiResponse>('/api/v1/analyze/file', formData)
    return mapApiResponseToScanResult(response)
  },
}

