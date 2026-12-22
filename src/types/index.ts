export type Verdict = 'Malicious' | 'Suspicious' | 'Clean' | 'Unknown'
export type TargetType = 'URL' | 'IP' | 'Domain' | 'File' | 'Hash'
export const SCAN_TYPES: TargetType[] = ['URL', 'IP', 'Domain', 'File', 'Hash']

export interface DomainIntelligenceData {
  domain: string
  registrar: string | null
  registrar_id?: string | null
  created: string | null
  updated: string | null
  expires: string | null
  domain_age_days: number | null
  status: string[]
  nameservers: string[]
  dnssec: boolean | null
}

export interface DNSData {
  A: string[]
  AAAA: string[]
  CNAME: string[]
  MX: string[]
  NS: string[]
  TXT: string[]
  SOA: string[]
  CAA: string[]
}

export interface IPIntelligenceData {
  ip: string
  version: string
  scope: string
  public_intelligence_available: boolean
  ptr?: string | null
  asn?: string | null
  organization?: string | null
  network?: string | null
  country?: string | null
  region?: string | null
  city?: string | null
  isp?: string | null
}

export interface TLSIntelligenceData {
  connection_success?: boolean
  status: string
  tls_version?: string | null
  protocol_version?: string | null
  cipher_suite?: string | null
  certificate_subject?: string | null
  subject?: string | null
  common_name?: string | null
  certificate_issuer?: string | null
  issuer?: string | null
  issuer_organization?: string | null
  valid_from?: string | null
  valid_until?: string | null
  valid_to?: string | null
  days_remaining?: number | null
  days_until_expiration?: number | null
  hostname_match?: boolean | null
  certificate_expired?: boolean | null
  is_expired?: boolean | null
  certificate_error?: string | null
  error?: string | null
  serial_number?: string | null
  fingerprint_sha256?: string | null
  subject_alt_names?: string[]
  source?: string
  source_type?: string
  scan_timestamp?: string
  scanned_at?: string
}

export interface SecurityHeadersData {
  strict_transport_security?: string | null
  content_security_policy?: string | null
  x_frame_options?: string | null
  x_content_type_options?: string | null
  referrer_policy?: string | null
  permissions_policy?: string | null
  cross_origin_opener_policy?: string | null
}

export interface HTTPIntelligenceData {
  initial_url?: string
  final_url?: string | null
  status: string
  status_code?: number | null
  status_text?: string | null
  redirect_count: number
  redirect_chain?: string[]
  server?: string | null
  content_type?: string | null
  content_length?: number | null
  response_time_ms?: number | null
  hsts?: string | null
  csp?: string | null
  x_frame_options?: string | null
  x_content_type_options?: string | null
  referrer_policy?: string | null
  security_headers?: SecurityHeadersData
  headers_present_count?: number
  headers_missing_count?: number
  timeout_or_error?: string | null
  error?: string | null
  source?: string
  source_type?: string
  scan_timestamp?: string
  scanned_at?: string
}

export interface FileMetadataData {
  filename: string
  extension?: string | null
  mime_type?: string | null
  size_bytes?: number | null
  md5?: string | null
  sha1?: string | null
  sha256?: string | null
}

export interface HashIntelligenceData {
  hash: string
  algorithm: string
  is_valid: boolean
  length: number
}

export interface ThreatResult {
  target: string
  type: TargetType
  target_type?: TargetType
  verdict: Verdict
  riskScore: number
  confidence: number
  scannedAt: string
  scanned_at?: string
  engine: string
  summary: string
  prediction?: 'legitimate' | 'phishing'
  predictionValue?: number
  phishingProbability?: number | null
  legitimateProbability?: number | null
  featuresUsed?: number
  features?: number[]
  domainIntelligence?: DomainIntelligenceData | null
  domain_intelligence?: DomainIntelligenceData | null
  dns?: DNSData | null
  ips?: string[]
  ipIntelligence?: IPIntelligenceData[] | null
  ip_intelligence?: IPIntelligenceData[] | null
  tlsIntelligence?: TLSIntelligenceData | null
  tls_intelligence?: TLSIntelligenceData | null
  httpIntelligence?: HTTPIntelligenceData | null
  http_intelligence?: HTTPIntelligenceData | null
  fileMetadata?: FileMetadataData | null
  file_metadata?: FileMetadataData | null
  hashIntelligence?: HashIntelligenceData | null
  hash_intelligence?: HashIntelligenceData | null
  virustotal?: Record<string, unknown> | null
  provider_attempted?: string
  provider_status?: string
  provider_used?: string
  fallback_reason?: string
}

export interface DetectionResult {
  vendor: string
  category: string
  verdict: Verdict
  detail: string
}

export interface ThreatIntelligence {
  source: string
  status: string
  score: number
  summary: string
}

export interface ScanResult extends ThreatResult {
  detections: DetectionResult[]
  intelligence: ThreatIntelligence[]
  findings: string[]
  recommendations: string[]
}

export interface Alert {
  id: string
  severity: 'Critical' | 'High' | 'Medium' | 'Low'
  title: string
  target: string
  time: string
  detail: string
}

export interface Report {
  id: string
  type: string
  target: string
  risk: number
  date: string
  status: 'Ready' | 'Processing'
}

export interface UserProfile {
  name: string
  email: string
  initials: string
  organization: string
}

export interface NavItem {
  label: string
  to: string
  icon: string
}

export interface AuthUser {
  id: string
  full_name: string
  email: string
  initials: string
  organization: string
  role: string
  created_at?: string | null
  last_login_at?: string | null
}

export interface LoginPayload {
  email: string
  password: string
  remember_me?: boolean
}

export interface RegisterPayload {
  full_name: string
  email: string
  password: string
  confirm_password: string
  organization?: string
}

export interface AuthResponse {
  success: boolean
  message: string
  user: AuthUser
}

export interface AuthMessageResponse {
  success: boolean
  message: string
}

export interface AuthStatusResponse {
  configured: boolean
  connected: boolean
  message: string
}

export interface UpdateProfilePayload {
  full_name: string
  organization: string
}

export interface ChangePasswordPayload {
  current_password: string
  new_password: string
  confirm_password: string
}

export interface ApiKeyItem {
  id: string
  name: string
  key_prefix: string
  is_active: boolean
  created_at?: string | null
  last_used_at?: string | null
}

export interface CreateApiKeyResponse extends ApiKeyItem {
  api_key: string
  message: string
}

export interface SavedScanRecord {
  id: string
  target: string
  target_type: 'URL' | 'DOMAIN' | 'IP' | 'FILE' | 'HASH'
  type: TargetType
  verdict: Verdict
  risk_score: number
  confidence: number
  engine: string
  scanned_at: string
  created_at: string
  report_id: string
  provider_used?: string | null
  provider_status?: string | null
  has_virustotal?: boolean
  raw_result?: Record<string, unknown> | null
}

export interface DashboardActivityPoint {
  date: string
  name: string
  scans: number
  threats: number
}

export interface DashboardThreatType {
  name: string
  count: number
  value: number
}

export interface DashboardAlert {
  id: string
  severity: 'Critical' | 'High' | 'Medium' | 'Low'
  title: string
  target: string
  time: string
  detail: string
}

export interface DashboardStats {
  total_scans: number
  malicious_count: number
  suspicious_count: number
  clean_count: number
  unknown_count: number
  high_risk_count: number
  scans_today: number
  scans_last_7_days: number
  security_score: number | null
  security_status: string
  activity_data: DashboardActivityPoint[]
  threat_types: DashboardThreatType[]
  recent_scans: SavedScanRecord[]
  alerts: DashboardAlert[]
  ai_insight: {
    headline: string
    detail: string
  }
}

export interface SavedReportRecord {
  id: string
  scan_id: string
  type: string
  target: string
  target_type: TargetType
  verdict: Verdict
  risk: number
  date: string
  status: 'Ready' | 'Processing'
  raw_result?: Record<string, unknown> | null
}
