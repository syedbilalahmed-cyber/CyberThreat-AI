import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ClipboardCheck,
  Copy,
  FileWarning,
  Globe2,
  Hash,
  KeyRound,
  Lock,
  Network,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Wallet,
} from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import type { ScanResult, TargetType } from '../../types'

// Ordered exact 30 UCI feature names matching backend/app/ml/feature_extractor.py
const UCI_FEATURE_EXPLANATIONS: {
  name: string
  riskTitle: string
  explanation: string
}[] = [
    { name: 'UsingIP', riskTitle: 'Uses a raw IP address instead of a domain', explanation: 'Attackers often hide phishing pages behind raw IP addresses to avoid domain reputation checks and registrar accountability.' },
    { name: 'LongURL', riskTitle: 'Unusually long URL', explanation: 'Excessively long URLs are used to hide the real suspicious destination or redirect parameters from users.' },
    { name: 'ShortURL', riskTitle: 'Uses a URL shortening service', explanation: 'Shortened links mask the final destination domain so victims cannot tell where they are being redirected.' },
    { name: 'Symbol@', riskTitle: 'Contains an "@" symbol in the URL', explanation: 'Browsers ignore everything before "@", allowing attackers to disguise a malicious host behind a trusted-looking prefix.' },
    { name: 'Redirecting//', riskTitle: 'Contains extra "//" redirect pattern', explanation: 'Multiple double slashes inside the path can indicate embedded redirection toward another website.' },
    { name: 'PrefixSuffix-', riskTitle: 'Hyphenated domain name', explanation: 'Phishing domains commonly add hyphens to imitate real brands (for example, paypal-security-update.com).' },
    { name: 'SubDomains', riskTitle: 'Excessive or deep subdomains', explanation: 'Attackers prepend trusted brand names as subdomains (e.g., login.brand.example-bad.com) to trick readers.' },
    { name: 'HTTPS', riskTitle: 'Missing HTTPS encryption', explanation: 'Unencrypted HTTP exposes passwords and session data in transit and is frequently used on throwaway phishing hosts.' },
    { name: 'DomainRegLen', riskTitle: 'Short or suspicious domain registration', explanation: 'Newly created or free-TLD domains registered briefly are commonly used for short-lived phishing campaigns.' },
    { name: 'Favicon', riskTitle: 'Suspicious favicon / brand cue', explanation: 'Loading site icons from external sources or brand-spoofing paths often indicates cloned login pages.' },
    { name: 'NonStdPort', riskTitle: 'Uses a non-standard network port', explanation: 'Legitimate websites typically serve traffic on ports 80 or 443; unusual ports can signal unauthorized servers.' },
    { name: 'HTTPSDomainURL', riskTitle: '"http/https" embedded in domain text', explanation: 'Attackers insert "https" directly into the domain name text to falsely imply the page is secure.' },
    { name: 'RequestURL', riskTitle: 'Suspicious external request indicators', explanation: 'High-risk pages often pull assets, forms, or scripts from unrelated third-party infrastructure.' },
    { name: 'AnchorURL', riskTitle: 'Suspicious anchor link patterns', explanation: 'Deceptive login clones often contain dead links or anchors pointing away from the primary domain.' },
    { name: 'LinksInScriptTags', riskTitle: 'Suspicious script/meta link profile', explanation: 'Credential harvesting pages frequently inject external scripts or trackers unrelated to the claimed brand.' },
    { name: 'ServerFormHandler', riskTitle: 'Suspicious login/form submission target', explanation: 'Forms containing login/verify keywords on unverified domains may transmit entered credentials to attackers.' },
    { name: 'InfoEmail', riskTitle: 'Contains "mailto:" reference in URL', explanation: 'Submitting form data or phishing payloads via email links bypasses secure backend handling.' },
    { name: 'AbnormalURL', riskTitle: 'Abnormal URL structure', explanation: 'The hostname or structure does not align with legitimate high-trust websites.' },
    { name: 'WebsiteForwarding', riskTitle: 'Embedded open-redirect parameter', explanation: 'Parameters like url=http or redirect=http can bounce victims through trusted sites to phishing targets.' },
    { name: 'StatusBarCust', riskTitle: 'Status bar customization signal', explanation: 'Scripts altering browser status text can conceal real destination links on hover.' },
    { name: 'DisableRightClick', riskTitle: 'Right-click inspection restricted', explanation: 'Some phishing pages attempt to hinder inspection of their source code.' },
    { name: 'UsingPopupWindow', riskTitle: 'Popup window signal', explanation: 'Fake login popups can harvest passwords outside the main browser address bar.' },
    { name: 'IframeRedirection', riskTitle: 'Hidden iframe redirection signal', explanation: 'Invisible iframes can load spoofed forms over legitimate content.' },
    { name: 'AgeofDomain', riskTitle: 'Young / high-risk TLD domain', explanation: 'Very new domains or abused TLDs lack established reputation and are frequently disposable attack sites.' },
    { name: 'DNSRecording', riskTitle: 'Missing standard DNS domain record', explanation: 'Raw IP URLs and unconfigured hosts lack normal authoritative DNS ownership signals.' },
    { name: 'WebsiteTraffic', riskTitle: 'Low or unestablished web traffic', explanation: 'Unknown domains with brand keywords often represent newly launched phishing clones.' },
    { name: 'PageRank', riskTitle: 'Low trust / rank signal', explanation: 'Insecure HTTP, raw IPs, or long unknown hostnames typically correlate with low search trust.' },
    { name: 'GoogleIndex', riskTitle: 'Unindexed or spoofing indicator', explanation: 'Short-lived phishing pages are rarely indexed legitimately in search engines.' },
    { name: 'LinksPointingToPage', riskTitle: 'Low inbound link trust', explanation: 'Disguised phishing hosts usually lack organic backlinks from reputable sources.' },
    { name: 'StatsReport', riskTitle: 'Matched known suspicious host/IP list', explanation: 'The host matched a known suspicious domain or IP pattern associated with past abuse.' },
  ]

interface ImpactArea {
  title: string
  icon: typeof Lock
  highRiskLevel: 'Critical' | 'High' | 'Moderate'
  mediumRiskLevel: 'High' | 'Moderate' | 'Low'
  description: string
}

interface ChecklistItem {
  id: string
  category: string
  text: string
}

interface TargetGuideContent {
  badgeLabel: string
  section1Title: string
  whatIsIt: string
  attackExamples: string[]
  section2Subtitle: string
  impactAreas: ImpactArea[]
  section3Subtitle: string
  immediateActions: string[]
  checklist: ChecklistItem[]
}

const GUIDE_BY_TYPE: Record<TargetType, TargetGuideContent> = {
  URL: {
    badgeLabel: 'URL Phishing & Web Threat Guide',
    section1Title: 'What Is a Malicious or Phishing URL?',
    whatIsIt:
      'A malicious URL is a web link crafted to steal sensitive information (passwords, OTPs, banking details), hijack browser sessions, redirect users to scams, or silently trigger drive-by downloads.',
    attackExamples: [
      'Fake login pages imitating banks, email providers, or social media accounts',
      'Deceptive links using raw IP addresses, misspellings, hyphens, or deep subdomains',
      'Shortened links or open redirects hiding the real phishing destination',
    ],
    section2Subtitle: 'Potential impact if a malicious URL is opened or credentials are submitted',
    impactAreas: [
      {
        title: 'Accounts & Credentials',
        icon: KeyRound,
        highRiskLevel: 'Critical',
        mediumRiskLevel: 'High',
        description: 'Fake login forms capture usernames, passwords, and OTP codes to hijack email, banking, or work accounts.',
      },
      {
        title: 'Browser & Session Hijacking',
        icon: Globe2,
        highRiskLevel: 'High',
        mediumRiskLevel: 'Moderate',
        description: 'Malicious scripts can steal active session cookies, install rogue extensions, or redirect you to scam portals.',
      },
      {
        title: 'Drive-by Downloads',
        icon: Smartphone,
        highRiskLevel: 'High',
        mediumRiskLevel: 'Moderate',
        description: 'Exploit kits or fake update prompts on a compromised URL can drop trojans or spyware onto your device.',
      },
      {
        title: 'Financial & Identity Risk',
        icon: Wallet,
        highRiskLevel: 'Critical',
        mediumRiskLevel: 'Moderate',
        description: 'Captured card details or personal identity records can lead to unauthorized payments and fraud.',
      },
    ],
    section3Subtitle: 'Step-by-step web and browser protection tailored to URL threats',
    immediateActions: [
      'Do not open the link or enter any username, password, OTP, or payment details.',
      'If you already entered credentials, change that password immediately from a clean device and enable MFA.',
      'Block the URL and its hostname in your browser, DNS filter, or corporate web proxy.',
      'Report the email or chat message that delivered the link as phishing.',
    ],
    checklist: [
      { id: 'url-no-click', category: 'Immediate Safety', text: 'Avoid clicking suspicious links or bypassing browser security warnings.' },
      { id: 'url-spell', category: 'Verification', text: 'Inspect the exact root domain spelling before the first "/" and check for valid HTTPS.' },
      { id: 'url-mfa', category: 'Account Security', text: 'Enable MFA/2FA and use a password manager (it refuses to autofill on lookalike domains).' },
      { id: 'url-rotate', category: 'Recovery', text: 'If you interacted with the URL, reset passwords and sign out of all active sessions.' },
      { id: 'url-safebrowse', category: 'Browser Defense', text: 'Keep browser Safe Browsing / SmartScreen and automatic updates turned on.' },
      { id: 'url-block', category: 'Network Defense', text: 'Block confirmed phishing URLs at your DNS resolver, proxy, or firewall.' },
    ],
  },

  Domain: {
    badgeLabel: 'Domain Reputation & DNS Threat Guide',
    section1Title: 'What Is a Malicious Domain?',
    whatIsIt:
      'A malicious domain is a registered hostname operated or hijacked by attackers to host phishing sites, distribute malware, send spoofed emails, or serve as a command-and-control (C2) hub for infected devices.',
    attackExamples: [
      'Lookalike / typosquatted domains impersonating legitimate brands (e.g., rnicrosoft.com)',
      'Newly registered disposable domains spun up briefly for mass phishing campaigns',
      'Compromised legitimate domains serving hidden redirects, skimmers, or malicious DNS records',
    ],
    section2Subtitle: 'Potential impact if users, emails, or servers communicate with a malicious domain',
    impactAreas: [
      {
        title: 'Brand & Email Spoofing',
        icon: Globe2,
        highRiskLevel: 'High',
        mediumRiskLevel: 'Moderate',
        description: 'Abused domains send convincing spoofed emails that bypass weak SPF, DKIM, or DMARC policies.',
      },
      {
        title: 'DNS & C2 Communication',
        icon: Network,
        highRiskLevel: 'Critical',
        mediumRiskLevel: 'High',
        description: 'Malware uses attacker domains to resolve rotating server IPs, receive commands, and exfiltrate data.',
      },
      {
        title: 'Credential Harvesting',
        icon: KeyRound,
        highRiskLevel: 'Critical',
        mediumRiskLevel: 'High',
        description: 'Subdomains under a single malicious domain can spin up dozens of fake portals quickly.',
      },
      {
        title: 'Phishing Campaigns & Fraud',
        icon: Wallet,
        highRiskLevel: 'High',
        mediumRiskLevel: 'Moderate',
        description: 'Victims tricked by a convincing domain name may wire funds, share invoices, or disclose customer data.',
      },
    ],
    section3Subtitle: 'DNS, email, and domain-level defenses tailored to domain threats',
    immediateActions: [
      'Block the domain (and wildcard subdomains if confirmed malicious) in your DNS filter or web proxy.',
      'Check DNS query logs and firewall history to see if any device recently resolved this domain.',
      'Search your email gateway for messages containing senders or links using this domain.',
      'Review RDAP registration age and DNSSEC status before trusting unfamiliar domains.',
    ],
    checklist: [
      { id: 'dom-dns-block', category: 'DNS Defense', text: 'Sinkhole or block malicious domains in DNS filtering (e.g., Cloudflare Gateway, Pi-hole, corporate DNS).' },
      { id: 'dom-logs', category: 'Investigation', text: 'Audit DNS and proxy logs to identify any internal endpoints that queried the domain.' },
      { id: 'dom-email', category: 'Email Protection', text: 'Enforce SPF, DKIM, and DMARC policies to block spoofed messages from lookalike domains.' },
      { id: 'dom-age', category: 'Risk Review', text: 'Treat newly registered domains (under 30 days old) with heightened caution.' },
      { id: 'dom-tls', category: 'Transport Check', text: 'Remember that a free HTTPS/TLS padlock does NOT prove a domain is trustworthy.' },
      { id: 'dom-takedown', category: 'Response', text: 'Report confirmed impersonating domains to the registrar abuse contact or Safe Browsing.' },
    ],
  },

  IP: {
    badgeLabel: 'IP Reputation & Network Threat Guide',
    section1Title: 'What Is a Malicious IP Address?',
    whatIsIt:
      'A malicious IP address is a server or network endpoint linked to cyberattacks such as command-and-control (C2) servers, malware hosting, brute-force logins, automated port scanning, DDoS relays, or raw-IP phishing.',
    attackExamples: [
      'C2 servers receiving stolen data or issuing instructions to compromised machines',
      'Botnet nodes scanning SSH (22), RDP (3389), or exposed web admin panels',
      'Disposable VPS/cloud hosts serving unencrypted phishing pages directly by IP address',
    ],
    section2Subtitle: 'Potential impact if devices communicate with or accept traffic from a malicious IP',
    impactAreas: [
      {
        title: 'Unauthorized Network Access',
        icon: Server,
        highRiskLevel: 'Critical',
        mediumRiskLevel: 'High',
        description: 'Brute-force or exploit traffic from attacker IPs can compromise exposed services like SSH, RDP, or databases.',
      },
      {
        title: 'Data Exfiltration & C2',
        icon: Network,
        highRiskLevel: 'Critical',
        mediumRiskLevel: 'High',
        description: 'Outbound connections to a malicious IP may leak confidential files, credentials, or telemetry to attackers.',
      },
      {
        title: 'Service Disruption & Scanning',
        icon: AlertTriangle,
        highRiskLevel: 'High',
        mediumRiskLevel: 'Moderate',
        description: 'Automated scanners probe for vulnerable ports and may launch denial-of-service floods against exposed hosts.',
      },
      {
        title: 'Lateral Compromise',
        icon: Lock,
        highRiskLevel: 'High',
        mediumRiskLevel: 'Moderate',
        description: 'Once an attacker gains a foothold via one host, they can pivot across internal subnets and shared credentials.',
      },
    ],
    section3Subtitle: 'Firewall, network, and server hardening tailored to IP threats',
    immediateActions: [
      'Block the IP address for both inbound and outbound traffic on your firewall/router if confirmed malicious.',
      'Check connection, VPN, and server auth logs for any recent sessions involving this IP.',
      'Verify the ASN/organization first — avoid blindly blocking major shared cloud/CDN IPs without context.',
      'Restrict exposed admin ports (SSH, RDP, database ports) behind a VPN or strict IP allowlist.',
    ],
    checklist: [
      { id: 'ip-firewall', category: 'Firewall', text: 'Add confirmed malicious IPs to your inbound and outbound firewall deny rules.' },
      { id: 'ip-logs', category: 'Traffic Audit', text: 'Inspect router, firewall, and auth logs for active or past connections to this IP.' },
      { id: 'ip-asn', category: 'Context Check', text: 'Confirm ASN/owner and geolocation before blocking to avoid breaking shared CDN services.' },
      { id: 'ip-ports', category: 'Hardening', text: 'Close unused open ports and disable direct internet exposure for RDP/SSH/admin panels.' },
      { id: 'ip-fail2ban', category: 'Intrusion Prevention', text: 'Enable rate limiting, Fail2ban, or IDS/IPS alerts to block automated brute-force IPs.' },
      { id: 'ip-isolate', category: 'Containment', text: 'If an internal device keeps beaconing to this IP, isolate it from the network and scan it.' },
    ],
  },

  File: {
    badgeLabel: 'File & Malware Threat Guide',
    section1Title: 'What Is a Malicious File (Malware)?',
    whatIsIt:
      'A malicious file is an executable, installer, archive, script, or weaponized document engineered to compromise a device — silently installing trojans, spyware, keyloggers, info-stealers, or ransomware when opened or run.',
    attackExamples: [
      'Fake invoices, resumes, or PDFs/Office files embedding malicious macros or links',
      'Cracked software, installers, or archives hiding trojans and password stealers',
      'Scripts (.ps1, .js, .bat, .vbs) that download and execute second-stage malware',
    ],
    section2Subtitle: 'Potential impact if a malicious file is opened, extracted, or executed on your system',
    impactAreas: [
      {
        title: 'Malware & Ransomware Execution',
        icon: FileWarning,
        highRiskLevel: 'Critical',
        mediumRiskLevel: 'High',
        description: 'Running an infected file can encrypt personal/business files for ransom or install persistent backdoors.',
      },
      {
        title: 'Credential & File Theft',
        icon: KeyRound,
        highRiskLevel: 'Critical',
        mediumRiskLevel: 'High',
        description: 'Info-stealers extract saved browser passwords, crypto wallets, tokens, and private documents silently.',
      },
      {
        title: 'System Tampering & Persistence',
        icon: Smartphone,
        highRiskLevel: 'High',
        mediumRiskLevel: 'Moderate',
        description: 'Malware modifies startup entries, disables security tools, and hides processes to survive reboots.',
      },
      {
        title: 'Spread Across Network',
        icon: Network,
        highRiskLevel: 'High',
        mediumRiskLevel: 'Moderate',
        description: 'Worms and ransomware can propagate across shared folders, USB drives, and LAN-connected machines.',
      },
    ],
    section3Subtitle: 'Endpoint containment and malware defense tailored to uploaded files',
    immediateActions: [
      'Do NOT open, run, extract, or enable macros/content on this file.',
      'Quarantine or permanently delete the file if flagged malicious by antivirus engines.',
      'If already opened, disconnect the device from Wi-Fi/Ethernet immediately and run a full offline antivirus scan.',
      'Record the file’s SHA-256 hash so you can check other devices for copies of the same file.',
    ],
    checklist: [
      { id: 'file-no-run', category: 'Immediate Safety', text: 'Never execute untrusted installers, scripts, or double-extension files (e.g., invoice.pdf.exe).' },
      { id: 'file-quarantine', category: 'Containment', text: 'Delete or quarantine flagged files immediately and empty the Recycle Bin if malicious.' },
      { id: 'file-macros', category: 'Document Safety', text: 'Keep Office macros disabled by default for files downloaded from the internet or email.' },
      { id: 'file-av', category: 'Endpoint Defense', text: 'Run a full scan with updated antivirus/EDR (Windows Defender Offline if compromise is suspected).' },
      { id: 'file-backup', category: 'Recovery', text: 'Maintain offline or immutable backups to recover safely from ransomware.' },
      { id: 'file-rotate', category: 'Post-Incident', text: 'If executed, reset sensitive passwords from a separate clean device after remediation.' },
    ],
  },

  Hash: {
    badgeLabel: 'Cryptographic Hash & IOC Threat Guide',
    section1Title: 'What Is a Malicious File Hash?',
    whatIsIt:
      'A cryptographic hash (MD5, SHA-1, or SHA-256) is a unique digital fingerprint of a file. When security engines flag a hash as malicious, any file on any machine producing that exact fingerprint contains the exact same known threat.',
    attackExamples: [
      'Known ransomware, trojan, spyware, or RAT payloads tracked across threat feeds',
      'Tampered software downloads whose checksum no longer matches the official vendor release',
      'Shared Indicators of Compromise (IOCs) distributed by SOC and incident-response teams',
    ],
    section2Subtitle: 'Potential impact if a file matching a malicious hash exists on your endpoints',
    impactAreas: [
      {
        title: 'Confirmed Known Threat',
        icon: Hash,
        highRiskLevel: 'Critical',
        mediumRiskLevel: 'High',
        description: 'A hash match confirms bit-for-bit identity with a known flagged file — even if it was renamed.',
      },
      {
        title: 'Supply-Chain Tampering',
        icon: FileWarning,
        highRiskLevel: 'High',
        mediumRiskLevel: 'Moderate',
        description: 'Mismatched checksums on installers indicate corrupted, modified, or trojanized software packages.',
      },
      {
        title: 'Credential & Data Loss',
        icon: KeyRound,
        highRiskLevel: 'Critical',
        mediumRiskLevel: 'High',
        description: 'Executing a flagged binary can expose credentials, session tokens, or encrypt stored data.',
      },
      {
        title: 'Enterprise-Wide Exposure',
        icon: Network,
        highRiskLevel: 'High',
        mediumRiskLevel: 'Moderate',
        description: 'The same malicious hash may exist in email archives, shared drives, or multiple employee laptops.',
      },
    ],
    section3Subtitle: 'Threat hunting and IOC blocking tailored to file hashes',
    immediateActions: [
      'Hunt across endpoints, Downloads folders, and email attachments for any file matching this hash.',
      'Add confirmed malicious SHA-256 hashes to your EDR / antivirus blocklist (deny list).',
      'Quarantine matching files and isolate any machine where the file was already executed.',
      'Share the verified hash with your IT/security team to prevent re-infection.',
    ],
    checklist: [
      { id: 'hash-hunt', category: 'Threat Hunting', text: 'Search endpoints and email gateways for files matching this SHA-256/SHA-1/MD5 digest.' },
      { id: 'hash-block', category: 'EDR Blocking', text: 'Add confirmed malicious hashes to your endpoint security deny list.' },
      { id: 'hash-sha256', category: 'Best Practice', text: 'Prefer SHA-256 over MD5 or SHA-1 (older algorithms are vulnerable to collisions).' },
      { id: 'hash-verify', category: 'Supply Chain', text: 'Verify critical software downloads against the vendor’s official published SHA-256 checksum.' },
      { id: 'hash-scope', category: 'Investigation', text: 'Check whether the file was renamed — hashes still catch renamed copies of the same payload.' },
      { id: 'hash-report', category: 'Incident Response', text: 'Document the hash, affected devices, and timestamp in your incident ticket.' },
    ],
  },
}

export function ThreatImpactGuide({ scanResult }: { scanResult: ScanResult }) {
  const [checked, setChecked] = useState<Record<string, boolean>>({})
  const [copied, setCopied] = useState(false)

  // Reset checklist whenever user switches to a different scanned target/type
  useEffect(() => {
    setChecked({})
    setCopied(false)
  }, [scanResult.target, scanResult.type])

  const guide = GUIDE_BY_TYPE[scanResult.type] || GUIDE_BY_TYPE.URL
  const isHighRisk = scanResult.verdict === 'Malicious' || scanResult.riskScore >= 70
  const isMediumRisk = !isHighRisk && (scanResult.verdict === 'Suspicious' || scanResult.riskScore >= 40)

  const severityLevel: 'Critical' | 'High' | 'Moderate' | 'Low' = isHighRisk
    ? scanResult.riskScore >= 85
      ? 'Critical'
      : 'High'
    : isMediumRisk
      ? 'Moderate'
      : 'Low'

  // Real flagged ML features (applicable to URL / ML fallback scans)
  const flaggedFeatures = useMemo(() => {
    const vec = scanResult.features
    if (!Array.isArray(vec) || vec.length !== UCI_FEATURE_EXPLANATIONS.length) return []
    return vec
      .map((val, idx) => ({ val, ...UCI_FEATURE_EXPLANATIONS[idx] }))
      .filter((item) => item.val === -1)
  }, [scanResult.features])

  // Real VirusTotal malicious/suspicious vendor hits
  const vt = scanResult.virustotal as
    | {
      available?: boolean
      malicious_votes?: number
      suspicious_votes?: number
      raw_data?: {
        last_analysis_results?: Array<{ vendor: string; category: string; result: string }>
      }
    }
    | undefined

  const flaggedVendors = useMemo(() => {
    const list = vt?.raw_data?.last_analysis_results
    if (!Array.isArray(list)) return []
    return list.filter((v) => v.category === 'malicious' || v.category === 'suspicious')
  }, [vt])

  // Type-specific real observations (TLS/HTTP for web targets, File/Hash facts for file/hash targets, ASN/IP facts for IP targets)
  const contextualObservations = useMemo(() => {
    const items: string[] = []
    if (scanResult.type === 'File') {
      const fm = scanResult.fileMetadata || scanResult.file_metadata
      if (fm?.mime_type) items.push(`Detected MIME type: ${fm.mime_type}`)
      if (fm?.size_bytes !== null && fm?.size_bytes !== undefined) {
        items.push(`File size analyzed statically: ${fm.size_bytes.toLocaleString()} bytes`)
      }
      if (fm?.sha256) items.push('SHA-256 fingerprint generated for endpoint hunting and VirusTotal verification.')
      return items
    }
    if (scanResult.type === 'Hash') {
      const hi = scanResult.hashIntelligence || scanResult.hash_intelligence
      if (hi?.algorithm) items.push(`Hash algorithm identified as ${hi.algorithm} (${hi.length} hex characters).`)
      if (hi?.algorithm === 'MD5' || hi?.algorithm === 'SHA1') {
        items.push(`${hi.algorithm} is a legacy hash format — prefer SHA-256 for collision-resistant verification.`)
      }
      return items
    }
    if (scanResult.type === 'IP') {
      const ipItem = (scanResult.ipIntelligence || scanResult.ip_intelligence || [])[0]
      if (ipItem?.scope === 'private') {
        items.push('This is a private/local IP address — external internet reputation does not apply.')
      } else if (ipItem) {
        if (ipItem.asn || ipItem.organization) {
          items.push(`Hosted under ${ipItem.asn || 'Unknown ASN'} (${ipItem.organization || ipItem.isp || 'Unknown operator'}).`)
        }
        if (ipItem.country) {
          items.push(`Observed geolocation: ${[ipItem.city, ipItem.region, ipItem.country].filter(Boolean).join(', ')}.`)
        }
      }
    }
    if (scanResult.type === 'Domain') {
      const di = scanResult.domainIntelligence || scanResult.domain_intelligence
      if (di?.domain_age_days !== null && di?.domain_age_days !== undefined && di.domain_age_days < 30) {
        items.push(`Newly registered domain (${di.domain_age_days} days old) — common in short-lived phishing campaigns.`)
      }
      if (di?.dnssec === false) {
        items.push('DNSSEC is not enabled on this domain.')
      }
    }
    if (scanResult.tlsIntelligence && !scanResult.tlsIntelligence.connection_success) {
      items.push('No valid live TLS/HTTPS certificate could be verified on this target.')
    }
    if (scanResult.tlsIntelligence?.certificate_expired) {
      items.push('The target TLS certificate is expired.')
    }
    if (scanResult.tlsIntelligence?.hostname_match === false) {
      items.push('The TLS certificate hostname does not match the target address.')
    }
    const headers = scanResult.httpIntelligence?.security_headers
    if (headers) {
      if (!headers.strict_transport_security && !scanResult.httpIntelligence?.hsts) {
        items.push('Missing HSTS header (allows protocol downgrade risks).')
      }
      if (!headers.content_security_policy && !scanResult.httpIntelligence?.csp) {
        items.push('Missing Content-Security-Policy (CSP) header (weaker XSS protection).')
      }
      if (!headers.x_frame_options && !scanResult.httpIntelligence?.x_frame_options) {
        items.push('Missing X-Frame-Options header (clickjacking risk).')
      }
    }
    return items
  }, [scanResult])

  const observationsHeading =
    scanResult.type === 'File'
      ? 'File Static Observations'
      : scanResult.type === 'Hash'
        ? 'Hash Integrity Observations'
        : scanResult.type === 'IP'
          ? 'Network, ASN & Service Observations'
          : scanResult.type === 'Domain'
            ? 'Domain, DNS & TLS Observations'
            : 'Transport & Security Header Observations'

  const toggleCheck = (id: string) => setChecked((prev) => ({ ...prev, [id]: !prev[id] }))
  const completedCount = guide.checklist.filter((item) => checked[item.id]).length

  const copyIocSummary = async () => {
    const fileMeta = scanResult.fileMetadata || scanResult.file_metadata
    const lines = [
      `Target: ${scanResult.target}`,
      `Type: ${scanResult.type}`,
      `Verdict: ${scanResult.verdict}`,
      `Risk Score: ${scanResult.riskScore}/100`,
      `Engine: ${scanResult.provider_used || scanResult.engine}`,
      scanResult.ips?.length ? `Resolved IPs: ${scanResult.ips.join(', ')}` : null,
      fileMeta?.sha256 ? `SHA-256: ${fileMeta.sha256}` : null,
      fileMeta?.md5 ? `MD5: ${fileMeta.md5}` : null,
      `Scanned At: ${scanResult.scannedAt}`,
    ].filter(Boolean)
    try {
      await navigator.clipboard.writeText(lines.join('\n'))
      setCopied(true)
      window.setTimeout(() => setCopied(false), 2000)
    } catch {
      // Ignore clipboard failures in restricted browsers
    }
  }

  return (
    <div className="space-y-6">
      {/* Dynamic Target-Specific Banner */}
      <div
        className={`rounded-xl border p-5 sm:p-6 ${isHighRisk
            ? 'border-danger/30 bg-danger/5'
            : isMediumRisk
              ? 'border-warning/30 bg-warning/5'
              : 'border-success/30 bg-success/5'
          }`}
      >
        <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
          <div className="flex items-start gap-3">
            <span
              className={`flex h-11 w-11 shrink-0 items-center justify-center rounded-xl ${isHighRisk
                  ? 'bg-danger/15 text-danger'
                  : isMediumRisk
                    ? 'bg-warning/15 text-warning'
                    : 'bg-success/15 text-success'
                }`}
            >
              {isHighRisk ? (
                <ShieldAlert size={22} />
              ) : isMediumRisk ? (
                <AlertTriangle size={22} />
              ) : (
                <ShieldCheck size={22} />
              )}
            </span>
            <div>
              <p className="text-xs font-bold uppercase tracking-wider text-muted">
                {guide.badgeLabel} · {scanResult.type}
              </p>
              <h3 className="mt-1 text-lg font-bold text-text">
                {isHighRisk
                  ? `High-Risk ${scanResult.type} Detected — Take Immediate Precautions`
                  : isMediumRisk
                    ? `Suspicious ${scanResult.type} — Review Signals Before Trusting`
                    : `No Active Threat Flagged — ${scanResult.type} Best Practices`}
              </h3>
              <p className="mt-1.5 text-sm leading-6 text-muted">
                Target: <span className="break-all font-mono font-semibold text-text">{scanResult.target}</span> ·
                Verdict: <span className="font-bold text-text">{scanResult.verdict}</span> ·
                Impact Level: <span className="font-bold text-text">{severityLevel}</span> ({scanResult.riskScore}/100)
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={copyIocSummary}
            className="btn-secondary shrink-0 text-xs"
          >
            {copied ? <><ClipboardCheck size={14} className="text-success" /> IOCs Copied</> : <><Copy size={14} /> Copy IOC Summary</>}
          </button>
        </div>
      </div>

      {/* Section 1: What Is Malicious (Type-Specific) */}
      <section className="rounded-xl border bg-surface p-5 sm:p-6">
        <div className="flex items-center gap-2 border-b pb-3.5">
          <ShieldAlert className="text-primary" size={20} />
          <div>
            <h4 className="font-bold text-base">1. {guide.section1Title}</h4>
            <p className="text-xs text-muted">Tailored specifically for {scanResult.type} scans with real evidence from this report</p>
          </div>
        </div>

        <p className="mt-4 text-sm leading-6 text-muted">{guide.whatIsIt}</p>

        <div className="mt-4 rounded-lg border bg-surfaceAlt/60 p-4">
          <p className="text-xs font-bold uppercase tracking-wide text-muted">
            Common {scanResult.type} Attack Patterns
          </p>
          <ul className="mt-2.5 space-y-2 text-xs leading-5 text-text">
            {guide.attackExamples.map((example) => (
              <li key={example} className="flex items-start gap-2">
                <AlertTriangle size={14} className="mt-0.5 shrink-0 text-warning" />
                <span>{example}</span>
              </li>
            ))}
          </ul>
        </div>

        <div className="mt-5 grid gap-4 lg:grid-cols-2">
          <div className="rounded-lg border bg-surface p-4">
            <p className="text-xs font-bold uppercase tracking-wide text-muted">
              Real Signals Flagged in This Scan ({flaggedFeatures.length + flaggedVendors.length})
            </p>
            {flaggedVendors.length > 0 && (
              <div className="mt-3 space-y-1.5">
                <p className="text-[11px] font-semibold text-danger">VirusTotal Vendor Detections:</p>
                <div className="flex flex-wrap gap-1.5">
                  {flaggedVendors.slice(0, 12).map((v) => (
                    <span
                      key={v.vendor}
                      className="rounded-md border border-danger/30 bg-danger/10 px-2 py-0.5 text-[11px] font-semibold text-danger"
                    >
                      {v.vendor}: {v.result || v.category}
                    </span>
                  ))}
                  {flaggedVendors.length > 12 && (
                    <span className="text-[11px] text-muted">+{flaggedVendors.length - 12} more</span>
                  )}
                </div>
              </div>
            )}

            {flaggedFeatures.length > 0 ? (
              <ul className="mt-3 space-y-2.5 text-xs">
                {flaggedFeatures.slice(0, 8).map((item) => (
                  <li key={item.name} className="rounded-lg bg-surfaceAlt p-2.5">
                    <p className="font-bold text-text">
                      {item.riskTitle} <span className="font-mono text-[10px] font-normal text-muted">({item.name})</span>
                    </p>
                    <p className="mt-1 leading-5 text-muted">{item.explanation}</p>
                  </li>
                ))}
                {flaggedFeatures.length > 8 && (
                  <li className="text-[11px] text-muted">
                    +{flaggedFeatures.length - 8} additional ML feature flags recorded in this scan.
                  </li>
                )}
              </ul>
            ) : flaggedVendors.length === 0 ? (
              <p className="mt-3 flex items-center gap-2 text-xs text-success">
                <CheckCircle2 size={15} />
                No malicious ML features or VirusTotal vendor detections were flagged for this {scanResult.type}.
              </p>
            ) : null}
          </div>

          <div className="rounded-lg border bg-surface p-4">
            <p className="text-xs font-bold uppercase tracking-wide text-muted">
              {observationsHeading}
            </p>
            {contextualObservations.length > 0 ? (
              <ul className="mt-3 space-y-2 text-xs leading-5 text-text">
                {contextualObservations.map((w) => (
                  <li key={w} className="flex items-start gap-2 rounded-lg bg-surfaceAlt p-2.5">
                    <Lock size={14} className="mt-0.5 shrink-0 text-primary" />
                    <span>{w}</span>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="mt-3 flex items-center gap-2 text-xs text-muted">
                <ShieldCheck size={15} className="text-success" />
                No notable security weaknesses were observed for this {scanResult.type} scan.
              </p>
            )}
          </div>
        </div>
      </section>

      {/* Section 2: Type-Specific Impact Analysis */}
      <section className="rounded-xl border bg-surface p-5 sm:p-6">
        <div className="flex items-center gap-2 border-b pb-3.5">
          <AlertTriangle className="text-warning" size={20} />
          <div>
            <h4 className="font-bold text-base">2. How a Malicious {scanResult.type} Affects Your System</h4>
            <p className="text-xs text-muted">{guide.section2Subtitle}</p>
          </div>
        </div>

        <div className="mt-4 grid gap-4 sm:grid-cols-2">
          {guide.impactAreas.map(({ title, icon: Icon, highRiskLevel, mediumRiskLevel, description }) => {
            const level = isHighRisk ? highRiskLevel : isMediumRisk ? mediumRiskLevel : 'Low'
            return (
              <div key={title} className="rounded-xl border bg-surfaceAlt/50 p-4">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-primarySoft text-primary">
                      <Icon size={16} />
                    </span>
                    <h5 className="text-sm font-bold text-text">{title}</h5>
                  </div>
                  <span
                    className={`rounded-full px-2.5 py-0.5 text-[10px] font-bold ${level === 'Critical' || level === 'High'
                        ? 'bg-danger/15 text-danger'
                        : level === 'Moderate'
                          ? 'bg-warning/15 text-warning'
                          : 'bg-success/15 text-success'
                      }`}
                  >
                    {level}
                  </span>
                </div>
                <p className="mt-2.5 text-xs leading-5 text-muted">{description}</p>
              </div>
            )
          })}
        </div>
      </section>

      {/* Section 3: Type-Specific Protection Checklist */}
      <section className="rounded-xl border bg-surface p-5 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b pb-3.5">
          <div className="flex items-center gap-2">
            <Shield className="text-success" size={20} />
            <div>
              <h4 className="font-bold text-base">3. How to Protect Your System from {scanResult.type} Threats</h4>
              <p className="text-xs text-muted">{guide.section3Subtitle}</p>
            </div>
          </div>
          <span className="rounded-full bg-primarySoft px-3 py-1 text-xs font-bold text-primary">
            Checklist: {completedCount}/{guide.checklist.length} done
          </span>
        </div>

        <div className="mt-4 rounded-xl border border-primary/20 bg-primarySoft/40 p-4">
          <p className="text-xs font-bold uppercase tracking-wide text-primary">
            Immediate Recommended Actions ({scanResult.type})
          </p>
          <ol className="mt-2.5 space-y-2 text-xs leading-5 text-text">
            {guide.immediateActions.map((step, idx) => (
              <li key={step} className="flex items-start gap-2.5">
                <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-primary text-[10px] font-bold text-white">
                  {idx + 1}
                </span>
                <span>{step}</span>
              </li>
            ))}
          </ol>
        </div>

        <div className="mt-5 grid gap-2.5 sm:grid-cols-2">
          {guide.checklist.map((item) => {
            const isDone = Boolean(checked[item.id])
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => toggleCheck(item.id)}
                className={`flex items-start gap-3 rounded-xl border p-3.5 text-left transition ${isDone ? 'border-success/40 bg-success/5' : 'bg-surface hover:bg-surfaceAlt/60'
                  }`}
              >
                <span
                  className={`mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-md border ${isDone
                      ? 'border-success bg-success text-white'
                      : 'border-border bg-surface text-transparent'
                    }`}
                >
                  <Check size={12} />
                </span>
                <span>
                  <span className="block text-[10px] font-bold uppercase tracking-wide text-muted">
                    {item.category}
                  </span>
                  <span className={`mt-0.5 block text-xs leading-5 ${isDone ? 'line-through text-muted' : 'text-text'}`}>
                    {item.text}
                  </span>
                </span>
              </button>
            )
          })}
        </div>
      </section>
    </div>
  )
}
