/**
 * Dynamic Security Topology and Threat Graph Builder.
 * 
 * Strict Data Integrity Rules:
 * - Generates nodes and edges EXCLUSIVELY from current scan evidence.
 * - Zero hardcoded or demo relationships.
 * - Never invents ASN, DNS, organization, TLS, or reputation nodes.
 * - Strictly attributes every node and edge to its real source.
 */
import type { ScanResult } from '../types'

export type NodeType =
  | 'target'
  | 'domain'
  | 'ipv4'
  | 'ipv6'
  | 'asn'
  | 'organization'
  | 'network'
  | 'location'
  | 'nameserver'
  | 'mailserver'
  | 'cname'
  | 'ptr'
  | 'certificate'
  | 'http_endpoint'
  | 'file'
  | 'hash'
  | 'virustotal'

export type SourceAttribution =
  | 'Target Input'
  | 'RDAP'
  | 'DNS'
  | 'IP Intelligence'
  | 'VirusTotal'
  | 'TLS'
  | 'HTTP'
  | 'File Analysis'
  | 'Hash Intelligence'

export interface TopologyNode {
  id: string
  type: NodeType
  label: string
  sublabel?: string
  source: SourceAttribution
  category: string
  details?: Record<string, unknown>
  x?: number
  y?: number
}

export interface TopologyEdge {
  id: string
  source: string
  target: string
  label: string
  source_type: SourceAttribution
}

export interface TopologyGraph {
  nodes: TopologyNode[]
  edges: TopologyEdge[]
  target: string
  target_type: string
  scanned_at: string
  summary: {
    total_nodes: number
    total_edges: number
    sources: SourceAttribution[]
  }
}

export function buildThreatTopology(scan: ScanResult | Record<string, unknown> | null | undefined): TopologyGraph {
  if (!scan || !scan.target) {
    return {
      nodes: [],
      edges: [],
      target: '',
      target_type: 'Unknown',
      scanned_at: new Date().toISOString(),
      summary: { total_nodes: 0, total_edges: 0, sources: [] },
    }
  }

  const nodesMap = new Map<string, TopologyNode>()
  const edgesMap = new Map<string, TopologyEdge>()

  const addNode = (node: TopologyNode) => {
    if (!nodesMap.has(node.id)) {
      nodesMap.set(node.id, node)
    }
  }

  const addEdge = (edge: TopologyEdge) => {
    if (!edgesMap.has(edge.id)) {
      edgesMap.set(edge.id, edge)
    }
  }

  const s = scan as any
  const targetStr = String(s.target || '')
  const rawTargetType = String(s.type || s.target_type || 'URL').toUpperCase()
  const scannedAt = String(s.scannedAt || s.scanned_at || new Date().toISOString())

  // 1. Root Target Node
  const rootId = `root_${targetStr}`
  addNode({
    id: rootId,
    type: rawTargetType === 'FILE' ? 'file' : rawTargetType === 'HASH' ? 'hash' : rawTargetType === 'IP' ? 'ipv4' : 'target',
    label: targetStr,
    sublabel: `${rawTargetType} Target`,
    source: 'Target Input',
    category: 'Target Indicator',
    details: {
      target: targetStr,
      target_type: rawTargetType,
      verdict: s.verdict,
      engine: s.engine,
      scanned_at: scannedAt,
    },
  })

  // ---------------------------------------------------------------------------
  // A. URL & Domain Targets
  // ---------------------------------------------------------------------------
  const domainIntel = (s.domainIntelligence || s.domain_intelligence) as Record<string, unknown> | undefined
  const dnsData = s.dns as Record<string, string[]> | undefined
  const ipIntelList = (s.ip_intelligence || s.ipIntelligence || []) as Record<string, unknown>[]
  const resolvedIps = (s.ips || []) as string[]

  let domainNodeId = rootId

  // If URL, connect URL -> Domain if domain is present
  if (rawTargetType === 'URL' && domainIntel && domainIntel.domain) {
    domainNodeId = `domain_${domainIntel.domain}`
    addNode({
      id: domainNodeId,
      type: 'domain',
      label: String(domainIntel.domain),
      sublabel: 'Target Domain',
      source: 'RDAP',
      category: 'Domain & Identity',
      details: domainIntel,
    })
    addEdge({
      id: `${rootId}_to_${domainNodeId}`,
      source: rootId,
      target: domainNodeId,
      label: 'hostname',
      source_type: 'RDAP',
    })
  }

  // Domain Registrar (RDAP)
  if (domainIntel && domainIntel.registrar) {
    const regId = `registrar_${String(domainIntel.registrar)}`
    addNode({
      id: regId,
      type: 'organization',
      label: String(domainIntel.registrar),
      sublabel: 'Domain Registrar',
      source: 'RDAP',
      category: 'Registration Authority',
      details: {
        registrar: domainIntel.registrar,
        registrar_id: domainIntel.registrar_id,
        created: domainIntel.created,
        expires: domainIntel.expires,
        domain_age_days: domainIntel.domain_age_days,
      },
    })
    addEdge({
      id: `${domainNodeId}_to_${regId}`,
      source: domainNodeId,
      target: regId,
      label: 'registered through',
      source_type: 'RDAP',
    })
  }

  // Nameservers (DNS / RDAP)
  const nameservers: string[] = (dnsData?.NS || domainIntel?.nameservers || []) as string[]
  nameservers.forEach((ns, idx) => {
    if (!ns || !ns.trim()) return
    const cleanNs = ns.trim().toLowerCase().replace(/\.$/, '')
    const nsId = `ns_${cleanNs}_${idx}`
    addNode({
      id: nsId,
      type: 'nameserver',
      label: cleanNs,
      sublabel: 'Authoritative Nameserver (NS)',
      source: 'DNS',
      category: 'DNS Infrastructure',
      details: { nameserver: cleanNs },
    })
    addEdge({
      id: `${domainNodeId}_to_${nsId}`,
      source: domainNodeId,
      target: nsId,
      label: 'nameserver (NS)',
      source_type: 'DNS',
    })
  })

  // Mail Servers (MX)
  if (dnsData?.MX && Array.isArray(dnsData.MX)) {
    dnsData.MX.forEach((mx, idx) => {
      if (!mx || !mx.trim()) return
      const cleanMx = mx.trim().toLowerCase().replace(/\.$/, '')
      const mxId = `mx_${cleanMx}_${idx}`
      addNode({
        id: mxId,
        type: 'mailserver',
        label: cleanMx,
        sublabel: 'Mail Exchange (MX)',
        source: 'DNS',
        category: 'Mail Infrastructure',
        details: { mailserver: cleanMx },
      })
      addEdge({
        id: `${domainNodeId}_to_${mxId}`,
        source: domainNodeId,
        target: mxId,
        label: 'mail server (MX)',
        source_type: 'DNS',
      })
    })
  }

  // Canonical Names (CNAME)
  if (dnsData?.CNAME && Array.isArray(dnsData.CNAME)) {
    dnsData.CNAME.forEach((cname, idx) => {
      if (!cname || !cname.trim()) return
      const cleanCname = cname.trim().toLowerCase().replace(/\.$/, '')
      const cnameId = `cname_${cleanCname}_${idx}`
      addNode({
        id: cnameId,
        type: 'cname',
        label: cleanCname,
        sublabel: 'Canonical Name (CNAME)',
        source: 'DNS',
        category: 'DNS Alias',
        details: { cname: cleanCname },
      })
      addEdge({
        id: `${domainNodeId}_to_${cnameId}`,
        source: domainNodeId,
        target: cnameId,
        label: 'canonical name',
        source_type: 'DNS',
      })
    })
  }

  // IPv4 Address Records (A)
  const aRecords: string[] = (dnsData?.A || (rawTargetType === 'IP' ? [targetStr] : resolvedIps)) as string[]
  const ipv4Nodes = new Set<string>()

  aRecords.forEach((ip, idx) => {
    if (!ip || !ip.trim() || ip.includes(':')) return
    const cleanIp = ip.trim()
    const ipId = `ip_${cleanIp}`
    ipv4Nodes.add(ipId)
    addNode({
      id: ipId,
      type: 'ipv4',
      label: cleanIp,
      sublabel: 'IPv4 Address',
      source: rawTargetType === 'IP' ? 'Target Input' : 'DNS',
      category: 'Network Address',
      details: { ip: cleanIp, version: 'IPv4' },
    })
    if (domainNodeId !== ipId && domainNodeId !== rootId) {
      addEdge({
        id: `${domainNodeId}_to_${ipId}_${idx}`,
        source: domainNodeId,
        target: ipId,
        label: 'resolves to (A)',
        source_type: 'DNS',
      })
    } else if (rawTargetType === 'URL' && domainNodeId === rootId) {
      addEdge({
        id: `${rootId}_to_${ipId}_${idx}`,
        source: rootId,
        target: ipId,
        label: 'resolves to (A)',
        source_type: 'DNS',
      })
    }
  })

  // IPv6 Address Records (AAAA)
  if (dnsData?.AAAA && Array.isArray(dnsData.AAAA)) {
    dnsData.AAAA.forEach((ip6, idx) => {
      if (!ip6 || !ip6.trim()) return
      const cleanIp6 = ip6.trim()
      const ip6Id = `ip6_${cleanIp6}`
      addNode({
        id: ip6Id,
        type: 'ipv6',
        label: cleanIp6,
        sublabel: 'IPv6 Address (AAAA)',
        source: 'DNS',
        category: 'Network Address',
        details: { ip: cleanIp6, version: 'IPv6' },
      })
      addEdge({
        id: `${domainNodeId}_to_${ip6Id}_${idx}`,
        source: domainNodeId,
        target: ip6Id,
        label: 'resolves to (AAAA)',
        source_type: 'DNS',
      })
    })
  }

  // ---------------------------------------------------------------------------
  // B. IP Intelligence: ASN, Organization, Network, PTR, Location
  // ---------------------------------------------------------------------------
  ipIntelList.forEach(intel => {
    if (!intel || !intel.ip) return
    const ipStr = String(intel.ip)
    const ipNodeId = nodesMap.has(`ip_${ipStr}`) ? `ip_${ipStr}` : nodesMap.has(`ip6_${ipStr}`) ? `ip6_${ipStr}` : rootId

    // Update IP node details with full intel
    const existingNode = nodesMap.get(ipNodeId)
    if (existingNode) {
      existingNode.details = { ...existingNode.details, ...intel }
    }

    // Private scope indicator
    if (intel.scope === 'private' || intel.public_intelligence_available === false) {
      const privId = `priv_scope_${ipStr}`
      addNode({
        id: privId,
        type: 'network',
        label: 'Private / Local Scope (RFC1918)',
        sublabel: 'Non-Routable IP Range',
        source: 'IP Intelligence',
        category: 'Local Network Scope',
        details: { ip: ipStr, scope: 'private', note: 'Public intelligence unavailable' },
      })
      addEdge({
        id: `${ipNodeId}_to_${privId}`,
        source: ipNodeId,
        target: privId,
        label: 'network scope',
        source_type: 'IP Intelligence',
      })
      return
    }

    // ASN Node
    let asnNodeId = ''
    if (intel.asn) {
      const asnStr = String(intel.asn)
      asnNodeId = `asn_${asnStr}`
      addNode({
        id: asnNodeId,
        type: 'asn',
        label: asnStr,
        sublabel: intel.organization ? String(intel.organization) : 'Autonomous System',
        source: 'IP Intelligence',
        category: 'BGP Routing Authority',
        details: {
          asn: asnStr,
          organization: intel.organization,
          isp: intel.isp,
        },
      })
      addEdge({
        id: `${ipNodeId}_to_${asnNodeId}`,
        source: ipNodeId,
        target: asnNodeId,
        label: 'announced by',
        source_type: 'IP Intelligence',
      })
    }

    // Organization Node (if distinct from ASN)
    if (intel.organization && !asnNodeId) {
      const orgStr = String(intel.organization)
      const orgId = `org_${orgStr}`
      addNode({
        id: orgId,
        type: 'organization',
        label: orgStr,
        sublabel: 'Operating Organization',
        source: 'IP Intelligence',
        category: 'Network Operator',
        details: { organization: orgStr, isp: intel.isp },
      })
      addEdge({
        id: `${ipNodeId}_to_${orgId}`,
        source: ipNodeId,
        target: orgId,
        label: 'operated by',
        source_type: 'IP Intelligence',
      })
    }

    // BGP Network / CIDR Route
    if (intel.network) {
      const netStr = String(intel.network)
      const netId = `net_${netStr}`
      addNode({
        id: netId,
        type: 'network',
        label: netStr,
        sublabel: 'CIDR Network Route',
        source: 'IP Intelligence',
        category: 'BGP Prefix',
        details: { network: netStr },
      })
      addEdge({
        id: `${ipNodeId}_to_${netId}`,
        source: ipNodeId,
        target: netId,
        label: 'routed in (CIDR)',
        source_type: 'IP Intelligence',
      })
    }

    // Reverse DNS (PTR)
    if (intel.ptr) {
      const ptrStr = String(intel.ptr)
      const ptrId = `ptr_${ptrStr}`
      addNode({
        id: ptrId,
        type: 'ptr',
        label: ptrStr,
        sublabel: 'Reverse DNS Pointer (PTR)',
        source: 'IP Intelligence',
        category: 'PTR Record',
        details: { ptr: ptrStr, ip: ipStr },
      })
      addEdge({
        id: `${ipNodeId}_to_${ptrId}`,
        source: ipNodeId,
        target: ptrId,
        label: 'reverse DNS (PTR)',
        source_type: 'IP Intelligence',
      })
    }

    // Geographic Location
    if (intel.country || intel.city) {
      const locLabel = [intel.city, intel.region, intel.country].filter(Boolean).join(', ')
      const locId = `loc_${locLabel}`
      addNode({
        id: locId,
        type: 'location',
        label: locLabel,
        sublabel: 'Geographic Location',
        source: 'IP Intelligence',
        category: 'Geolocation',
        details: {
          country: intel.country,
          region: intel.region,
          city: intel.city,
        },
      })
      addEdge({
        id: `${ipNodeId}_to_${locId}`,
        source: ipNodeId,
        target: locId,
        label: 'located in',
        source_type: 'IP Intelligence',
      })
    }
  })

  // ---------------------------------------------------------------------------
  // C. TLS Handshake & Certificate
  // ---------------------------------------------------------------------------
  const tlsIntel = (s.tls_intelligence || s.tlsIntelligence) as Record<string, unknown> | undefined
  if (tlsIntel && tlsIntel.status) {
    const tlsStatus = String(tlsIntel.status)
    const tlsId = `tls_${targetStr}`
    if (tlsStatus === 'valid') {
      const certLabel = tlsIntel.common_name ? String(tlsIntel.common_name) : (tlsIntel.issuer_organization ? String(tlsIntel.issuer_organization) : 'TLS Certificate')
      addNode({
        id: tlsId,
        type: 'certificate',
        label: certLabel,
        sublabel: `Issuer: ${tlsIntel.issuer_organization || tlsIntel.issuer || 'Valid'} · Protocol: ${tlsIntel.protocol_version || 'TLS'}`,
        source: 'TLS',
        category: 'X.509 Certificate',
        details: tlsIntel,
      })
      addEdge({
        id: `${rootId}_to_${tlsId}`,
        source: rootId,
        target: tlsId,
        label: 'secured by TLS',
        source_type: 'TLS',
      })
    } else if (tlsStatus !== 'not_applicable') {
      addNode({
        id: tlsId,
        type: 'certificate',
        label: `TLS: ${tlsStatus}`,
        sublabel: tlsIntel.error ? String(tlsIntel.error) : 'TLS Connection Error',
        source: 'TLS',
        category: 'TLS Handshake',
        details: tlsIntel,
      })
      addEdge({
        id: `${rootId}_to_${tlsId}`,
        source: rootId,
        target: tlsId,
        label: 'TLS status',
        source_type: 'TLS',
      })
    }
  }

  // ---------------------------------------------------------------------------
  // D. HTTP Response Endpoint
  // ---------------------------------------------------------------------------
  const httpIntel = (s.http_intelligence || s.httpIntelligence) as Record<string, unknown> | undefined
  if (httpIntel && httpIntel.status_code) {
    const httpId = `http_${targetStr}`
    const statusText = `HTTP ${httpIntel.status_code} ${httpIntel.status_text || ''}`.trim()
    const serverHeader = httpIntel.server ? `Server: ${httpIntel.server}` : 'Live Web Server'
    addNode({
      id: httpId,
      type: 'http_endpoint',
      label: statusText,
      sublabel: serverHeader,
      source: 'HTTP',
      category: 'Web Response',
      details: httpIntel,
    })
    addEdge({
      id: `${rootId}_to_${httpId}`,
      source: rootId,
      target: httpId,
      label: 'HTTP endpoint',
      source_type: 'HTTP',
    })
  }

  // ---------------------------------------------------------------------------
  // E. File Metadata & Cryptographic Hashes
  // ---------------------------------------------------------------------------
  const fileMeta = (s.file_metadata || s.fileMetadata) as Record<string, unknown> | undefined
  if (fileMeta) {
    if (fileMeta.sha256) {
      const sha256Id = `hash_sha256_${String(fileMeta.sha256)}`
      addNode({
        id: sha256Id,
        type: 'hash',
        label: String(fileMeta.sha256),
        sublabel: 'SHA-256 Digest',
        source: 'File Analysis',
        category: 'Cryptographic Hash',
        details: { algorithm: 'SHA-256', hash: fileMeta.sha256 },
      })
      addEdge({
        id: `${rootId}_to_${sha256Id}`,
        source: rootId,
        target: sha256Id,
        label: 'SHA-256 hash',
        source_type: 'File Analysis',
      })
    }
    if (fileMeta.sha1) {
      const sha1Id = `hash_sha1_${String(fileMeta.sha1)}`
      addNode({
        id: sha1Id,
        type: 'hash',
        label: String(fileMeta.sha1),
        sublabel: 'SHA-1 Digest',
        source: 'File Analysis',
        category: 'Cryptographic Hash',
        details: { algorithm: 'SHA-1', hash: fileMeta.sha1 },
      })
      addEdge({
        id: `${rootId}_to_${sha1Id}`,
        source: rootId,
        target: sha1Id,
        label: 'SHA-1 hash',
        source_type: 'File Analysis',
      })
    }
    if (fileMeta.md5) {
      const md5Id = `hash_md5_${String(fileMeta.md5)}`
      addNode({
        id: md5Id,
        type: 'hash',
        label: String(fileMeta.md5),
        sublabel: 'MD5 Digest',
        source: 'File Analysis',
        category: 'Cryptographic Hash',
        details: { algorithm: 'MD5', hash: fileMeta.md5 },
      })
      addEdge({
        id: `${rootId}_to_${md5Id}`,
        source: rootId,
        target: md5Id,
        label: 'MD5 hash',
        source_type: 'File Analysis',
      })
    }
  }

  // ---------------------------------------------------------------------------
  // F. VirusTotal Threat Intelligence
  // ---------------------------------------------------------------------------
  const vtData = s.virustotal as Record<string, unknown> | undefined
  if (vtData && vtData.available === true) {
    const vtId = `vt_${targetStr}`
    const malVotes = Number(vtData.malicious_votes ?? 0)
    const susVotes = Number(vtData.suspicious_votes ?? 0)
    const harmVotes = Number(vtData.harmless_votes ?? 0)
    addNode({
      id: vtId,
      type: 'virustotal',
      label: `VirusTotal: ${malVotes > 0 ? `${malVotes} Malicious Detections` : '0 Detections'}`,
      sublabel: `Harmless: ${harmVotes} · Suspicious: ${susVotes} · Reputation: ${vtData.reputation ?? 0}`,
      source: 'VirusTotal',
      category: 'Threat Intelligence Provider',
      details: vtData,
    })
    addEdge({
      id: `${rootId}_to_${vtId}`,
      source: rootId,
      target: vtId,
      label: 'threat intelligence',
      source_type: 'VirusTotal',
    })
  }

  const nodes = Array.from(nodesMap.values())
  const edges = Array.from(edgesMap.values())

  const sourcesSet = new Set<SourceAttribution>()
  nodes.forEach(n => sourcesSet.add(n.source))
  edges.forEach(e => sourcesSet.add(e.source_type))

  return {
    nodes,
    edges,
    target: targetStr,
    target_type: rawTargetType,
    scanned_at: scannedAt,
    summary: {
      total_nodes: nodes.length,
      total_edges: edges.length,
      sources: Array.from(sourcesSet),
    },
  }
}
