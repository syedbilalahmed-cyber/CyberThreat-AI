"""Backend Service to construct normalized Threat Relationship Topology from scan data.

Data Integrity Guarantees:
- Every node and edge is extracted strictly from current scan evidence.
- Zero hardcoded nodes, edges, or demo relationships.
- Strictly attributes each node/edge to its real source (RDAP, DNS, IP Intelligence, TLS, HTTP, VirusTotal, File Analysis).
- Never infers threat verdict from topology.
"""
from typing import Any, Dict, List, Optional, Set
from app.schemas.topology import (
    SourceAttribution,
    TopologyEdge,
    TopologyGraphResponse,
    TopologyNode,
    TopologySummary,
)


class TopologyBuilderService:
    """Service generating normalized security graph structures from raw scan results."""

    @staticmethod
    def build_topology(scan_result: Dict[str, Any]) -> TopologyGraphResponse:
        """Construct normalized nodes and edges from authoritative scan evidence."""
        target_str = str(scan_result.get("target") or "unknown")
        raw_target_type = str(scan_result.get("target_type") or scan_result.get("type") or "URL").upper()
        scanned_at = str(scan_result.get("scanned_at") or scan_result.get("scannedAt") or "")

        nodes_map: Dict[str, TopologyNode] = {}
        edges_map: Dict[str, TopologyEdge] = {}

        def add_node(node: TopologyNode):
            if node.id not in nodes_map:
                nodes_map[node.id] = node

        def add_edge(edge: TopologyEdge):
            if edge.id not in edges_map:
                edges_map[edge.id] = edge

        # 1. Target Root Node
        root_type = "file" if raw_target_type == "FILE" else "hash" if raw_target_type == "HASH" else "ipv4" if raw_target_type == "IP" else "target"
        root_id = f"root_{target_str}"
        add_node(
            TopologyNode(
                id=root_id,
                type=root_type,  # type: ignore
                label=target_str,
                sublabel=f"{raw_target_type} Target",
                source="Target Input",
                category="Target Indicator",
                details={
                    "target": target_str,
                    "target_type": raw_target_type,
                    "verdict": scan_result.get("verdict"),
                    "engine": scan_result.get("engine"),
                    "scanned_at": scanned_at,
                },
            )
        )

        # ---------------------------------------------------------------------
        # A. URL & Domain Targets: DNS & RDAP
        # ---------------------------------------------------------------------
        domain_intel = scan_result.get("domain_intelligence") or scan_result.get("domainIntelligence") or {}
        dns_data = scan_result.get("dns") or {}
        ip_intel_list = scan_result.get("ip_intelligence") or scan_result.get("ipIntelligence") or []
        resolved_ips = scan_result.get("ips") or []

        domain_node_id = root_id

        # If URL and domain is resolved, connect URL -> Domain
        if raw_target_type == "URL" and domain_intel and domain_intel.get("domain"):
            d_name = str(domain_intel["domain"])
            domain_node_id = f"domain_{d_name}"
            add_node(
                TopologyNode(
                    id=domain_node_id,
                    type="domain",
                    label=d_name,
                    sublabel="Target Domain",
                    source="RDAP",
                    category="Domain & Identity",
                    details=domain_intel,
                )
            )
            add_edge(
                TopologyEdge(
                    id=f"{root_id}_to_{domain_node_id}",
                    source=root_id,
                    target=domain_node_id,
                    label="hostname",
                    source_type="RDAP",
                )
            )

        # Domain Registrar (RDAP)
        if domain_intel and domain_intel.get("registrar"):
            reg_name = str(domain_intel["registrar"])
            reg_id = f"registrar_{reg_name}"
            add_node(
                TopologyNode(
                    id=reg_id,
                    type="organization",
                    label=reg_name,
                    sublabel="Domain Registrar",
                    source="RDAP",
                    category="Registration Authority",
                    details={
                        "registrar": reg_name,
                        "registrar_id": domain_intel.get("registrar_id"),
                        "created": domain_intel.get("created"),
                        "expires": domain_intel.get("expires"),
                        "domain_age_days": domain_intel.get("domain_age_days"),
                    },
                )
            )
            add_edge(
                TopologyEdge(
                    id=f"{domain_node_id}_to_{reg_id}",
                    source=domain_node_id,
                    target=reg_id,
                    label="registered through",
                    source_type="RDAP",
                )
            )

        # Nameservers (DNS / RDAP)
        nameservers: List[str] = (dns_data.get("NS") or domain_intel.get("nameservers") or []) if isinstance(dns_data, dict) else []
        for idx, ns in enumerate(nameservers):
            if not ns or not str(ns).strip():
                continue
            clean_ns = str(ns).strip().lower().rstrip(".")
            ns_id = f"ns_{clean_ns}_{idx}"
            add_node(
                TopologyNode(
                    id=ns_id,
                    type="nameserver",
                    label=clean_ns,
                    sublabel="Authoritative Nameserver (NS)",
                    source="DNS",
                    category="DNS Infrastructure",
                    details={"nameserver": clean_ns},
                )
            )
            add_edge(
                TopologyEdge(
                    id=f"{domain_node_id}_to_{ns_id}",
                    source=domain_node_id,
                    target=ns_id,
                    label="nameserver (NS)",
                    source_type="DNS",
                )
            )

        # Mail Servers (MX)
        mx_records: List[str] = dns_data.get("MX", []) if isinstance(dns_data, dict) else []
        for idx, mx in enumerate(mx_records):
            if not mx or not str(mx).strip():
                continue
            clean_mx = str(mx).strip().lower().rstrip(".")
            mx_id = f"mx_{clean_mx}_{idx}"
            add_node(
                TopologyNode(
                    id=mx_id,
                    type="mailserver",
                    label=clean_mx,
                    sublabel="Mail Exchange (MX)",
                    source="DNS",
                    category="Mail Infrastructure",
                    details={"mailserver": clean_mx},
                )
            )
            add_edge(
                TopologyEdge(
                    id=f"{domain_node_id}_to_{mx_id}",
                    source=domain_node_id,
                    target=mx_id,
                    label="mail server (MX)",
                    source_type="DNS",
                )
            )

        # Canonical Names (CNAME)
        cname_records: List[str] = dns_data.get("CNAME", []) if isinstance(dns_data, dict) else []
        for idx, cname in enumerate(cname_records):
            if not cname or not str(cname).strip():
                continue
            clean_cname = str(cname).strip().lower().rstrip(".")
            cname_id = f"cname_{clean_cname}_{idx}"
            add_node(
                TopologyNode(
                    id=cname_id,
                    type="cname",
                    label=clean_cname,
                    sublabel="Canonical Name (CNAME)",
                    source="DNS",
                    category="DNS Alias",
                    details={"cname": clean_cname},
                )
            )
            add_edge(
                TopologyEdge(
                    id=f"{domain_node_id}_to_{cname_id}",
                    source=domain_node_id,
                    target=cname_id,
                    label="canonical name",
                    source_type="DNS",
                )
            )

        # IPv4 Address Records (A)
        a_records: List[str] = (dns_data.get("A") or (resolved_ips if raw_target_type != "IP" else [target_str])) if isinstance(dns_data, dict) else (resolved_ips or [target_str])
        for idx, ip in enumerate(a_records):
            if not ip or not str(ip).strip() or ":" in str(ip):
                continue
            clean_ip = str(ip).strip()
            ip_id = f"ip_{clean_ip}"
            add_node(
                TopologyNode(
                    id=ip_id,
                    type="ipv4",
                    label=clean_ip,
                    sublabel="IPv4 Address",
                    source="Target Input" if raw_target_type == "IP" else "DNS",
                    category="Network Address",
                    details={"ip": clean_ip, "version": "IPv4"},
                )
            )
            if domain_node_id != ip_id and domain_node_id != root_id:
                add_edge(
                    TopologyEdge(
                        id=f"{domain_node_id}_to_{ip_id}_{idx}",
                        source=domain_node_id,
                        target=ip_id,
                        label="resolves to (A)",
                        source_type="DNS",
                    )
                )
            elif raw_target_type == "URL" and domain_node_id == root_id:
                add_edge(
                    TopologyEdge(
                        id=f"{root_id}_to_{ip_id}_{idx}",
                        source=root_id,
                        target=ip_id,
                        label="resolves to (A)",
                        source_type="DNS",
                    )
                )

        # IPv6 Address Records (AAAA)
        aaaa_records: List[str] = dns_data.get("AAAA", []) if isinstance(dns_data, dict) else []
        for idx, ip6 in enumerate(aaaa_records):
            if not ip6 or not str(ip6).strip():
                continue
            clean_ip6 = str(ip6).strip()
            ip6_id = f"ip6_{clean_ip6}"
            add_node(
                TopologyNode(
                    id=ip6_id,
                    type="ipv6",
                    label=clean_ip6,
                    sublabel="IPv6 Address (AAAA)",
                    source="DNS",
                    category="Network Address",
                    details={"ip": clean_ip6, "version": "IPv6"},
                )
            )
            add_edge(
                TopologyEdge(
                    id=f"{domain_node_id}_to_{ip6_id}_{idx}",
                    source=domain_node_id,
                    target=ip6_id,
                    label="resolves to (AAAA)",
                    source_type="DNS",
                )
            )

        # ---------------------------------------------------------------------
        # B. IP Intelligence: ASN, Organization, Network, PTR, Location
        # ---------------------------------------------------------------------
        if isinstance(ip_intel_list, list):
            for intel in ip_intel_list:
                if not isinstance(intel, dict) or not intel.get("ip"):
                    continue
                ip_str = str(intel["ip"])
                ip_node_id = f"ip_{ip_str}" if f"ip_{ip_str}" in nodes_map else f"ip6_{ip_str}" if f"ip6_{ip_str}" in nodes_map else root_id

                # Update node details if exists
                if ip_node_id in nodes_map and nodes_map[ip_node_id].details is not None:
                    nodes_map[ip_node_id].details.update(intel)

                # Private scope
                if intel.get("scope") == "private" or intel.get("public_intelligence_available") is False:
                    priv_id = f"priv_scope_{ip_str}"
                    add_node(
                        TopologyNode(
                            id=priv_id,
                            type="network",
                            label="Private / Local Scope (RFC1918)",
                            sublabel="Non-Routable IP Range",
                            source="IP Intelligence",
                            category="Local Network Scope",
                            details={"ip": ip_str, "scope": "private", "note": "Public intelligence unavailable"},
                        )
                    )
                    add_edge(
                        TopologyEdge(
                            id=f"{ip_node_id}_to_{priv_id}",
                            source=ip_node_id,
                            target=priv_id,
                            label="network scope",
                            source_type="IP Intelligence",
                        )
                    )
                    continue

                # ASN Node
                asn_node_id = ""
                if intel.get("asn"):
                    asn_str = str(intel["asn"])
                    asn_node_id = f"asn_{asn_str}"
                    add_node(
                        TopologyNode(
                            id=asn_node_id,
                            type="asn",
                            label=asn_str,
                            sublabel=str(intel.get("organization") or "Autonomous System"),
                            source="IP Intelligence",
                            category="BGP Routing Authority",
                            details={"asn": asn_str, "organization": intel.get("organization"), "isp": intel.get("isp")},
                        )
                    )
                    add_edge(
                        TopologyEdge(
                            id=f"{ip_node_id}_to_{asn_node_id}",
                            source=ip_node_id,
                            target=asn_node_id,
                            label="announced by",
                            source_type="IP Intelligence",
                        )
                    )

                # Organization Node (if distinct)
                if intel.get("organization") and not asn_node_id:
                    org_str = str(intel["organization"])
                    org_id = f"org_{org_str}"
                    add_node(
                        TopologyNode(
                            id=org_id,
                            type="organization",
                            label=org_str,
                            sublabel="Operating Organization",
                            source="IP Intelligence",
                            category="Network Operator",
                            details={"organization": org_str, "isp": intel.get("isp")},
                        )
                    )
                    add_edge(
                        TopologyEdge(
                            id=f"{ip_node_id}_to_{org_id}",
                            source=ip_node_id,
                            target=org_id,
                            label="operated by",
                            source_type="IP Intelligence",
                        )
                    )

                # BGP Network CIDR Prefix
                if intel.get("network"):
                    net_str = str(intel["network"])
                    net_id = f"net_{net_str}"
                    add_node(
                        TopologyNode(
                            id=net_id,
                            type="network",
                            label=net_str,
                            sublabel="CIDR Network Route",
                            source="IP Intelligence",
                            category="BGP Prefix",
                            details={"network": net_str},
                        )
                    )
                    add_edge(
                        TopologyEdge(
                            id=f"{ip_node_id}_to_{net_id}",
                            source=ip_node_id,
                            target=net_id,
                            label="routed in (CIDR)",
                            source_type="IP Intelligence",
                        )
                    )

                # Reverse DNS (PTR)
                if intel.get("ptr"):
                    ptr_str = str(intel["ptr"])
                    ptr_id = f"ptr_{ptr_str}"
                    add_node(
                        TopologyNode(
                            id=ptr_id,
                            type="ptr",
                            label=ptr_str,
                            sublabel="Reverse DNS Pointer (PTR)",
                            source="IP Intelligence",
                            category="PTR Record",
                            details={"ptr": ptr_str, "ip": ip_str},
                        )
                    )
                    add_edge(
                        TopologyEdge(
                            id=f"{ip_node_id}_to_{ptr_id}",
                            source=ip_node_id,
                            target=ptr_id,
                            label="reverse DNS (PTR)",
                            source_type="IP Intelligence",
                        )
                    )

                # Geolocation
                if intel.get("country") or intel.get("city"):
                    loc_label = ", ".join(filter(None, [intel.get("city"), intel.get("region"), intel.get("country")]))
                    loc_id = f"loc_{loc_label}"
                    add_node(
                        TopologyNode(
                            id=loc_id,
                            type="location",
                            label=loc_label,
                            sublabel="Geographic Location",
                            source="IP Intelligence",
                            category="Geolocation",
                            details={"country": intel.get("country"), "region": intel.get("region"), "city": intel.get("city")},
                        )
                    )
                    add_edge(
                        TopologyEdge(
                            id=f"{ip_node_id}_to_{loc_id}",
                            source=ip_node_id,
                            target=loc_id,
                            label="located in",
                            source_type="IP Intelligence",
                        )
                    )

        # ---------------------------------------------------------------------
        # C. TLS Handshake & Certificate
        # ---------------------------------------------------------------------
        tls_intel = scan_result.get("tls_intelligence") or scan_result.get("tlsIntelligence") or {}
        if isinstance(tls_intel, dict) and tls_intel.get("status"):
            tls_status = str(tls_intel["status"])
            tls_id = f"tls_{target_str}"
            if tls_status == "valid":
                cert_label = str(tls_intel.get("common_name") or tls_intel.get("issuer_organization") or "TLS Certificate")
                add_node(
                    TopologyNode(
                        id=tls_id,
                        type="certificate",
                        label=cert_label,
                        sublabel=f"Issuer: {tls_intel.get('issuer_organization') or 'Valid'} · Protocol: {tls_intel.get('protocol_version') or 'TLS'}",
                        source="TLS",
                        category="X.509 Certificate",
                        details=tls_intel,
                    )
                )
                add_edge(
                    TopologyEdge(
                        id=f"{root_id}_to_{tls_id}",
                        source=root_id,
                        target=tls_id,
                        label="secured by TLS",
                        source_type="TLS",
                    )
                )
            elif tls_status != "not_applicable":
                add_node(
                    TopologyNode(
                        id=tls_id,
                        type="certificate",
                        label=f"TLS: {tls_status}",
                        sublabel=str(tls_intel.get("error") or "TLS Connection Error"),
                        source="TLS",
                        category="TLS Handshake",
                        details=tls_intel,
                    )
                )
                add_edge(
                    TopologyEdge(
                        id=f"{root_id}_to_{tls_id}",
                        source=root_id,
                        target=tls_id,
                        label="TLS status",
                        source_type="TLS",
                    )
                )

        # ---------------------------------------------------------------------
        # D. HTTP Endpoint
        # ---------------------------------------------------------------------
        http_intel = scan_result.get("http_intelligence") or scan_result.get("httpIntelligence") or {}
        if isinstance(http_intel, dict) and http_intel.get("status_code"):
            http_id = f"http_{target_str}"
            status_text = f"HTTP {http_intel['status_code']} {http_intel.get('status_text') or ''}".strip()
            server_header = f"Server: {http_intel['server']}" if http_intel.get("server") else "Live Web Server"
            add_node(
                TopologyNode(
                    id=http_id,
                    type="http_endpoint",
                    label=status_text,
                    sublabel=server_header,
                    source="HTTP",
                    category="Web Response",
                    details=http_intel,
                )
            )
            add_edge(
                TopologyEdge(
                    id=f"{root_id}_to_{http_id}",
                    source=root_id,
                    target=http_id,
                    label="HTTP endpoint",
                    source_type="HTTP",
                )
            )

        # ---------------------------------------------------------------------
        # E. File Metadata & Cryptographic Hashes
        # ---------------------------------------------------------------------
        file_meta = scan_result.get("file_metadata") or scan_result.get("fileMetadata") or {}
        if isinstance(file_meta, dict):
            for algo in ("sha256", "sha1", "md5"):
                if file_meta.get(algo):
                    h_val = str(file_meta[algo])
                    h_id = f"hash_{algo}_{h_val}"
                    add_node(
                        TopologyNode(
                            id=h_id,
                            type="hash",
                            label=h_val,
                            sublabel=f"{algo.upper()} Digest",
                            source="File Analysis",
                            category="Cryptographic Hash",
                            details={"algorithm": algo.upper(), "hash": h_val},
                        )
                    )
                    add_edge(
                        TopologyEdge(
                            id=f"{root_id}_to_{h_id}",
                            source=root_id,
                            target=h_id,
                            label=f"{algo.upper()} hash",
                            source_type="File Analysis",
                        )
                    )

        # ---------------------------------------------------------------------
        # F. VirusTotal Threat Intelligence
        # ---------------------------------------------------------------------
        vt_data = scan_result.get("virustotal")
        if isinstance(vt_data, dict) and vt_data.get("available") is True:
            vt_id = f"vt_{target_str}"
            mal_votes = int(vt_data.get("malicious_votes") or 0)
            harm_votes = int(vt_data.get("harmless_votes") or 0)
            sus_votes = int(vt_data.get("suspicious_votes") or 0)
            add_node(
                TopologyNode(
                    id=vt_id,
                    type="virustotal",
                    label=f"VirusTotal: {mal_votes} Malicious" if mal_votes > 0 else "VirusTotal: 0 Detections",
                    sublabel=f"Harmless: {harm_votes} · Suspicious: {sus_votes} · Reputation: {vt_data.get('reputation', 0)}",
                    source="VirusTotal",
                    category="Threat Intelligence Provider",
                    details=vt_data,
                )
            )
            add_edge(
                TopologyEdge(
                    id=f"{root_id}_to_{vt_id}",
                    source=root_id,
                    target=vt_id,
                    label="threat intelligence",
                    source_type="VirusTotal",
                )
            )

        nodes = list(nodes_map.values())
        edges = list(edges_map.values())

        sources: Set[SourceAttribution] = set()
        for n in nodes:
            sources.add(n.source)
        for e in edges:
            sources.add(e.source_type)

        return TopologyGraphResponse(
            target=target_str,
            target_type=raw_target_type,
            scanned_at=scanned_at,
            nodes=nodes,
            edges=edges,
            summary=TopologySummary(
                total_nodes=len(nodes),
                total_edges=len(edges),
                sources=list(sources),
            ),
        )
