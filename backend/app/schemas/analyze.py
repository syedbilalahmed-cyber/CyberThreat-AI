"""Schemas for URL threat analysis endpoints."""
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field


class URLAnalysisRequest(BaseModel):
    """Request payload for URL phishing analysis."""

    url: str = Field(
        ...,
        description="The target URL to analyze for phishing/threat indicators",
        examples=["https://example.com"],
    )


class DomainIntelligenceData(BaseModel):
    """RDAP domain registration and lifecycle metadata."""

    domain: str = Field(..., description="Target domain name or hostname")
    registrar: Optional[str] = Field(default=None, description="Domain registrar name")
    registrar_id: Optional[str] = Field(
        default=None, description="IANA Registrar ID"
    )
    created: Optional[str] = Field(
        default=None, description="Creation / registration date timestamp"
    )
    updated: Optional[str] = Field(
        default=None, description="Last updated timestamp"
    )
    expires: Optional[str] = Field(
        default=None, description="Domain expiration date timestamp"
    )
    domain_age_days: Optional[int] = Field(
        default=None, description="Calculated domain age in days"
    )
    status: List[str] = Field(
        default_factory=list, description="Domain status codes"
    )
    nameservers: List[str] = Field(
        default_factory=list, description="Authoritative nameservers"
    )
    dnssec: Optional[bool] = Field(
        default=None, description="DNSSEC delegation signed status"
    )


class DNSData(BaseModel):
    """DNS records collected for the target domain."""

    A: List[str] = Field(default_factory=list, description="IPv4 Address records")
    AAAA: List[str] = Field(default_factory=list, description="IPv6 Address records")
    CNAME: List[str] = Field(
        default_factory=list, description="Canonical Name records"
    )
    MX: List[str] = Field(default_factory=list, description="Mail Exchange records")
    NS: List[str] = Field(default_factory=list, description="Nameserver records")
    TXT: List[str] = Field(default_factory=list, description="Text records")
    SOA: List[str] = Field(
        default_factory=list, description="Start of Authority records"
    )
    CAA: List[str] = Field(
        default_factory=list, description="Certification Authority Authorization records"
    )


class IPIntelligenceData(BaseModel):
    """Real IP address, ASN, Geolocation, and PTR metadata."""

    ip: str = Field(..., description="IP address string")
    version: str = Field(..., description="IP version (IPv4 or IPv6)")
    scope: str = Field(..., description="IP scope: 'public' or 'private'")
    public_intelligence_available: bool = Field(
        default=True, description="Whether public IP intelligence is available"
    )
    ptr: Optional[str] = Field(
        default=None, description="Reverse DNS pointer record (PTR)"
    )
    asn: Optional[str] = Field(
        default=None, description="Autonomous System Number (e.g. AS15169)"
    )
    organization: Optional[str] = Field(
        default=None, description="Autonomous system or registered organization name"
    )
    network: Optional[str] = Field(
        default=None, description="BGP network route / CIDR prefix"
    )
    country: Optional[str] = Field(
        default=None, description="Geographic country name"
    )
    region: Optional[str] = Field(
        default=None, description="Geographic region / state name"
    )
    city: Optional[str] = Field(
        default=None, description="Geographic city name"
    )
    isp: Optional[str] = Field(
        default=None, description="Internet Service Provider name"
    )


class TLSIntelligenceData(BaseModel):
    """Authoritative TLS handshake and peer X.509 certificate metadata from live connection."""

    connection_success: bool = Field(default=False, description="Whether the live TLS connection was successful")
    status: str = Field(..., description="TLS status ('valid', 'expired', 'ssl_error', 'timeout', 'connection_refused', 'unreachable', 'not_applicable')")
    tls_version: Optional[str] = Field(default=None, description="Negotiated TLS protocol version (e.g. TLSv1.3)")
    protocol_version: Optional[str] = Field(default=None, description="Alias for tls_version")
    cipher_suite: Optional[str] = Field(default=None, description="Negotiated cipher suite name")
    certificate_subject: Optional[str] = Field(default=None, description="X.509 certificate subject DN")
    subject: Optional[str] = Field(default=None, description="Alias for certificate_subject")
    common_name: Optional[str] = Field(default=None, description="Certificate Common Name (CN)")
    certificate_issuer: Optional[str] = Field(default=None, description="X.509 certificate issuer DN")
    issuer: Optional[str] = Field(default=None, description="Alias for certificate_issuer")
    issuer_organization: Optional[str] = Field(default=None, description="Certificate issuer organization name")
    valid_from: Optional[str] = Field(default=None, description="Certificate validity start timestamp (ISO 8601)")
    valid_until: Optional[str] = Field(default=None, description="Certificate expiration timestamp (ISO 8601)")
    valid_to: Optional[str] = Field(default=None, description="Alias for valid_until")
    days_remaining: Optional[int] = Field(default=None, description="Days remaining until expiration")
    days_until_expiration: Optional[int] = Field(default=None, description="Alias for days_remaining")
    hostname_match: Optional[bool] = Field(default=None, description="Whether certificate SAN/CN matches target hostname")
    certificate_expired: Optional[bool] = Field(default=None, description="Whether the certificate is currently expired")
    is_expired: Optional[bool] = Field(default=None, description="Alias for certificate_expired")
    certificate_error: Optional[str] = Field(default=None, description="Specific TLS error message if handshake failed")
    error: Optional[str] = Field(default=None, description="Alias for certificate_error")
    serial_number: Optional[str] = Field(default=None, description="Certificate serial number in hexadecimal")
    fingerprint_sha256: Optional[str] = Field(default=None, description="SHA-256 certificate fingerprint hex")
    subject_alt_names: List[str] = Field(default_factory=list, description="Subject Alternative Names (SANs)")
    source: str = Field(default="TLS Live Connection", description="Authoritative data source attribution")
    source_type: str = Field(default="live_tls_handshake", description="Source metadata collector type")
    scan_timestamp: str = Field(..., description="ISO 8601 timestamp when live TLS handshake was performed")
    scanned_at: str = Field(..., description="Alias for scan_timestamp")


class SecurityHeadersData(BaseModel):
    """Observed HTTP response security headers."""

    strict_transport_security: Optional[str] = Field(default=None, description="HSTS header value")
    content_security_policy: Optional[str] = Field(default=None, description="CSP header value")
    x_frame_options: Optional[str] = Field(default=None, description="X-Frame-Options header value")
    x_content_type_options: Optional[str] = Field(default=None, description="X-Content-Type-Options header value")
    referrer_policy: Optional[str] = Field(default=None, description="Referrer-Policy header value")
    permissions_policy: Optional[str] = Field(default=None, description="Permissions-Policy header value")
    cross_origin_opener_policy: Optional[str] = Field(default=None, description="COOP header value")


class HTTPIntelligenceData(BaseModel):
    """Live HTTP connection and response header metadata from live request."""

    initial_url: str = Field(..., description="Initial target URL before request")
    final_url: Optional[str] = Field(default=None, description="Final resolved URL after following redirects")
    status: str = Field(..., description="HTTP probe status ('reachable', 'timeout', 'connection_failed', 'error')")
    status_code: Optional[int] = Field(default=None, description="Actual HTTP response status code")
    status_text: Optional[str] = Field(default=None, description="HTTP status reason phrase (e.g. 'OK')")
    redirect_count: int = Field(default=0, description="Total count of intermediate redirects observed")
    redirect_chain: List[str] = Field(default_factory=list, description="Ordered list of redirected URLs")
    server: Optional[str] = Field(default=None, description="Actual Server banner header")
    content_type: Optional[str] = Field(default=None, description="Content-Type response header")
    content_length: Optional[int] = Field(default=None, description="Content-Length in bytes")
    response_time_ms: Optional[float] = Field(default=None, description="Round-trip response latency in milliseconds")
    hsts: Optional[str] = Field(default=None, description="HSTS header value")
    csp: Optional[str] = Field(default=None, description="CSP header value")
    x_frame_options: Optional[str] = Field(default=None, description="X-Frame-Options header value")
    x_content_type_options: Optional[str] = Field(default=None, description="X-Content-Type-Options header value")
    referrer_policy: Optional[str] = Field(default=None, description="Referrer-Policy header value")
    security_headers: SecurityHeadersData = Field(default_factory=SecurityHeadersData)
    headers_present_count: int = Field(default=0, description="Count of active security headers")
    headers_missing_count: int = Field(default=7, description="Count of missing recommended security headers")
    timeout_or_error: Optional[str] = Field(default=None, description="Specific error/timeout message if request failed")
    error: Optional[str] = Field(default=None, description="Alias for timeout_or_error")
    source: str = Field(default="HTTP Live Response", description="Authoritative data source attribution")
    source_type: str = Field(default="live_http_probe", description="Source metadata collector type")
    scan_timestamp: str = Field(..., description="ISO 8601 timestamp when live HTTP probe was performed")
    scanned_at: str = Field(..., description="Alias for scan_timestamp")


class URLAnalysisResponse(BaseModel):
    """Response payload containing real ML model prediction, probability metrics, domain, IP, TLS, and HTTP intelligence."""

    url: str = Field(..., description="The analyzed URL")
    prediction: Literal["legitimate", "phishing"] = Field(
        ..., description="Classification result ('legitimate' or 'phishing')"
    )
    prediction_value: int = Field(
        ...,
        description="Raw model class prediction value (1 for legitimate, -1 for phishing)",
    )
    phishing_probability: Optional[float] = Field(
        ..., description="Calculated probability that the URL is phishing"
    )
    legitimate_probability: Optional[float] = Field(
        ..., description="Calculated probability that the URL is legitimate"
    )
    model: str = Field(
        ..., description="Identifier of the trained machine learning model"
    )
    features_used: int = Field(
        ..., description="Total count of features used for inference"
    )
    features: List[int] = Field(
        ..., description="Extracted 30-feature vector for debugging"
    )
    domain_intelligence: Optional[DomainIntelligenceData] = Field(
        default=None, description="Real authoritative RDAP domain intelligence"
    )
    dns: Optional[DNSData] = Field(
        default=None, description="Real public DNS record query results"
    )
    ips: List[str] = Field(
        default_factory=list, description="Resolved IP addresses (IPv4 & IPv6)"
    )
    ip_intelligence: List[IPIntelligenceData] = Field(
        default_factory=list, description="Real IP, ASN, Geolocation, and PTR intelligence"
    )
    tls_intelligence: Optional[TLSIntelligenceData] = Field(
        default=None, description="Live authoritative TLS handshake and certificate intelligence"
    )
    http_intelligence: Optional[HTTPIntelligenceData] = Field(
        default=None, description="Live observed HTTP connection and response header intelligence"
    )


class VirusTotalIntelligenceData(BaseModel):
    """Normalized VirusTotal intelligence schema."""

    provider: str = Field(default="VirusTotal", description="Provider identifier")
    status: str = Field(
        ...,
        description="Provider status ('not_configured', 'connected', 'invalid_key', 'rate_limited', 'quota_unavailable', 'unavailable', 'available')",
    )
    available: bool = Field(default=False, description="Whether live VT data was retrieved")
    error: Optional[str] = Field(default=None, description="Provider status details")
    malicious_votes: Optional[int] = Field(default=None, description="Malicious vendor count")
    suspicious_votes: Optional[int] = Field(default=None, description="Suspicious vendor count")
    harmless_votes: Optional[int] = Field(default=None, description="Harmless vendor count")
    undetected_votes: Optional[int] = Field(default=None, description="Undetected vendor count")
    total_votes: Optional[int] = Field(default=None, description="Total vendors reported")
    reputation: Optional[int] = Field(default=None, description="Reputation score")
    permalink: Optional[str] = Field(default=None, description="Link to online report")
    key_slot_used: Optional[str] = Field(default=None, description="Non-sensitive active key slot (key_1, key_2)")
    key_credits_used: Optional[int] = Field(default=None, description="Credits used today on the active key slot")
    key_credit_limit: Optional[int] = Field(default=None, description="Configured credit limit per key")
    all_keys_exhausted: Optional[bool] = Field(default=False, description="True when all configured keys are exhausted")
    raw_data: Optional[Dict[str, Any]] = Field(default=None, description="Real VT v3 report attributes and vendor results")


class FileMetadataData(BaseModel):
    """File metadata and cryptographic hash analysis."""

    filename: str = Field(..., description="File name")
    extension: Optional[str] = Field(default=None, description="File extension")
    mime_type: Optional[str] = Field(default=None, description="MIME content type")
    size_bytes: Optional[int] = Field(default=None, description="File size in bytes")
    md5: Optional[str] = Field(default=None, description="MD5 hash")
    sha1: Optional[str] = Field(default=None, description="SHA-1 hash")
    sha256: Optional[str] = Field(default=None, description="SHA-256 hash")


class HashIntelligenceData(BaseModel):
    """Hash format and validation metadata."""

    hash: str = Field(..., description="Cryptographic hash string")
    algorithm: str = Field(..., description="Detected algorithm (MD5, SHA1, SHA256, Unknown)")
    is_valid: bool = Field(..., description="Whether the hash format is strictly valid")
    length: int = Field(..., description="Character length of the hash")


class MLPredictionData(BaseModel):
    """Machine learning threat classification output (URL target type ONLY)."""

    prediction: Literal["legitimate", "phishing"] = Field(..., description="Classification label")
    prediction_value: int = Field(..., description="Raw model class (1 or -1)")
    phishing_probability: Optional[float] = Field(default=None, description="Phishing probability")
    legitimate_probability: Optional[float] = Field(default=None, description="Legitimate probability")
    model: str = Field(..., description="ML model identifier")
    features_used: int = Field(..., description="Feature count evaluated")
    features: List[int] = Field(default_factory=list, description="Extracted feature vector")


class TargetAnalysisRequest(BaseModel):
    """Universal target analysis request payload."""

    target: str = Field(..., description="Security indicator (URL, Domain, IP, File name/hash, or Hash)")
    type: Optional[Literal["URL", "DOMAIN", "IP", "FILE", "HASH"]] = Field(
        default=None, description="Optional indicator type hint"
    )


class TargetAnalysisResponse(BaseModel):
    """Universal target analysis response payload adhering to strict routing and fallback rules."""

    scan_id: Optional[str] = Field(
        default=None, description="Persisted MongoDB scan ID when saved to the authenticated user's account"
    )
    target: str = Field(..., description="The analyzed target")
    target_type: Literal["URL", "DOMAIN", "IP", "FILE", "HASH"] = Field(..., description="Resolved target indicator type")
    scanned_at: str = Field(..., description="Timestamp of scan execution")
    engine: str = Field(..., description="Primary analysis engine for this target type")
    verdict: Literal["Malicious", "Suspicious", "Clean", "Unknown"] = Field(..., description="Overall threat verdict")
    provider_attempted: Optional[str] = Field(
        default=None, description="Primary provider attempted for this target (e.g. 'VirusTotal' or 'ML Classifier')"
    )
    provider_status: Optional[str] = Field(
        default=None, description="Provider status ('available', 'not_configured', 'invalid_key', 'rate_limited', 'quota_unavailable', 'unavailable')"
    )
    provider_used: Optional[str] = Field(
        default=None, description="Actual provider or intelligence source used for output"
    )
    fallback_reason: Optional[str] = Field(
        default=None, description="Reason for fallback to open-source intelligence if primary provider was unavailable"
    )
    ml_prediction: Optional[MLPredictionData] = Field(
        default=None, description="ML prediction data (Present for URL ONLY, null for Domain/IP/File/Hash)"
    )
    virustotal: Optional[VirusTotalIntelligenceData] = Field(
        default=None, description="VirusTotal provider response (null for URL, populated for Domain/IP/File/Hash)"
    )
    domain_intelligence: Optional[DomainIntelligenceData] = Field(
        default=None, description="Authoritative RDAP domain registration intelligence"
    )
    dns: Optional[DNSData] = Field(
        default=None, description="Public DNS resolution records"
    )
    ips: List[str] = Field(
        default_factory=list, description="Resolved IP addresses"
    )
    ip_intelligence: List[IPIntelligenceData] = Field(
        default_factory=list, description="IP, ASN, Geolocation, and PTR intelligence"
    )
    tls_intelligence: Optional[TLSIntelligenceData] = Field(
        default=None, description="Live authoritative TLS handshake and certificate intelligence"
    )
    http_intelligence: Optional[HTTPIntelligenceData] = Field(
        default=None, description="Live observed HTTP connection and response header intelligence"
    )
    file_metadata: Optional[FileMetadataData] = Field(
        default=None, description="File metadata and cryptographic hashes"
    )
    hash_intelligence: Optional[HashIntelligenceData] = Field(
        default=None, description="Cryptographic hash analysis"
    )



