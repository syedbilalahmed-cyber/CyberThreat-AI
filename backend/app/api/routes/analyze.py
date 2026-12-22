import asyncio
import logging
import os
from typing import Optional
from urllib.parse import urlparse
from fastapi import APIRouter, Depends, File, HTTPException, UploadFile, status
from app.api.dependencies.auth import get_optional_current_user
from app.core.config import settings
from app.ml.predictor import ThreatPredictor
from app.schemas.auth import UserPublic
from app.services.scan_store import save_user_scan
from app.schemas.analyze import (
    DNSData,
    DomainIntelligenceData,
    HTTPIntelligenceData,
    IPIntelligenceData,
    SecurityHeadersData,
    TLSIntelligenceData,
    TargetAnalysisRequest,
    TargetAnalysisResponse,
    URLAnalysisRequest,
    URLAnalysisResponse,
)
from app.schemas.topology import TopologyGraphResponse
from app.services.domain_intelligence import DomainIntelligenceService
from app.services.http_service import HTTPProbeService
from app.services.ip_intelligence import IPIntelligenceService
from app.services.target_router import TargetRouterService
from app.services.tls_service import TLSService
from app.services.topology_builder import TopologyBuilderService


logger = logging.getLogger("cyberthreat.api.analyze")

router = APIRouter(tags=["Threat Analysis"])

# Initialize singleton services
predictor = ThreatPredictor()
domain_intel_service = DomainIntelligenceService()
ip_intel_service = IPIntelligenceService()
tls_service = TLSService()
http_service = HTTPProbeService()
target_router_service = TargetRouterService(
    predictor=predictor,
    domain_service=domain_intel_service,
    ip_service=ip_intel_service,
    tls_service=tls_service,
    http_service=http_service,
)


def validate_url(url: str) -> str:
    """Validate and sanitize URL input."""
    clean_url = url.strip()
    if not clean_url:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="URL field cannot be empty.",
        )

    # Basic URL structure check
    parsed = urlparse(
        clean_url if "://" in clean_url else f"http://{clean_url}"
    )
    host = parsed.netloc.split(":")[0] if ":" in parsed.netloc else parsed.netloc
    if not host and parsed.path:
        host = parsed.path.split("/")[0]

    # Validate host contains a dot (domain/IP) or is localhost
    if not host or ("." not in host and host != "localhost"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid URL or domain format: '{clean_url}'",
        )

    # Validate scheme if provided
    if parsed.scheme and parsed.scheme.lower() not in ("http", "https"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported URL scheme: '{parsed.scheme}'. Only HTTP and HTTPS are supported.",
        )

    return clean_url


@router.get(
    "/analyze/virustotal/status",
    status_code=status.HTTP_200_OK,
    summary="Check VirusTotal API Connectivity",
    description="Verifies whether the backend VirusTotal API key is valid and connected without exposing the key.",
)
async def virustotal_status() -> dict:
    """Check VirusTotal API connectivity using backend environment configuration."""
    return await target_router_service.vt_provider.check_connection()


@router.post(
    "/analyze/url",
    response_model=URLAnalysisResponse,
    status_code=status.HTTP_200_OK,
    summary="Analyze URL Phishing Threat & Domain/IP/TLS/HTTP Intelligence",
    description="Analyzes a URL using the trained GradientBoostingClassifier ML model, authoritative RDAP/DNS intelligence, real IP/ASN intelligence, live TLS handshake, and live HTTP response headers.",
)
async def analyze_url(payload: URLAnalysisRequest) -> URLAnalysisResponse:
    """Perform phishing threat inference, domain intelligence, IP intelligence, live TLS, and live HTTP probing on a URL."""
    validated_url = validate_url(payload.url)

    if not predictor.is_model_loaded or predictor.model is None:
        logger.error("ML model is not loaded or unavailable for inference")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Phishing detection ML model is currently unavailable.",
        )

    try:
        # Extract features vector
        feature_vector = predictor.feature_extractor.extract_features(validated_url)

        # Run ML inference, Domain intelligence, Live TLS handshake, and Live HTTP probe concurrently
        ml_task = asyncio.to_thread(predictor.predict, validated_url)
        intel_task = domain_intel_service.get_intelligence(validated_url)
        tls_task = tls_service.probe_tls(validated_url)
        http_task = http_service.probe_http(validated_url)

        result, intel_result, tls_raw, http_raw = await asyncio.gather(
            ml_task, intel_task, tls_task, http_task
        )

        if result.get("status") != "success":
            logger.error("Predictor failed inference for URL: %s", validated_url)
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Model inference execution failed.",
            )

        raw_prediction = result["prediction"]
        prediction_label = "phishing" if raw_prediction == -1 else "legitimate"
        model_name = (
            type(predictor.model).__name__
            if predictor.model
            else "GradientBoostingClassifier"
        )

        domain_intel_raw = intel_result.get("domain_intelligence")
        domain_intel_data = None
        if domain_intel_raw is not None:
            domain_intel_data = DomainIntelligenceData(
                domain=domain_intel_raw.get("domain", ""),
                registrar=domain_intel_raw.get("registrar"),
                registrar_id=domain_intel_raw.get("registrar_id"),
                created=domain_intel_raw.get("created"),
                updated=domain_intel_raw.get("updated"),
                expires=domain_intel_raw.get("expires"),
                domain_age_days=domain_intel_raw.get("domain_age_days"),
                status=domain_intel_raw.get("status", []),
                nameservers=domain_intel_raw.get("nameservers", []),
                dnssec=domain_intel_raw.get("dnssec"),
            )

        dns_raw = intel_result.get("dns")
        dns_data = None
        if dns_raw is not None:
            dns_data = DNSData(
                A=dns_raw.get("A", []),
                AAAA=dns_raw.get("AAAA", []),
                CNAME=dns_raw.get("CNAME", []),
                MX=dns_raw.get("MX", []),
                NS=dns_raw.get("NS", []),
                TXT=dns_raw.get("TXT", []),
                SOA=dns_raw.get("SOA", []),
                CAA=dns_raw.get("CAA", []),
            )

        ips_data = intel_result.get("ips", [])

        # Fetch IP & ASN intelligence for all resolved IPs
        ip_intel_raw = await ip_intel_service.get_ips_intelligence(ips_data)
        ip_intel_data = [
            IPIntelligenceData(
                ip=item.get("ip", ""),
                version=item.get("version", "IPv4"),
                scope=item.get("scope", "public"),
                public_intelligence_available=item.get("public_intelligence_available", True),
                ptr=item.get("ptr"),
                asn=item.get("asn"),
                organization=item.get("organization"),
                network=item.get("network"),
                country=item.get("country"),
                region=item.get("region"),
                city=item.get("city"),
                isp=item.get("isp"),
            )
            for item in ip_intel_raw
        ]

        # Parse TLS live metadata
        tls_data = None
        if tls_raw:
            tls_data = TLSIntelligenceData(
                status=tls_raw.get("status", "unreachable"),
                protocol_version=tls_raw.get("protocol_version"),
                cipher_suite=tls_raw.get("cipher_suite"),
                subject=tls_raw.get("subject"),
                common_name=tls_raw.get("common_name"),
                issuer=tls_raw.get("issuer"),
                issuer_organization=tls_raw.get("issuer_organization"),
                valid_from=tls_raw.get("valid_from"),
                valid_to=tls_raw.get("valid_to"),
                days_until_expiration=tls_raw.get("days_until_expiration"),
                is_expired=tls_raw.get("is_expired"),
                serial_number=tls_raw.get("serial_number"),
                fingerprint_sha256=tls_raw.get("fingerprint_sha256"),
                subject_alt_names=tls_raw.get("subject_alt_names", []),
                error=tls_raw.get("error"),
                source_type=tls_raw.get("source_type", "live_tls_handshake"),
                scanned_at=tls_raw.get("scanned_at", ""),
            )

        # Parse HTTP probe metadata
        http_data = None
        if http_raw:
            sec_headers_raw = http_raw.get("security_headers", {})
            sec_headers_data = SecurityHeadersData(
                strict_transport_security=sec_headers_raw.get("strict_transport_security"),
                content_security_policy=sec_headers_raw.get("content_security_policy"),
                x_frame_options=sec_headers_raw.get("x_frame_options"),
                x_content_type_options=sec_headers_raw.get("x_content_type_options"),
                referrer_policy=sec_headers_raw.get("referrer_policy"),
                permissions_policy=sec_headers_raw.get("permissions_policy"),
                cross_origin_opener_policy=sec_headers_raw.get("cross_origin_opener_policy"),
            )
            http_data = HTTPIntelligenceData(
                status=http_raw.get("status", "unreachable"),
                status_code=http_raw.get("status_code"),
                status_text=http_raw.get("status_text"),
                final_url=http_raw.get("final_url"),
                redirect_count=http_raw.get("redirect_count", 0),
                redirect_chain=http_raw.get("redirect_chain", []),
                server=http_raw.get("server"),
                content_type=http_raw.get("content_type"),
                content_length=http_raw.get("content_length"),
                response_time_ms=http_raw.get("response_time_ms"),
                security_headers=sec_headers_data,
                headers_present_count=http_raw.get("headers_present_count", 0),
                headers_missing_count=http_raw.get("headers_missing_count", 7),
                error=http_raw.get("error"),
                source_type=http_raw.get("source_type", "live_http_probe"),
                scanned_at=http_raw.get("scanned_at", ""),
            )

        logger.info(
            "Analyzed URL: %s -> %s (val=%s, phish_prob=%s, domain=%s, ips=%d, tls=%s, http=%s)",
            validated_url,
            prediction_label,
            raw_prediction,
            result.get("phishing_probability"),
            domain_intel_data.domain if domain_intel_data else "None",
            len(ips_data),
            tls_data.status if tls_data else "None",
            http_data.status_code if http_data else "None",
        )

        return URLAnalysisResponse(
            url=validated_url,
            prediction=prediction_label,
            prediction_value=raw_prediction,
            phishing_probability=result.get("phishing_probability"),
            legitimate_probability=result.get("safe_probability"),
            model=model_name,
            features_used=len(feature_vector),
            features=feature_vector,
            domain_intelligence=domain_intel_data,
            dns=dns_data,
            ips=ips_data,
            ip_intelligence=ip_intel_data,
            tls_intelligence=tls_data,
            http_intelligence=http_data,
        )

    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("Unexpected error analyzing URL '%s': %s", validated_url, exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"An error occurred while analyzing the URL: {str(exc)}",
        ) from exc


@router.post(
    "/analyze/target",
    response_model=TargetAnalysisResponse,
    status_code=status.HTTP_200_OK,
    summary="Unified Target Threat Analysis & Routing",
    description="Routes security targets (URL, Domain, IPv4/IPv6, File, Hash) according to strict architectural guidelines. ML inference is applied exclusively to URLs.",
)
async def analyze_target(
    payload: TargetAnalysisRequest,
    current_user: Optional[UserPublic] = Depends(get_optional_current_user),
) -> TargetAnalysisResponse:
    """Execute target routing and intelligence collection based on indicator type."""
    target_clean = payload.target.strip()
    if not target_clean:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Target field cannot be empty.",
        )

    try:
        raw_result = await target_router_service.analyze_target(
            target=target_clean,
            target_type=payload.type,
        )
        if current_user is not None:
            try:
                scan_id = await asyncio.to_thread(save_user_scan, current_user.id, raw_result)
                raw_result["scan_id"] = scan_id
            except Exception as save_exc:
                logger.warning("Failed persisting scan for user %s: %s", current_user.id, type(save_exc).__name__)
        return TargetAnalysisResponse(**raw_result)
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("Failed executing target routing for '%s': %s", target_clean, exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Target analysis failed: {str(exc)}",
        ) from exc


@router.post(
    "/analyze/file",
    response_model=TargetAnalysisResponse,
    status_code=status.HTTP_200_OK,
    summary="Safe Static File Threat Analysis & VirusTotal Lookup",
    description="Uploads a file for safe in-memory cryptographic hash extraction (MD5, SHA-1, SHA-256) and VirusTotal threat lookup.",
)
async def analyze_file(
    file: UploadFile = File(..., description="Target file for safe static threat analysis"),
    current_user: Optional[UserPublic] = Depends(get_optional_current_user),
) -> TargetAnalysisResponse:
    """Safely process uploaded file statically, calculate real hashes, and route through VirusTotal pipeline."""
    original_filename = file.filename or "uploaded_file"
    safe_filename = os.path.basename(original_filename.strip())
    if not safe_filename:
        safe_filename = "uploaded_file"

    try:
        content_bytes = await file.read()
    except Exception as exc:
        logger.error("Failed reading uploaded file bytes: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Failed to read uploaded file: {str(exc)}",
        ) from exc

    file_size = len(content_bytes)
    if file_size > settings.MAX_UPLOAD_SIZE_BYTES:
        max_mb = settings.MAX_UPLOAD_SIZE_BYTES / (1024 * 1024)
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds maximum allowed size of {max_mb:.0f} MB (uploaded size: {file_size / (1024 * 1024):.2f} MB).",
        )

    try:
        raw_result = await target_router_service.analyze_target(
            target=safe_filename,
            target_type="FILE",
            file_bytes=content_bytes,
        )
        if current_user is not None:
            try:
                scan_id = await asyncio.to_thread(save_user_scan, current_user.id, raw_result)
                raw_result["scan_id"] = scan_id
            except Exception as save_exc:
                logger.warning("Failed persisting file scan for user %s: %s", current_user.id, type(save_exc).__name__)
        return TargetAnalysisResponse(**raw_result)
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("Failed executing file analysis for '%s': %s", safe_filename, exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"File threat analysis failed: {str(exc)}",
        ) from exc


@router.post(
    "/analyze/topology",
    response_model=TopologyGraphResponse,
    status_code=status.HTTP_200_OK,
    summary="Normalized Threat Relationship Graph Topology",
    description="Constructs dynamic topology nodes and edges with strict source attribution from authoritative scan evidence.",
)
async def analyze_topology(payload: TargetAnalysisRequest) -> TopologyGraphResponse:
    """Analyze target and build normalized topology graph from real scan evidence."""
    target_clean = payload.target.strip()
    if not target_clean:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Target field cannot be empty.",
        )

    try:
        raw_result = await target_router_service.analyze_target(
            target=target_clean,
            target_type=payload.type,
        )
        return TopologyBuilderService.build_topology(raw_result)
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("Failed building topology for '%s': %s", target_clean, exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Topology generation failed: {str(exc)}",
        ) from exc






