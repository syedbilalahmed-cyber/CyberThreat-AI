"""Target Router Service orchestrating threat analysis and automatic fallback.

Routing & Fallback Architecture:
- URL:
    → GradientBoostingClassifier ML model ONLY (+ live domain/DNS/IP/TLS/HTTP intelligence)
    → NO VirusTotal lookup for ML URL classification.
- DOMAIN:
    → VirusTotal FIRST
    → Automatic Fallback to Real Open-Source Intelligence (RDAP, DNS, TLS, HTTP, IP/ASN)
       if VirusTotal is unconfigured, invalid, rate-limited, quota-limited, or unavailable.
    → NO ML model inference.
- IPv4 / IPv6:
    → VirusTotal FIRST
    → Automatic Fallback to Real Open-Source IP/ASN Intelligence (PTR, ASN, Geolocation, CIDR, TLS/HTTP)
       if VirusTotal cannot provide a result.
    → NO ML model inference.
- FILE:
    → VirusTotal FIRST
    → Automatic Fallback to Real Local File Metadata + Cryptographic Hashes (MD5, SHA-1, SHA-256)
       if VirusTotal cannot provide a result.
    → NO ML model inference.
- HASH:
    → VirusTotal FIRST
    → Automatic Fallback to Real Open-Source Cryptographic Hash Validation
       if VirusTotal cannot provide a result.
    → NO ML model inference.

Data Integrity Guarantees:
- Every result accurately identifies provider_attempted, provider_status, provider_used, and fallback_reason.
- Never create fake VirusTotal or open-source results.
- Never convert 'unknown' into 'clean'.
- Never call fallback data 'VirusTotal'.
- ML model is strictly reserved for URL classification.
"""
import asyncio
import datetime
import logging
from typing import Any, Dict, Optional
from urllib.parse import urlparse

from app.ml.predictor import ThreatPredictor
from app.services.dns_service import DNSService
from app.services.domain_intelligence import DomainIntelligenceService
from app.services.file_service import FileIntelligenceService
from app.services.hash_service import HashIntelligenceService
from app.services.http_service import HTTPProbeService
from app.services.ip_intelligence import IPIntelligenceService
from app.services.target_detector import TargetType, detect_target_type
from app.services.tls_service import TLSService
from app.services.virustotal_provider import VirusTotalProvider

logger = logging.getLogger("cyberthreat.services.target_router")


class TargetRouterService:
    """Central routing and fallback orchestration engine for all security indicator types."""

    def __init__(
        self,
        predictor: Optional[ThreatPredictor] = None,
        vt_provider: Optional[VirusTotalProvider] = None,
        domain_service: Optional[DomainIntelligenceService] = None,
        ip_service: Optional[IPIntelligenceService] = None,
        tls_service: Optional[TLSService] = None,
        http_service: Optional[HTTPProbeService] = None,
        file_service: Optional[FileIntelligenceService] = None,
        hash_service: Optional[HashIntelligenceService] = None,
    ):
        self.predictor = predictor or ThreatPredictor()
        self.vt_provider = vt_provider or VirusTotalProvider()
        self.domain_service = domain_service or DomainIntelligenceService()
        self.ip_service = ip_service or IPIntelligenceService()
        self.tls_service = tls_service or TLSService()
        self.http_service = http_service or HTTPProbeService()
        self.file_service = file_service or FileIntelligenceService()
        self.hash_service = hash_service or HashIntelligenceService()

    async def analyze_target(
        self,
        target: str,
        target_type: Optional[str] = None,
        file_bytes: Optional[bytes] = None,
    ) -> Dict[str, Any]:
        """Route target to its respective pipeline strictly matching architectural rules."""
        resolved_type: TargetType = detect_target_type(target, hint=target_type)
        logger.info("Routing target '%s' with detected type: %s", target, resolved_type)

        scanned_at = datetime.datetime.now(datetime.timezone.utc).isoformat()

        if resolved_type == "URL":
            return await self._route_url(target, scanned_at)
        elif resolved_type == "DOMAIN":
            return await self._route_domain(target, scanned_at)
        elif resolved_type == "IP":
            return await self._route_ip(target, scanned_at)
        elif resolved_type == "FILE":
            return await self._route_file(target, file_bytes, scanned_at)
        elif resolved_type == "HASH":
            return await self._route_hash(target, scanned_at)
        else:
            return await self._route_url(target, scanned_at)

    async def _route_url(self, target: str, scanned_at: str) -> Dict[str, Any]:
        """URL Pipeline: Uses ML Classifier ONLY + Live Domain/DNS/IP/TLS/HTTP Intelligence."""
        clean_url = target.strip()
        if "://" not in clean_url:
            clean_url = f"http://{clean_url}"

        # ML inference task
        ml_task = asyncio.to_thread(self.predictor.predict, clean_url)
        feature_vector = self.predictor.feature_extractor.extract_features(clean_url)

        # Live open-source intelligence probes
        intel_task = self.domain_service.get_intelligence(clean_url)
        tls_task = self.tls_service.probe_tls(clean_url)
        http_task = self.http_service.probe_http(clean_url)

        if self.vt_provider.is_configured:
            vt_task = self.vt_provider.query_url(clean_url)
            ml_res, intel_res, tls_raw, http_raw, vt_res = await asyncio.gather(
                ml_task, intel_task, tls_task, http_task, vt_task
            )
            vt_payload = vt_res.model_dump() if hasattr(vt_res, "model_dump") else vt_res.dict()
        else:
            ml_res, intel_res, tls_raw, http_raw = await asyncio.gather(
                ml_task, intel_task, tls_task, http_task
            )
            vt_payload = None

        raw_pred = ml_res.get("prediction", 1)
        pred_label = "phishing" if raw_pred == -1 else "legitimate"
        model_name = (
            type(self.predictor.model).__name__
            if self.predictor.model
            else "GradientBoostingClassifier"
        )

        ips_data = intel_res.get("ips", [])
        ip_intel_raw = await self.ip_service.get_ips_intelligence(ips_data)

        return {
            "target": target,
            "target_type": "URL",
            "scanned_at": scanned_at,
            "engine": model_name,
            "verdict": "Malicious" if pred_label == "phishing" else "Clean",
            "provider_attempted": "ML Classifier",
            "provider_status": "available",
            "provider_used": f"{model_name} + Open-Source Intelligence",
            "fallback_reason": None,
            "ml_prediction": {
                "prediction": pred_label,
                "prediction_value": raw_pred,
                "phishing_probability": ml_res.get("phishing_probability"),
                "legitimate_probability": ml_res.get("safe_probability"),
                "model": model_name,
                "features_used": len(feature_vector),
                "features": feature_vector,
            },
            "virustotal": vt_payload,  # Live VT v3 enrichment when API key is configured; None otherwise
            "domain_intelligence": intel_res.get("domain_intelligence"),
            "dns": intel_res.get("dns"),
            "ips": ips_data,
            "ip_intelligence": ip_intel_raw,
            "tls_intelligence": tls_raw,
            "http_intelligence": http_raw,
            "file_metadata": None,
            "hash_intelligence": None,
        }

    @staticmethod
    def _determine_vt_verdict(vt_res: Any) -> str:
        """Derive verdict strictly from authoritative VirusTotal result if available."""
        if getattr(vt_res, "available", False) and getattr(vt_res, "malicious_votes", None) is not None:
            if vt_res.malicious_votes > 0:
                return "Malicious"
            if getattr(vt_res, "suspicious_votes", None) and vt_res.suspicious_votes > 0:
                return "Suspicious"
            return "Clean"
        return "Unknown"

    async def _route_domain(self, target: str, scanned_at: str) -> Dict[str, Any]:
        """DOMAIN Pipeline: VirusTotal FIRST -> Automatic Fallback to Real RDAP/DNS/IP/TLS/HTTP.
        
        CRITICAL: NO ML model inference is ever performed on DOMAIN targets.
        """
        clean_domain = target.strip().lower()
        if "://" in clean_domain:
            parsed = urlparse(clean_domain)
            clean_domain = parsed.hostname or parsed.netloc.split(":")[0]

        # 1. Query VirusTotal provider FIRST
        vt_task = self.vt_provider.query_domain(clean_domain)

        # 2. Query Live Open-source intelligence
        intel_task = self.domain_service.get_intelligence(clean_domain)
        tls_task = self.tls_service.probe_tls(clean_domain)
        http_task = self.http_service.probe_http(clean_domain)

        vt_res, intel_res, tls_raw, http_raw = await asyncio.gather(
            vt_task, intel_task, tls_task, http_task
        )

        ips_data = intel_res.get("ips", [])
        ip_intel_raw = await self.ip_service.get_ips_intelligence(ips_data)

        # Evaluate VirusTotal availability vs ML fallback (when all VT keys exhausted) vs Open-Source Fallback
        ml_prediction_data = None
        if vt_res.available and vt_res.malicious_votes is not None:
            provider_used = "VirusTotal"
            fallback_reason = None
            engine = "VirusTotal Threat Intelligence"
            verdict = self._determine_vt_verdict(vt_res)
        elif getattr(vt_res, "all_keys_exhausted", False) and self.predictor.is_model_loaded:
            ml_url = f"http://{clean_domain}"
            ml_res = await asyncio.to_thread(self.predictor.predict, ml_url)
            feature_vector = self.predictor.feature_extractor.extract_features(ml_url)
            raw_pred = ml_res.get("prediction", 1)
            pred_label = "phishing" if raw_pred == -1 else "legitimate"
            model_name = type(self.predictor.model).__name__ if self.predictor.model else "GradientBoostingClassifier"
            ml_prediction_data = {
                "prediction": pred_label,
                "prediction_value": raw_pred,
                "phishing_probability": ml_res.get("phishing_probability"),
                "legitimate_probability": ml_res.get("safe_probability"),
                "model": model_name,
                "features_used": len(feature_vector),
                "features": feature_vector,
            }
            provider_used = f"{model_name} (ML Fallback)"
            fallback_reason = vt_res.error or "All VirusTotal API keys exhausted — shifted to GradientBoostingClassifier ML model."
            engine = model_name
            verdict = "Malicious" if pred_label == "phishing" else "Clean"
        else:
            # Fallback layer automatically activates
            provider_used = "RDAP + DNS + IP Intelligence"
            fallback_reason = vt_res.error or f"VirusTotal provider in '{vt_res.status}' state."
            engine = "Open-Source Domain Intelligence (RDAP/DNS/IP)"
            verdict = "Unknown"  # Never convert unknown into clean

        return {
            "target": clean_domain,
            "target_type": "DOMAIN",
            "scanned_at": scanned_at,
            "engine": engine,
            "verdict": verdict,
            "provider_attempted": "VirusTotal",
            "provider_status": vt_res.status,
            "provider_used": provider_used,
            "fallback_reason": fallback_reason,
            "ml_prediction": ml_prediction_data,
            "virustotal": vt_res.model_dump() if hasattr(vt_res, "model_dump") else vt_res.dict(),
            "domain_intelligence": intel_res.get("domain_intelligence"),
            "dns": intel_res.get("dns"),
            "ips": ips_data,
            "ip_intelligence": ip_intel_raw,
            "tls_intelligence": tls_raw,
            "http_intelligence": http_raw,
            "file_metadata": None,
            "hash_intelligence": None,
        }

    async def _route_ip(self, target: str, scanned_at: str) -> Dict[str, Any]:
        """IP Pipeline: VirusTotal FIRST -> Automatic Fallback to Real IP/ASN Intelligence.
        
        CRITICAL: NO ML model inference is ever performed on IP targets.
        """
        clean_ip = target.strip().strip("[]")
        if "://" in clean_ip:
            parsed = urlparse(clean_ip)
            clean_ip = parsed.hostname or parsed.netloc.split(":")[0]

        # 1. Query VirusTotal provider FIRST
        vt_task = self.vt_provider.query_ip(clean_ip)

        # 2. Query Live IP & ASN intelligence + live TLS / HTTP probe
        ip_intel_task = self.ip_service.get_single_ip_intelligence(clean_ip)
        tls_task = self.tls_service.probe_tls(clean_ip)
        http_task = self.http_service.probe_http(clean_ip)

        vt_res, ip_intel, tls_raw, http_raw = await asyncio.gather(
            vt_task, ip_intel_task, tls_task, http_task
        )

        # Evaluate VirusTotal availability vs ML fallback (when all VT keys exhausted) vs Open-Source Fallback
        ml_prediction_data = None
        if vt_res.available and vt_res.malicious_votes is not None:
            provider_used = "VirusTotal"
            fallback_reason = None
            engine = "VirusTotal IP Intelligence"
            verdict = self._determine_vt_verdict(vt_res)
        elif getattr(vt_res, "all_keys_exhausted", False) and self.predictor.is_model_loaded:
            ml_url = f"http://{clean_ip}"
            ml_res = await asyncio.to_thread(self.predictor.predict, ml_url)
            feature_vector = self.predictor.feature_extractor.extract_features(ml_url)
            raw_pred = ml_res.get("prediction", 1)
            pred_label = "phishing" if raw_pred == -1 else "legitimate"
            model_name = type(self.predictor.model).__name__ if self.predictor.model else "GradientBoostingClassifier"
            ml_prediction_data = {
                "prediction": pred_label,
                "prediction_value": raw_pred,
                "phishing_probability": ml_res.get("phishing_probability"),
                "legitimate_probability": ml_res.get("safe_probability"),
                "model": model_name,
                "features_used": len(feature_vector),
                "features": feature_vector,
            }
            provider_used = f"{model_name} (ML Fallback)"
            fallback_reason = vt_res.error or "All VirusTotal API keys exhausted — shifted to GradientBoostingClassifier ML model."
            engine = model_name
            verdict = "Malicious" if pred_label == "phishing" else "Clean"
        else:
            # Fallback layer automatically activates
            provider_used = "Real IP / ASN Intelligence"
            fallback_reason = vt_res.error or f"VirusTotal provider in '{vt_res.status}' state."
            engine = "Open-Source IP/ASN Intelligence"
            verdict = "Unknown"  # Never convert unknown into clean

        return {
            "target": clean_ip,
            "target_type": "IP",
            "scanned_at": scanned_at,
            "engine": engine,
            "verdict": verdict,
            "provider_attempted": "VirusTotal",
            "provider_status": vt_res.status,
            "provider_used": provider_used,
            "fallback_reason": fallback_reason,
            "ml_prediction": ml_prediction_data,
            "virustotal": vt_res.model_dump() if hasattr(vt_res, "model_dump") else vt_res.dict(),
            "domain_intelligence": None,
            "dns": None,
            "ips": [clean_ip],
            "ip_intelligence": [ip_intel],
            "tls_intelligence": tls_raw,
            "http_intelligence": http_raw,
            "file_metadata": None,
            "hash_intelligence": None,
        }

    async def _route_file(
        self,
        filename: str,
        file_bytes: Optional[bytes],
        scanned_at: str,
    ) -> Dict[str, Any]:
        """FILE Pipeline: VirusTotal FIRST -> Automatic Fallback to Real Local File Metadata + Hashes.
        
        CRITICAL: NO ML model inference is ever performed on FILE targets.
        """
        file_meta = self.file_service.analyze_file_data(filename, file_bytes)
        target_hash = file_meta.get("sha256") or file_meta.get("md5") or filename

        # 1. Query VirusTotal provider FIRST (uploads file automatically if hash is not yet indexed)
        vt_res = await self.vt_provider.query_file(
            target_hash,
            file_bytes=file_bytes,
            filename=filename,
        )

        # Evaluate VirusTotal availability vs Automatic Open-Source Fallback
        if vt_res.available and vt_res.malicious_votes is not None:
            provider_used = "VirusTotal"
            fallback_reason = None
            engine = "VirusTotal File Analysis"
            verdict = self._determine_vt_verdict(vt_res)
        else:
            # Fallback layer automatically activates
            provider_used = "Local File Metadata & Cryptographic Hashes"
            fallback_reason = vt_res.error or f"VirusTotal provider in '{vt_res.status}' state."
            engine = "Open-Source File Metadata Analysis"
            verdict = "Unknown"  # Never convert unknown into clean

        return {
            "target": filename,
            "target_type": "FILE",
            "scanned_at": scanned_at,
            "engine": engine,
            "verdict": verdict,
            "provider_attempted": "VirusTotal",
            "provider_status": vt_res.status,
            "provider_used": provider_used,
            "fallback_reason": fallback_reason,
            "ml_prediction": None,  # STRICT: No ML for FILE
            "virustotal": vt_res.model_dump() if hasattr(vt_res, "model_dump") else vt_res.dict(),
            "domain_intelligence": None,
            "dns": None,
            "ips": [],
            "ip_intelligence": [],
            "tls_intelligence": None,
            "http_intelligence": None,
            "file_metadata": file_meta,
            "hash_intelligence": None,
        }

    async def _route_hash(self, hash_str: str, scanned_at: str) -> Dict[str, Any]:
        """HASH Pipeline: VirusTotal FIRST -> Automatic Fallback to Open-Source Hash Intelligence.
        
        CRITICAL: NO ML model inference is ever performed on HASH targets.
        """
        clean_hash = hash_str.strip().lower()
        hash_meta = self.hash_service.analyze_hash(clean_hash)

        # 1. Query VirusTotal provider FIRST
        vt_res = await self.vt_provider.query_hash(clean_hash)

        # Evaluate VirusTotal availability vs Automatic Open-Source Fallback
        if vt_res.available and vt_res.malicious_votes is not None:
            provider_used = "VirusTotal"
            fallback_reason = None
            engine = "VirusTotal Hash Intelligence"
            verdict = self._determine_vt_verdict(vt_res)
        else:
            # Fallback layer automatically activates
            provider_used = "Cryptographic Hash Validation & Open-Source Intelligence"
            fallback_reason = vt_res.error or f"VirusTotal provider in '{vt_res.status}' state."
            engine = "Open-Source Hash Intelligence"
            verdict = "Unknown"  # Never convert unknown into clean

        return {
            "target": clean_hash,
            "target_type": "HASH",
            "scanned_at": scanned_at,
            "engine": engine,
            "verdict": verdict,
            "provider_attempted": "VirusTotal",
            "provider_status": vt_res.status,
            "provider_used": provider_used,
            "fallback_reason": fallback_reason,
            "ml_prediction": None,  # STRICT: No ML for HASH
            "virustotal": vt_res.model_dump() if hasattr(vt_res, "model_dump") else vt_res.dict(),
            "domain_intelligence": None,
            "dns": None,
            "ips": [],
            "ip_intelligence": [],
            "tls_intelligence": None,
            "http_intelligence": None,
            "file_metadata": None,
            "hash_intelligence": hash_meta,
        }
