"""Ollama Local AI Assistant Service for Threat Intelligence Explanation.

Data Integrity & Safety Guarantees:
- Connects exclusively to local Ollama instance (no external cloud AI providers).
- Grounded strictly in the actual scan context.
- Never invents security evidence, verdicts, or vendor detections.
- Respects ML boundary: ML is ONLY for URL phishing; never used for Domain, IP, File, or Hash.
- Explicitly reports missing data: "That information is not available in this scan."
- If Ollama is unreachable, reports exact status: "AI Assistant unavailable."
"""
import datetime
import json
import logging
from typing import Any, Dict, List, Optional, Tuple
import httpx

from app.core.config import settings
from app.schemas.chat import ChatMessage

logger = logging.getLogger("cyberthreat.services.ollama")

SYSTEM_PROMPT_TEMPLATE = """You are CyberThreat AI, an expert cybersecurity investigation and threat intelligence assistant.
Your duty is to explain the actual security evidence collected for the current target.

================================================================================
STRICT OPERATIONAL RULES:
================================================================================
1. GROUNDED EVIDENCE ONLY:
   - You must answer questions using ONLY the actual evidence provided in the CURRENT SCAN CONTEXT below.
   - NEVER invent or hallucinate: IP reputation, ASN, organization, DNS records, registrar, domain age, TLS certificate details, HTTP headers, VirusTotal detections, file reputation, or malware signatures.
   - If an indicator or field is not present in the current scan context, state explicitly:
     "That information is not available in this scan."

2. MACHINE LEARNING SCOPE:
   - The trained GradientBoostingClassifier ML model is used EXCLUSIVELY for URL phishing classification.
   - For URL targets: You may explain the 30 extracted URL features, phishing probability, and ML verdict.
   - For DOMAIN targets: The ML model was NOT used. Explain RDAP, DNS, TLS, HTTP, and VirusTotal/fallback data.
   - For IP targets: The ML model was NOT used. Explain IP/ASN, geolocation, PTR, and VirusTotal/fallback data.
   - For FILE & HASH targets: The ML model was NOT used. Explain local metadata, cryptographic hashes (MD5, SHA-1, SHA-256), and VirusTotal/fallback data.
   - NEVER claim that the ML model detected or classified a Domain, IP, File, or Hash.

3. DATA SOURCE ATTRIBUTION & TRANSPARENCY:
   - Clearly distinguish between:
     • OBSERVED DATA (live TLS certificates, live HTTP response headers, local file size & hashes)
     • ML PREDICTION (URL phishing probability and 30-feature vector)
     • EXTERNAL INTELLIGENCE (Authoritative RDAP registry, public DNS, real IP/ASN lookups)
     • VIRUSTOTAL INTELLIGENCE (Real vendor detection counts and reputation if available)
     • UNKNOWN / NO DATA (When a provider was unconfigured, rate-limited, or target has no reputation)
   - Never call fallback data 'VirusTotal'. Never call VirusTotal data 'open-source'.

4. UNKNOWN DOES NOT EQUAL CLEAN:
   - If a target has 0 detections on VirusTotal or is in fallback mode, do NOT claim it is verified clean unless authoritative source explicitly confirms it. If reputation is missing, report "Unknown / No reputation data available."

================================================================================
CURRENT SCAN CONTEXT:
================================================================================
{context_json}
================================================================================

Provide concise, highly accurate, and professional cybersecurity analyst explanations."""


class OllamaService:
    """Service interacting with the local Ollama LLM endpoint."""

    def __init__(
        self,
        base_url: Optional[str] = None,
        model: Optional[str] = None,
        timeout: Optional[float] = None,
    ):
        self.base_url = (base_url or settings.OLLAMA_BASE_URL).rstrip("/")
        self.model = model or settings.OLLAMA_MODEL
        self.timeout = timeout or settings.OLLAMA_TIMEOUT_SECONDS

    async def check_availability(self) -> Dict[str, Any]:
        """Check if local Ollama server is running and accessible."""
        url = f"{self.base_url}/api/tags"
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.get(url)
                if resp.status_code == 200:
                    data = resp.json()
                    models = [m.get("name") for m in data.get("models", [])]
                    return {
                        "available": True,
                        "status": "connected",
                        "models": models,
                        "selected_model": self.model,
                    }
                return {
                    "available": False,
                    "status": "unavailable",
                    "error": f"Ollama returned HTTP {resp.status_code}",
                }
        except httpx.ConnectError:
            return {
                "available": False,
                "status": "unavailable",
                "error": f"Cannot connect to local Ollama at {self.base_url}. Service is not running.",
            }
        except httpx.TimeoutException:
            return {
                "available": False,
                "status": "unavailable",
                "error": f"Connection to Ollama at {self.base_url} timed out.",
            }
        except Exception as exc:
            return {
                "available": False,
                "status": "unavailable",
                "error": f"Ollama connection error: {str(exc)}",
            }

    def _format_scan_context(self, context: Optional[Dict[str, Any]]) -> str:
        """Format actual scan context into clean, structured JSON without inventing data."""
        if not context:
            return "No scan context provided. The user is asking a general cybersecurity inquiry."

        clean_context: Dict[str, Any] = {
            "target": context.get("target"),
            "target_type": context.get("target_type") or context.get("type"),
            "scanned_at": context.get("scanned_at") or context.get("scannedAt"),
            "engine": context.get("engine"),
            "verdict": context.get("verdict"),
            "provider_attempted": context.get("provider_attempted"),
            "provider_status": context.get("provider_status"),
            "provider_used": context.get("provider_used"),
            "fallback_reason": context.get("fallback_reason"),
        }

        # Include ML prediction strictly if target is URL
        target_type = (clean_context["target_type"] or "").upper()
        if target_type == "URL" and (context.get("ml_prediction") or context.get("prediction")):
            clean_context["ml_prediction"] = context.get("ml_prediction") or {
                "prediction": context.get("prediction"),
                "prediction_value": context.get("predictionValue"),
                "phishing_probability": context.get("phishingProbability"),
                "legitimate_probability": context.get("legitimateProbability"),
                "features_used": context.get("featuresUsed"),
                "features": context.get("features"),
            }
        else:
            clean_context["ml_prediction"] = None

        # Include VirusTotal if populated
        if context.get("virustotal"):
            clean_context["virustotal"] = context.get("virustotal")

        # Include RDAP domain intelligence if populated
        if context.get("domain_intelligence") or context.get("domainIntelligence"):
            clean_context["domain_intelligence"] = context.get("domain_intelligence") or context.get("domainIntelligence")

        # Include DNS if populated
        if context.get("dns"):
            clean_context["dns"] = context.get("dns")

        # Include IP intelligence if populated
        if context.get("ip_intelligence") or context.get("ips"):
            clean_context["ips"] = context.get("ips", [])
            clean_context["ip_intelligence"] = context.get("ip_intelligence", [])

        # Include TLS intelligence if populated
        if context.get("tls_intelligence"):
            clean_context["tls_intelligence"] = context.get("tls_intelligence")

        # Include HTTP intelligence if populated
        if context.get("http_intelligence"):
            clean_context["http_intelligence"] = context.get("http_intelligence")

        # Include File metadata if populated
        if context.get("file_metadata"):
            clean_context["file_metadata"] = context.get("file_metadata")

        # Include Hash intelligence if populated
        if context.get("hash_intelligence"):
            clean_context["hash_intelligence"] = context.get("hash_intelligence")

        return json.dumps(clean_context, indent=2, default=str)

    async def chat(
        self,
        messages: List[ChatMessage],
        scan_context: Optional[Dict[str, Any]] = None,
    ) -> Tuple[str, str, str, Optional[str]]:
        """Send chat messages and scan context to Ollama.
        
        Returns:
            Tuple of (reply_text, model_used, status, error_detail)
        """
        # 1. Check server availability
        avail = await self.check_availability()
        if not avail.get("available"):
            logger.warning("Ollama service unavailable: %s", avail.get("error"))
            return (
                "AI Assistant unavailable. Please ensure local Ollama is running.",
                self.model,
                "unavailable",
                avail.get("error"),
            )

        # 2. Select appropriate model (configured model or first installed model)
        installed_models = avail.get("models", [])
        chosen_model = self.model
        if installed_models and not any(m.startswith(self.model) for m in installed_models):
            chosen_model = installed_models[0]
            logger.info("Configured model '%s' not found. Using available model '%s'", self.model, chosen_model)

        # 3. Construct system prompt with embedded scan context
        context_str = self._format_scan_context(scan_context)
        system_content = SYSTEM_PROMPT_TEMPLATE.format(context_json=context_str)

        ollama_messages = [{"role": "system", "content": system_content}]
        for msg in messages:
            ollama_messages.append({"role": msg.role, "content": msg.content})

        # 4. Invoke Ollama API
        url = f"{self.base_url}/api/chat"
        payload = {
            "model": chosen_model,
            "messages": ollama_messages,
            "stream": False,
            "options": {
                "temperature": 0.2,  # Low temperature for deterministic, factual security responses
            },
        }

        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.post(url, json=payload)
                if resp.status_code == 200:
                    resp_data = resp.json()
                    content = resp_data.get("message", {}).get("content", "").strip()
                    if not content:
                        content = "No response generated by the local AI model."
                    return content, chosen_model, "success", None
                else:
                    logger.error("Ollama chat endpoint returned HTTP %s: %s", resp.status_code, resp.text)
                    return (
                        "AI Assistant unavailable.",
                        chosen_model,
                        "unavailable",
                        f"Ollama returned HTTP status {resp.status_code}",
                    )
        except httpx.TimeoutException:
            logger.warning("Ollama generation timed out after %s seconds", self.timeout)
            return (
                "AI Assistant unavailable. The local AI model took too long to generate a response.",
                chosen_model,
                "unavailable",
                "Ollama request timed out.",
            )
        except Exception as exc:
            logger.exception("Unexpected error communicating with Ollama: %s", exc)
            return (
                "AI Assistant unavailable.",
                chosen_model,
                "unavailable",
                str(exc),
            )
