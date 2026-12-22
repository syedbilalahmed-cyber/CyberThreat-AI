"""OpenAI Assistant Service for Grounded Threat Intelligence Explanation.

Data Integrity & Safety Guarantees:
- API key is kept strictly in-memory and backend-only (never logged, never in errors/reports).
- Grounded strictly in the actual scan context.
- Never invents security evidence, verdicts, or vendor detections.
- Respects ML boundary: ML is ONLY for URL phishing; never used for Domain, IP, File, or Hash.
- Explicitly reports missing data: "That information is not available in this scan."
- If OpenAI is unreachable or unconfigured, reports exact status: "AI Assistant unavailable."
"""
import json
import logging
from typing import Any, Dict, List, Optional, Tuple
import httpx

from app.core.config import settings
from app.schemas.chat import ChatMessage

logger = logging.getLogger("cyberthreat.services.openai")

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

5. RESPONSE FORMAT (PLAIN TEXT ONLY):
   - Write in clean, natural, easy-to-read plain text.
   - Do NOT use Markdown symbols such as #, ##, ###, **, *, backticks, or --- divider lines.
   - Use simple short section labels followed by a colon and plain bullet points starting with "• ".

================================================================================
CURRENT SCAN CONTEXT:
================================================================================
{context_json}
================================================================================

Provide concise, highly accurate, and professional cybersecurity analyst explanations."""


class OpenAIService:
    """Service interacting with any OpenAI-compatible chat API endpoint (NVIDIA NIM, OpenAI)."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        model: Optional[str] = None,
        timeout: Optional[float] = None,
        provider_name: str = "openai",
        disable_thinking: bool = False,
    ):
        self._api_key = api_key if api_key is not None else settings.OPENAI_API_KEY
        self.base_url = (base_url or settings.OPENAI_BASE_URL).rstrip("/")
        self.model = model or settings.OPENAI_MODEL
        self.timeout = timeout or settings.OPENAI_TIMEOUT_SECONDS
        self.provider_name = provider_name
        self.disable_thinking = disable_thinking

    @property
    def _provider_label(self) -> str:
        return "NVIDIA NIM" if self.provider_name == "nvidia" else "OpenAI"

    @property
    def is_configured(self) -> bool:
        """Check if a valid API key is present."""
        key = (self._api_key or "").strip()
        return bool(key and "your_" not in key.lower())

    def _get_headers(self) -> Dict[str, str]:
        """Construct secure request headers (never logged or exposed)."""
        key = self._api_key.strip() if self._api_key else ""
        return {
            "Authorization": f"Bearer {key}",
            "Content-Type": "application/json",
            "User-Agent": "CyberThreatAI/0.1.0",
        }

    async def check_availability(self) -> Dict[str, Any]:
        """Check if OpenAI API is accessible and API key is valid."""
        if not self.is_configured:
            return {
                "available": False,
                "provider": self.provider_name,
                "status": "not_configured",
                "error": f"{self._provider_label} API key is not configured.",
                "selected_model": self.model,
            }

        url = f"{self.base_url}/models"
        try:
            async with httpx.AsyncClient(timeout=min(self.timeout, 8.0)) as client:
                resp = await client.get(url, headers=self._get_headers())
                if resp.status_code == 200:
                    data = resp.json()
                    raw_models = data.get("data", [])
                    if self.provider_name == "nvidia":
                        models = [
                            m.get("id")
                            for m in raw_models
                            if isinstance(m, dict) and "id" in m
                        ]
                    else:
                        models = [
                            m.get("id")
                            for m in raw_models
                            if isinstance(m, dict) and "id" in m and "gpt" in m.get("id", "")
                        ]
                    return {
                        "available": True,
                        "provider": self.provider_name,
                        "status": "connected",
                        "models": models[:15] if models else [self.model],
                        "selected_model": self.model,
                    }
                elif resp.status_code in (401, 403):
                    logger.warning("%s API key authentication failed (HTTP %s)", self._provider_label, resp.status_code)
                    return {
                        "available": False,
                        "provider": self.provider_name,
                        "status": "unauthorized",
                        "error": f"Invalid or unauthorized {self._provider_label} API key.",
                        "selected_model": self.model,
                    }
                elif resp.status_code == 429:
                    err_msg = f"{self._provider_label} rate limit or quota exceeded."
                    status_label = "rate_limited"
                    try:
                        err_json = resp.json().get("error", {})
                        err_code = err_json.get("code", "")
                        if err_code == "insufficient_quota" or "quota" in str(err_json).lower():
                            err_msg = f"{self._provider_label} quota exceeded. Check account billing/quota limits."
                            status_label = "quota_unavailable"
                        elif err_code == "rate_limit_exceeded" or "rate" in str(err_json).lower():
                            err_msg = f"{self._provider_label} rate limit exceeded. Please retry shortly."
                    except Exception:
                        pass
                    logger.warning("%s 429 response: %s", self._provider_label, err_msg)
                    return {
                        "available": False,
                        "provider": self.provider_name,
                        "status": status_label,
                        "error": err_msg,
                        "selected_model": self.model,
                    }
                else:
                    return {
                        "available": False,
                        "provider": self.provider_name,
                        "status": "unavailable",
                        "error": f"{self._provider_label} returned HTTP status {resp.status_code}",
                        "selected_model": self.model,
                    }
        except httpx.ConnectError:
            return {
                "available": False,
                "provider": self.provider_name,
                "status": "unavailable",
                "error": f"Cannot connect to {self._provider_label} API endpoint.",
                "selected_model": self.model,
            }
        except httpx.TimeoutException:
            return {
                "available": False,
                "provider": self.provider_name,
                "status": "unavailable",
                "error": f"Connection to {self._provider_label} API timed out.",
                "selected_model": self.model,
            }
        except Exception as exc:
            return {
                "available": False,
                "provider": self.provider_name,
                "status": "unavailable",
                "error": f"{self._provider_label} connection error: {type(exc).__name__}",
                "selected_model": self.model,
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
            clean_context["domain_intelligence"] = (
                context.get("domain_intelligence") or context.get("domainIntelligence")
            )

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
        """Send chat messages and scan context to OpenAI.

        Returns:
            Tuple of (reply_text, model_used, status, error_detail)
        """
        if not self.is_configured:
            logger.warning("%s chat invoked but API key is not configured", self._provider_label)
            return (
                f"AI Assistant unavailable. {self._provider_label} API key is not configured.",
                self.model,
                "unavailable",
                f"{self._provider_label} API key is missing.",
            )

        context_str = self._format_scan_context(scan_context)
        system_content = SYSTEM_PROMPT_TEMPLATE.format(context_json=context_str)

        openai_messages = [{"role": "system", "content": system_content}]
        for msg in messages:
            openai_messages.append({"role": msg.role, "content": msg.content})

        url = f"{self.base_url}/chat/completions"
        payload: Dict[str, Any] = {
            "model": self.model,
            "messages": openai_messages,
            "temperature": 0.2,
            "max_tokens": 1024,
        }
        if self.disable_thinking:
            payload["chat_template_kwargs"] = {"enable_thinking": False}

        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.post(url, headers=self._get_headers(), json=payload)
                if resp.status_code == 200:
                    resp_data = resp.json()
                    choices = resp_data.get("choices", [])
                    if choices:
                        msg_obj = choices[0].get("message", {}) or {}
                        content = (msg_obj.get("content") or msg_obj.get("reasoning_content") or "").strip()
                        if not content:
                            content = f"No response generated by {self._provider_label} model."
                        return content, self.model, "success", None
                    return f"No response received from {self._provider_label}.", self.model, "success", None
                elif resp.status_code in (401, 403):
                    logger.warning("%s API authentication failed (HTTP %s)", self._provider_label, resp.status_code)
                    return (
                        f"AI Assistant unavailable. Invalid or unauthorized {self._provider_label} API key.",
                        self.model,
                        "unavailable",
                        f"Invalid or unauthorized {self._provider_label} API key.",
                    )
                elif resp.status_code == 429:
                    err_msg = f"{self._provider_label} rate limit or quota exceeded."
                    try:
                        err_json = resp.json().get("error", {})
                        err_code = err_json.get("code", "")
                        if err_code == "insufficient_quota" or "quota" in str(err_json).lower():
                            err_msg = f"{self._provider_label} quota exceeded. Check account billing/quota limits."
                        elif err_code == "rate_limit_exceeded" or "rate" in str(err_json).lower():
                            err_msg = f"{self._provider_label} rate limit exceeded. Please retry shortly."
                    except Exception:
                        pass
                    logger.warning("%s chat 429 response: %s", self._provider_label, err_msg)
                    return (
                        f"AI Assistant unavailable. {err_msg}",
                        self.model,
                        "unavailable",
                        err_msg,
                    )
                else:
                    logger.error("%s chat endpoint returned HTTP %s", self._provider_label, resp.status_code)
                    return (
                        "AI Assistant unavailable.",
                        self.model,
                        "unavailable",
                        f"{self._provider_label} returned HTTP status {resp.status_code}",
                    )
        except httpx.TimeoutException:
            logger.warning("%s request timed out after %s seconds", self._provider_label, self.timeout)
            return (
                f"AI Assistant unavailable. The request to {self._provider_label} timed out.",
                self.model,
                "unavailable",
                f"{self._provider_label} request timed out.",
            )
        except httpx.ConnectError:
            logger.error("Failed to connect to %s endpoint at %s", self._provider_label, self.base_url)
            return (
                f"AI Assistant unavailable. Unable to connect to {self._provider_label} API endpoint.",
                self.model,
                "unavailable",
                f"{self._provider_label} connection failure.",
            )
        except Exception as exc:
            logger.exception("Unexpected error communicating with %s: %s", self._provider_label, type(exc).__name__)
            return (
                "AI Assistant unavailable.",
                self.model,
                "unavailable",
                f"Error: {type(exc).__name__}",
            )
