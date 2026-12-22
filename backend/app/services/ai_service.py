"""Unified AI Assistant Dispatcher Service for CyberThreat AI.

Supports:
- NVIDIA NIM (primary when configured / AI_PROVIDER=nvidia)
- OpenAI Cloud API (optional)
- Local Ollama (optional fallback)

Maintains strict ground truth adherence to current scan evidence and zero API key leaks.
"""
import logging
from typing import Any, Dict, List, Optional, Tuple

from app.core.config import settings
from app.schemas.chat import ChatMessage
from app.services.ollama_service import OllamaService
from app.services.openai_service import OpenAIService

logger = logging.getLogger("cyberthreat.services.ai")


class AIService:
    """Unified AI service orchestrating NVIDIA NIM, OpenAI, and Ollama providers."""

    def __init__(
        self,
        nvidia_service: Optional[OpenAIService] = None,
        openai_service: Optional[OpenAIService] = None,
        ollama_service: Optional[OllamaService] = None,
    ):
        self.nvidia_service = nvidia_service or OpenAIService(
            api_key=settings.NVIDIA_API_KEY,
            base_url=settings.NVIDIA_BASE_URL,
            model=settings.NVIDIA_MODEL,
            timeout=settings.NVIDIA_TIMEOUT_SECONDS,
            provider_name="nvidia",
            disable_thinking=True,
        )
        self.openai_service = openai_service or OpenAIService(
            provider_name="openai",
        )
        self.ollama_service = ollama_service or OllamaService()

    def get_configured_provider(self) -> str:
        """Determine configured or preferred AI provider."""
        provider = (settings.AI_PROVIDER or "auto").lower()
        if provider in ("nvidia", "openai", "ollama"):
            return provider
        # Auto mode priority: NVIDIA NIM -> OpenAI -> Ollama
        if self.nvidia_service.is_configured:
            return "nvidia"
        if self.openai_service.is_configured:
            return "openai"
        return "ollama"

    async def check_availability(self) -> Dict[str, Any]:
        """Check AI service availability across configured/active providers."""
        preferred = self.get_configured_provider()
        is_auto = (settings.AI_PROVIDER or "auto").lower() == "auto"

        if preferred == "nvidia":
            nvidia_status = await self.nvidia_service.check_availability()
            if nvidia_status.get("available"):
                return nvidia_status
            if is_auto:
                if self.openai_service.is_configured:
                    oa_status = await self.openai_service.check_availability()
                    if oa_status.get("available"):
                        oa_status["fallback"] = True
                        return oa_status
                ol_status = await self.ollama_service.check_availability()
                if ol_status.get("available"):
                    ol_status["provider"] = "ollama"
                    ol_status["fallback"] = True
                    return ol_status
            return nvidia_status

        if preferred == "openai":
            openai_status = await self.openai_service.check_availability()
            if openai_status.get("available"):
                return openai_status
            if is_auto:
                ollama_status = await self.ollama_service.check_availability()
                if ollama_status.get("available"):
                    ollama_status["provider"] = "ollama"
                    ollama_status["fallback"] = True
                    return ollama_status
            return openai_status

        ollama_status = await self.ollama_service.check_availability()
        ollama_status["provider"] = "ollama"
        if ollama_status.get("available"):
            return ollama_status
        if is_auto and self.nvidia_service.is_configured:
            nv_status = await self.nvidia_service.check_availability()
            if nv_status.get("available"):
                nv_status["fallback"] = True
                return nv_status
        return ollama_status

    async def chat(
        self,
        messages: List[ChatMessage],
        scan_context: Optional[Dict[str, Any]] = None,
    ) -> Tuple[str, str, str, Optional[str]]:
        """Send chat messages to the active AI provider."""
        preferred = self.get_configured_provider()
        is_auto = (settings.AI_PROVIDER or "auto").lower() == "auto"

        if preferred == "nvidia":
            reply, model, status, error = await self.nvidia_service.chat(
                messages=messages,
                scan_context=scan_context,
            )
            if status == "success" or not is_auto:
                return reply, model, status, error
            if self.openai_service.is_configured:
                logger.info("NVIDIA NIM unavailable; falling back to OpenAI")
                oa_reply, oa_model, oa_status, oa_error = await self.openai_service.chat(
                    messages=messages, scan_context=scan_context
                )
                if oa_status == "success":
                    return oa_reply, oa_model, oa_status, oa_error
            ol_avail = await self.ollama_service.check_availability()
            if ol_avail.get("available"):
                logger.info("NVIDIA NIM unavailable; falling back to local Ollama")
                return await self.ollama_service.chat(messages=messages, scan_context=scan_context)
            return reply, model, status, error

        if preferred == "openai":
            if self.openai_service.is_configured:
                reply, model, status, error = await self.openai_service.chat(
                    messages=messages,
                    scan_context=scan_context,
                )
                if status == "success":
                    return reply, model, status, error
                if is_auto:
                    ollama_avail = await self.ollama_service.check_availability()
                    if ollama_avail.get("available"):
                        logger.info("OpenAI unavailable; falling back to local Ollama")
                        return await self.ollama_service.chat(
                            messages=messages,
                            scan_context=scan_context,
                        )
                return reply, model, status, error
            if is_auto:
                return await self.ollama_service.chat(
                    messages=messages,
                    scan_context=scan_context,
                )
            return (
                "AI Assistant unavailable. OpenAI API key is not configured.",
                settings.OPENAI_MODEL,
                "unavailable",
                "OpenAI API key missing.",
            )

        return await self.ollama_service.chat(
            messages=messages,
            scan_context=scan_context,
        )
