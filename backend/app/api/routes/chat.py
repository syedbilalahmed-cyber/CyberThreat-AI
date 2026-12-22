"""API Route Handlers for AI Security Assistant Chat and Static File Upload."""
import datetime
import logging
import mimetypes
import os
from typing import Optional
from fastapi import APIRouter, File, Form, HTTPException, UploadFile, status

from app.core.config import settings
from app.schemas.chat import (
    ChatMessage,
    ChatRequest,
    ChatResponse,
    FileUploadAnalysisResponse,
)
from app.services.ai_service import AIService
from app.services.file_service import FileIntelligenceService
from app.services.ollama_service import OllamaService
from app.services.openai_service import OpenAIService
from app.services.target_router import TargetRouterService

logger = logging.getLogger("cyberthreat.api.chat")

router = APIRouter(prefix="/chat", tags=["AI Security Assistant"])

# Singleton services
ai_service = AIService()
ollama_service = ai_service.ollama_service
openai_service = ai_service.openai_service
target_router_service = TargetRouterService()
file_service = FileIntelligenceService()


@router.get(
    "/status",
    summary="Check AI Assistant availability",
    description="Returns connectivity status and available models for configured AI providers (OpenAI / Ollama).",
)
async def get_ai_status():
    """Check if the configured AI assistant service is available."""
    return await ai_service.check_availability()


@router.post(
    "",
    response_model=ChatResponse,
    status_code=status.HTTP_200_OK,
    summary="Interactive AI Threat Analysis Chat",
    description="Conversational security assistant explaining actual scan indicators, evidence, and recommendations via configured AI provider.",
)
async def chat_with_assistant(payload: ChatRequest) -> ChatResponse:
    """Chat with the AI security analyst grounded in current scan context."""
    if not payload.messages:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Chat request must contain at least one message.",
        )

    scanned_at = datetime.datetime.now(datetime.timezone.utc).isoformat()

    reply, model_used, ai_status, error_detail = await ai_service.chat(
        messages=payload.messages,
        scan_context=payload.scan_context,
    )

    return ChatResponse(
        reply=reply,
        model_used=model_used,
        status=ai_status,
        error=error_detail,
        scanned_at=scanned_at,
    )


@router.post(
    "/upload-file",
    response_model=FileUploadAnalysisResponse,
    status_code=status.HTTP_200_OK,
    summary="Safe Static File Upload & Threat Analysis",
    description="Performs safe static metadata extraction, cryptographic hashing (MD5, SHA-1, SHA-256), VirusTotal-first threat routing, and local AI explanation.",
)
async def upload_and_analyze_file(
    file: UploadFile = File(..., description="Target file for static metadata and threat analysis"),
    prompt: Optional[str] = Form(default=None, description="Optional custom user question about the file"),
) -> FileUploadAnalysisResponse:
    """Safely process uploaded file statically, calculate real hashes, route to VT-first pipeline, and explain via AI."""
    scanned_at = datetime.datetime.now(datetime.timezone.utc).isoformat()

    # 1. Safe filename handling (prevent directory traversal)
    original_filename = file.filename or "uploaded_file"
    safe_filename = os.path.basename(original_filename.strip())
    if not safe_filename:
        safe_filename = "uploaded_file"

    # 2. Read file bytes securely in memory (Strict: Never write to disk as executable, never execute)
    try:
        content_bytes = await file.read()
    except Exception as exc:
        logger.error("Failed reading uploaded file bytes: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Failed to read uploaded file: {str(exc)}",
        ) from exc

    # 3. File size validation
    file_size = len(content_bytes)
    if file_size > settings.MAX_UPLOAD_SIZE_BYTES:
        max_mb = settings.MAX_UPLOAD_SIZE_BYTES / (1024 * 1024)
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds maximum allowed size of {max_mb:.0f} MB (uploaded size: {file_size / (1024 * 1024):.2f} MB).",
        )

    # 4. Safe static metadata and cryptographic hash calculation
    file_meta = file_service.analyze_file_data(safe_filename, content_bytes)
    mime_type = file.content_type or file_meta.get("mime_type") or "application/octet-stream"

    # 5. Route to existing TargetRouterService (VirusTotal FIRST -> Open-Source fallback; ML strictly skipped)
    try:
        target_analysis = await target_router_service.analyze_target(
            target=safe_filename,
            target_type="FILE",
            file_bytes=content_bytes,
        )
    except Exception as exc:
        logger.exception("Target router failed for file '%s': %s", safe_filename, exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"File threat analysis failed: {str(exc)}",
        ) from exc

    # 6. Generate AI explanation grounded in the actual file analysis results
    user_query = prompt.strip() if prompt and prompt.strip() else "Explain this uploaded file, its cryptographic hashes, and threat analysis findings."
    messages = [ChatMessage(role="user", content=user_query)]

    ai_reply, _, ai_status, _ = await ai_service.chat(
        messages=messages,
        scan_context=target_analysis,
    )

    return FileUploadAnalysisResponse(
        filename=safe_filename,
        size_bytes=file_size,
        mime_type=mime_type,
        md5=file_meta.get("md5", ""),
        sha1=file_meta.get("sha1", ""),
        sha256=file_meta.get("sha256", ""),
        target_analysis=target_analysis,
        ai_explanation=ai_reply,
        ai_status=ai_status,
        scanned_at=scanned_at,
    )
