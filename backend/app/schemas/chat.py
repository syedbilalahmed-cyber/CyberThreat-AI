"""Pydantic schemas for AI Assistant Chat and Static File Upload."""
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field


class ChatMessage(BaseModel):
    """Single message in the chat thread."""

    role: Literal["user", "assistant", "system"] = Field(
        ..., description="Sender role: 'user', 'assistant', or 'system'"
    )
    content: str = Field(..., description="Message text content")


class ChatRequest(BaseModel):
    """Chatbot invocation payload with full thread history and optional current scan context."""

    messages: List[ChatMessage] = Field(
        ..., description="Sequential conversation history ending with the latest user message"
    )
    scan_context: Optional[Dict[str, Any]] = Field(
        default=None,
        description="Actual current threat analysis result dictionary (no demo or hardcoded values)",
    )


class ChatResponse(BaseModel):
    """Response returned by the local AI security assistant."""

    reply: str = Field(..., description="AI generated explanation or response text")
    model_used: Optional[str] = Field(
        default=None, description="Identifier of the local AI model used (e.g., 'llama3')"
    )
    status: Literal["success", "unavailable", "error"] = Field(
        ..., description="AI service status: 'success', 'unavailable', or 'error'"
    )
    error: Optional[str] = Field(
        default=None, description="Specific error details if Ollama was unreachable"
    )
    scanned_at: str = Field(
        ..., description="ISO 8601 timestamp of when the response was processed"
    )


class FileUploadAnalysisResponse(BaseModel):
    """Response returned after safe static file metadata and cryptographic hash analysis."""

    filename: str = Field(..., description="Sanitized original filename")
    size_bytes: int = Field(..., description="File size in bytes")
    mime_type: str = Field(..., description="Detected MIME type")
    md5: str = Field(..., description="MD5 hash hex string")
    sha1: str = Field(..., description="SHA-1 hash hex string")
    sha256: str = Field(..., description="SHA-256 hash hex string")
    target_analysis: Dict[str, Any] = Field(
        ..., description="Result of target routing (VirusTotal FIRST -> Open-Source fallback)"
    )
    ai_explanation: Optional[str] = Field(
        default=None, description="Local AI security analyst explanation of the file and hashes"
    )
    ai_status: Literal["success", "unavailable", "error"] = Field(
        default="success", description="Status of the AI explanation generation"
    )
    scanned_at: str = Field(..., description="Scan timestamp")
