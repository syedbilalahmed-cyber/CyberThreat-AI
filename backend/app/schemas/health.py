"""Schemas for health check endpoints."""
from datetime import datetime, timezone
from pydantic import BaseModel, Field


class HealthResponse(BaseModel):
    """Health check response payload."""

    status: str = Field(default="healthy", description="Current service health status")
    service: str = Field(
        default="cyberthreat-ai-backend", description="Service identifier"
    )
    version: str = Field(..., description="API version")
    environment: str = Field(..., description="Active runtime environment")
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Current server timestamp in UTC",
    )
