"""Health check endpoint."""
from fastapi import APIRouter
from app.core.config import settings
from app.schemas.health import HealthResponse

router = APIRouter(tags=["Health"])


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Health Check",
    description="Returns the current operational status, version, and server environment.",
)
async def health_check() -> HealthResponse:
    """Check API server health."""
    return HealthResponse(
        status="healthy",
        service="cyberthreat-ai-backend",
        version=settings.VERSION,
        environment=settings.ENVIRONMENT,
    )
