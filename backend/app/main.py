"""FastAPI Application Entry Point."""
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from app.api.router import api_router
from app.api.routes import auth as auth_routes
from app.api.routes import scans as scans_routes
from app.api.routes.health import health_check
from app.core.config import settings
from app.core.errors import setup_exception_handlers
from app.db.mongodb import close_db_connection
from app.schemas.health import HealthResponse


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Manage application startup and clean shutdown resources."""
    yield
    close_db_connection()


def create_application() -> FastAPI:
    """Application factory for CyberThreat AI backend."""
    app = FastAPI(
        title=settings.PROJECT_NAME,
        version=settings.VERSION,
        debug=settings.DEBUG,
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
        lifespan=lifespan,
    )

    # Configure CORS middleware
    origins = settings.CORS_ORIGINS
    if isinstance(origins, str):
        origins = [origins]

    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins if origins != ["*"] else ["*"],
        allow_origin_regex=r"https?://(localhost|127\.0\.0\.1)(:\d+)?"
        if origins != ["*"]
        else None,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Setup unified error handlers
    setup_exception_handlers(app)

    # Root health check endpoint (GET /health)
    app.add_api_route(
        "/health",
        health_check,
        methods=["GET"],
        response_model=HealthResponse,
        tags=["Health"],
        summary="Service Health Check",
    )

    # MongoDB Authentication API routes (/api/auth/register, /login, /me, /logout)
    app.include_router(auth_routes.router, prefix="/api/auth")

    # Account-isolated user scans, dashboard analytics, and reports (/api/scans/*)
    app.include_router(scans_routes.router, prefix="/api/scans")

    # Include versioned API router (GET /api/v1/health, etc.)
    app.include_router(api_router, prefix=settings.API_V1_PREFIX)

    # Mount unified frontend distribution (SPA)
    dist_dir = Path(__file__).resolve().parent.parent.parent / "dist"
    if dist_dir.exists() and (dist_dir / "index.html").exists():
        assets_dir = dist_dir / "assets"
        if assets_dir.exists():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @app.get("/{full_path:path}", include_in_schema=False)
        async def serve_spa(full_path: str):
            file_path = dist_dir / full_path
            if file_path.is_file():
                return FileResponse(file_path)
            return FileResponse(dist_dir / "index.html")

    return app


app = create_application()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app.main:app", host="127.0.0.1", port=settings.PORT, reload=True)
