"""Central API router aggregating all versioned route handlers."""
from fastapi import APIRouter
from app.api.routes import analyze, chat, health

api_router = APIRouter()
api_router.include_router(health.router)
api_router.include_router(analyze.router)
api_router.include_router(chat.router)


