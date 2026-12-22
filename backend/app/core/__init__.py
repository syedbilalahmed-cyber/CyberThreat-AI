"""Core module containing application configuration and error handling."""
from .config import settings
from .errors import AppException, setup_exception_handlers

__all__ = ["settings", "AppException", "setup_exception_handlers"]
