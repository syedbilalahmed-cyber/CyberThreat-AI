"""Application settings and environment configuration."""
from pathlib import Path
from typing import List, Optional, Union
from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_ENV_FILE = Path(__file__).resolve().parent.parent.parent / ".env"


class Settings(BaseSettings):
    ENVIRONMENT: str = "development"
    DEBUG: bool = True
    PORT: int = 8000
    PROJECT_NAME: str = "CyberThreat AI API"
    VERSION: str = "0.1.0"
    API_V1_PREFIX: str = "/api/v1"

    # CORS Origins
    CORS_ORIGINS: Union[List[str], str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
    ]

    # Secrets & Integrations
    SECRET_KEY: str = "dev-secret-key-cyberthreat-ai-backend-2026"
    VIRUSTOTAL_API_KEY: Optional[str] = None
    VIRUSTOTAL_API_KEY_2: Optional[str] = None
    VIRUSTOTAL_API_KEY_3: Optional[str] = None
    VIRUSTOTAL_KEY_CREDIT_LIMIT: int = 20

    @property
    def virustotal_api_keys(self) -> List[str]:
        """Return ordered, deduplicated list of configured VirusTotal API keys."""
        keys: List[str] = []
        for raw in (self.VIRUSTOTAL_API_KEY, self.VIRUSTOTAL_API_KEY_2, self.VIRUSTOTAL_API_KEY_3):
            cleaned = (raw or "").strip()
            if cleaned and "your_" not in cleaned.lower() and cleaned not in keys:
                keys.append(cleaned)
        return keys

    # MongoDB & Authentication Configuration
    MONGODB_URI: Optional[str] = None
    MONGODB_DB_NAME: str = "cyberthreat_ai"
    JWT_SECRET: Optional[str] = None
    JWT_ALGORITHM: str = "HS256"
    JWT_EXPIRE_HOURS: int = 24
    JWT_REMEMBER_DAYS: int = 30
    AUTH_COOKIE_NAME: str = "cyberthreat_session"
    AUTH_COOKIE_SECURE: bool = False
    AUTH_COOKIE_SAMESITE: str = "lax"

    # AI Assistant Configuration
    AI_PROVIDER: str = "auto"  # "auto", "nvidia", "openai", "ollama"
    NVIDIA_API_KEY: Optional[str] = None
    NVIDIA_MODEL: str = "nvidia/nemotron-3.5-lightning-30b-a3b"
    NVIDIA_BASE_URL: str = "https://integrate.api.nvidia.com/v1"
    NVIDIA_TIMEOUT_SECONDS: float = 30.0

    OPENAI_API_KEY: Optional[str] = None
    OPENAI_MODEL: str = "gpt-4o-mini"
    OPENAI_BASE_URL: str = "https://api.openai.com/v1"
    OPENAI_TIMEOUT_SECONDS: float = 30.0

    # Ollama / Local AI Configuration (Optional fallback)
    OLLAMA_BASE_URL: str = "http://localhost:11434"
    OLLAMA_MODEL: str = "llama3"
    OLLAMA_TIMEOUT_SECONDS: float = 30.0

    # File Upload Limits (Static Processing Only)
    MAX_UPLOAD_SIZE_BYTES: int = 10 * 1024 * 1024  # 10 MB

    @property
    def effective_jwt_secret(self) -> str:
        """Return configured JWT_SECRET, falling back to SECRET_KEY if unset."""
        secret = (self.JWT_SECRET or "").strip()
        if secret and secret != "your_secure_jwt_secret_at_least_32_characters":
            return secret
        return self.SECRET_KEY

    @property
    def is_mongodb_configured(self) -> bool:
        """Check whether a non-placeholder MONGODB_URI is configured."""
        uri = (self.MONGODB_URI or "").strip()
        return bool(
            uri
            and uri != "your_mongodb_connection_string"
            and (uri.startswith("mongodb://") or uri.startswith("mongodb+srv://"))
        )

    @field_validator("CORS_ORIGINS", mode="before")
    @classmethod
    def assemble_cors_origins(cls, v: Union[str, List[str]]) -> List[str]:
        if isinstance(v, str) and not v.startswith("["):
            return [i.strip() for i in v.split(",")]
        elif isinstance(v, (list, str)):
            return v
        raise ValueError(v)

    model_config = SettingsConfigDict(
        env_file=str(BACKEND_ENV_FILE),
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )


settings = Settings()
