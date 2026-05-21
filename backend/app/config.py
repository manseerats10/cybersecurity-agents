from functools import lru_cache
from pydantic import BaseSettings


class Settings(BaseSettings):
    """Central application configuration."""

    app_name: str = "PhishGuard"
    environment: str = "development"
    gemini_api_key: str | None = None
    gemini_model: str = "gemini-2.5-pro-latest"
    request_timeout_seconds: int = 12
    max_redirect_hops: int = 5
    known_brands: list[str] = [
        "paypal.com",
        "google.com",
        "microsoft.com",
        "apple.com",
        "amazon.com",
        "facebook.com",
        "bankofamerica.com",
    ]

    class Config:
        env_file = ".env"
        env_prefix = "PHISHGUARD_"
        case_sensitive = False


@lru_cache
def get_settings() -> Settings:
    return Settings()
