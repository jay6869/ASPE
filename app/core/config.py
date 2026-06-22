"""Application configuration loaded from environment variables."""
from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # Database / broker
    database_url: str = "postgresql://aspe:aspe@postgres:5432/aspe"
    redis_url: str = "redis://redis:6379/0"

    # DeepSeek (OpenAI-compatible)
    deepseek_api_key: str = ""
    deepseek_base_url: str = "https://api.deepseek.com/v1"
    deepseek_model: str = "deepseek-chat"

    # External enrichment
    nvd_api_key: str = ""
    geolite_db_path: str = "/app/data/GeoLite2-City.mmdb"
    geolite_csv_fallback: str = "/app/data/geo_fallback.csv"

    # Auth — simple shared key for demo phase
    api_key: str = "demo-secret-key-change-me"

    # AI cache TTL (seconds)
    ai_cache_ttl: int = 60 * 60 * 6

    # Embedding model
    embedding_model: str = "all-MiniLM-L6-v2"
    embedding_dim: int = 384  # all-MiniLM-L6-v2 native dim


@lru_cache
def get_settings() -> Settings:
    return Settings()
