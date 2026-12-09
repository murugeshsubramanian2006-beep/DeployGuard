"""Application configuration classes for DeployGuard."""

from __future__ import annotations

import os
import secrets
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _resolve_db_path(raw_path: str | None) -> str:
    if not raw_path:
        return str(BASE_DIR / "instance" / "deployguard.db")
    if raw_path == ":memory:":
        return raw_path
    path = Path(raw_path)
    if not path.is_absolute():
        path = BASE_DIR / path
    return str(path)


class BaseConfig:
    """Shared base configuration for all environments."""

    SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
    DATABASE_PATH = _resolve_db_path(os.environ.get("DATABASE_PATH"))

    # Secure session cookie defaults
    SESSION_COOKIE_NAME = "deployguard_session"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = False
    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)

    # Initial administrator bootstrap (used only if users table is empty)
    ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "admin").strip()
    ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")

    # Monitoring and scheduler defaults
    DEFAULT_SCAN_INTERVAL = int(os.environ.get("DEFAULT_SCAN_INTERVAL", "300"))
    ENABLE_SCHEDULER = _parse_bool(os.environ.get("ENABLE_SCHEDULER"), default=True)

    TESTING = False
    DEBUG = False


class DevelopmentConfig(BaseConfig):
    """Local development configuration."""

    DEBUG = True
    SESSION_COOKIE_SECURE = False


class TestingConfig(BaseConfig):
    """Automated test configuration."""

    TESTING = True
    DEBUG = False
    SECRET_KEY = "test-only-secret-key-not-for-production"
    DATABASE_PATH = ":memory:"
    ENABLE_SCHEDULER = False
    SESSION_COOKIE_SECURE = False
    ADMIN_USERNAME = "admin"
    ADMIN_PASSWORD = "TestAdminPassword123!"


class ProductionConfig(BaseConfig):
    """Production deployment configuration."""

    DEBUG = False
    SESSION_COOKIE_SECURE = _parse_bool(
        os.environ.get("SESSION_COOKIE_SECURE"), default=True
    )


CONFIG_MAP = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
}


def get_config(env_name: str | None = None) -> type[BaseConfig]:
    """Return the configuration class for the requested environment."""
    key = (env_name or os.environ.get("FLASK_ENV") or "development").strip().lower()
    return CONFIG_MAP.get(key, DevelopmentConfig)
