"""
Application Configuration Module
================================

Centralized configuration management using Pydantic Settings.

Handles:
- Database connection
- JWT configuration
- Token expiration policies

This file reads environment variables automatically.
If no environment variables are provided,
default values are used.
"""

from pydantic_settings import BaseSettings
from pydantic import Field


class Settings(BaseSettings):
    """
    Centralized application configuration.
    """

    # ==========================
    # Database Configuration
    # ==========================
    DATABASE_URL: str = Field(
        default="postgresql://postgres:postgres@localhost:5433/cyberguard_db",
        description="PostgreSQL connection string"
    )

    # ==========================
    # JWT Security Configuration
    # ==========================
    SECRET_KEY: str = Field(
        default="super-secret-key-change-this",
        description="Secret key used to sign JWT tokens"
    )

    ALGORITHM: str = Field(
        default="HS256",
        description="JWT signing algorithm"
    )

    ACCESS_TOKEN_EXPIRE_MINUTES: int = Field(
        default=15,
        description="Access token expiration time in minutes"
    )

    REFRESH_TOKEN_EXPIRE_DAYS: int = Field(
        default=7,
        description="Refresh token expiration time in days"
    )

    class Config:
        env_file = ".env"
        case_sensitive = True


# Global settings instance
settings = Settings()
