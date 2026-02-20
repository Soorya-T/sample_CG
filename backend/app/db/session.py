"""
Database Session Management
===========================

Responsible for:

- Creating database engine
- Managing session lifecycle
- Providing dependency for FastAPI routes
- Handling PostgreSQL-specific optimizations
"""

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from app.core.config import settings


# ==========================
# Database Engine
# ==========================

engine = create_engine(
    settings.DATABASE_URL,
    pool_pre_ping=True,      # Prevent stale connections
    future=True              # Enable SQLAlchemy 2.0 style behavior
)


# ==========================
# Session Factory
# ==========================

SessionLocal = sessionmaker(
    bind=engine,
    autocommit=False,
    autoflush=False
)


# ==========================
# Dependency for FastAPI
# ==========================

def get_db():
    """
    FastAPI dependency that provides a database session.

    Ensures:
    - Session is opened per request
    - Session is properly closed after request completes
    """
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
