"""
Main Application Entry Point
============================

Responsibilities:
- Initialize FastAPI
- Connect to database
- Register API routers
- Register authentication middleware
- Provide health check endpoint

IMPORTANT:
Database tables are managed via Alembic migrations.
Do NOT use Base.metadata.create_all() in production.
"""

from fastapi import FastAPI
from contextlib import asynccontextmanager

# Import models for Alembic detection
from app.models import user, organization

# Import routers
from app.routes import auth_routes, admin_routes  # ✅ FIXED

# Middleware
from app.middleware.auth_middleware import AuthMiddleware


# =====================================
# Application Lifespan Handler
# =====================================

@asynccontextmanager
async def lifespan(app: FastAPI):
    print("🚀 CyberGuard Backend Starting...")
    yield
    print("🛑 CyberGuard Backend Shutdown Complete.")


# =====================================
# FastAPI App Initialization
# =====================================

app = FastAPI(
    title="CyberGuard - Pod A",
    description="Multi-Tenant Security Monitoring Backend",
    version="1.0.0",
    lifespan=lifespan
)


# =====================================
# 🔐 Register Middleware
# =====================================

app.add_middleware(AuthMiddleware)


# =====================================
# Register Routers
# =====================================

app.include_router(auth_routes.router)
app.include_router(admin_routes.router)


# =====================================
# Health Check Endpoint
# =====================================

@app.get("/", tags=["Health"])
def health_check():
    return {
        "status": "Pod A Running Successfully",
        "service": "CyberGuard Backend",
        "version": "1.0.0"
    }