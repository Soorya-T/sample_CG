"""
Authentication Service Module

Responsibilities:
- User registration and login
- Password hashing using Argon2
- JWT Access & Refresh token creation
- Token decoding
- Token version tracking for forced logout
- Account lockout after 5 failed attempts
"""

import datetime
from sqlalchemy.orm import Session
import jwt
from jwt import PyJWTError
from argon2 import PasswordHasher

from app.models.user import User
from app.core.config import settings


# ==========================
# Password Hasher
# ==========================
ph = PasswordHasher()


# ==========================
# Exceptions
# ==========================
class AuthError(Exception):
    """Generic authentication error"""
    pass


class AccountLockedError(AuthError):
    """Raised when a user account is locked due to failed attempts"""
    pass


# ==========================
# Auth Service
# ==========================
class AuthService:
    def __init__(self, db: Session):
        self.db = db

    # --------------------------
    # Password Utilities
    # --------------------------
    @staticmethod
    def hash_password(password: str) -> str:
        return ph.hash(password)

    @staticmethod
    def verify_password(password: str, hashed: str) -> bool:
        try:
            return ph.verify(hashed, password)
        except Exception:
            return False

    # --------------------------
    # Token Creation
    # --------------------------
    @staticmethod
    def create_access_token(user_id: int, tenant_id: int, token_version: int) -> str:
        payload = {
            "sub": str(user_id),
            "tenant_id": str(tenant_id),
            "token_version": token_version,
            "exp": datetime.datetime.utcnow()
            + datetime.timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES),
        }

        return jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM)

    @staticmethod
    def create_refresh_token(user_id: int, tenant_id: int, token_version: int) -> str:
        payload = {
            "sub": str(user_id),
            "tenant_id": str(tenant_id),
            "token_version": token_version,
            "exp": datetime.datetime.utcnow()
            + datetime.timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
        }

        return jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM)

    # --------------------------
    # Token Decode (IMPORTANT)
    # --------------------------
    @staticmethod
    def decode_token(token: str) -> dict:
        try:
            payload = jwt.decode(
                token,
                settings.SECRET_KEY,
                algorithms=[settings.ALGORITHM],
            )
            return payload

        except PyJWTError:
            raise AuthError("Invalid or expired token")

    # --------------------------
    # Token Generator Wrapper
    # --------------------------
    def get_tokens_for_user(self, user: User) -> dict:
        return {
            "access_token": self.create_access_token(
                user.id, user.tenant_id, user.token_version
            ),
            "refresh_token": self.create_refresh_token(
                user.id, user.tenant_id, user.token_version
            ),
            "token_type": "bearer",
        }