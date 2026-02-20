"""
Security Module

Handles:
- Password hashing with Argon2
- JWT token creation (access + refresh)
- Token verification
"""

from datetime import datetime, timedelta, timezone
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
import jwt
from app.core.config import settings

# =========================
# Password Hasher
# =========================
ph = PasswordHasher()

def hash_password(password: str) -> str:
    """
    Hash a plaintext password using Argon2.

    Args:
        password (str): Plain password

    Returns:
        str: Hashed password
    """
    return ph.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """
    Verify a password against its hash.

    Args:
        plain_password (str): Password from login
        hashed_password (str): Stored hash from DB

    Returns:
        bool: True if matches, else False
    """
    try:
        return ph.verify(hashed_password, plain_password)
    except VerifyMismatchError:
        return False


# =========================
# JWT Token Utilities
# =========================
def create_access_token(data: dict, expires_minutes: int = settings.ACCESS_TOKEN_EXPIRE_MINUTES) -> str:
    """
    Create a JWT access token (short-lived).

    Args:
        data (dict): Payload to encode
        expires_minutes (int): Expiry in minutes

    Returns:
        str: JWT token
    """
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(minutes=expires_minutes)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def create_refresh_token(data: dict, expires_days: int = settings.REFRESH_TOKEN_EXPIRE_DAYS) -> str:
    """
    Create a JWT refresh token (long-lived).

    Args:
        data (dict): Payload to encode
        expires_days (int): Expiry in days

    Returns:
        str: JWT token
    """
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(days=expires_days)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def decode_token(token: str) -> dict:
    """
    Decode a JWT token and return payload.

    Raises jwt.ExpiredSignatureError if token expired
    Raises jwt.InvalidTokenError if invalid
    """
    return jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])