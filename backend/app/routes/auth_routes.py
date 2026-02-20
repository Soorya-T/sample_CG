"""
Authentication Routes
=====================

Handles:
- User login
- Token refresh
- Logout (token invalidation)
- JWT token generation
- Password verification

Security Features:
- Multi-tenant aware
- Account lockout handling
- Token version validation
"""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from pydantic import BaseModel

from app.db.session import get_db
from app.models.user import User
from app.services.auth_service import AuthService, AuthError
from app.core.dependencies.auth import get_current_user


# =====================================
# Pydantic Schemas
# =====================================

class LoginRequest(BaseModel):
    email: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"


class RefreshRequest(BaseModel):
    refresh_token: str


# =====================================
# Router Setup
# =====================================

router = APIRouter(
    prefix="/auth",
    tags=["Authentication"]
)


# =====================================
# Login Endpoint
# =====================================

@router.post("/login", response_model=TokenResponse)
def login(request: LoginRequest, db: Session = Depends(get_db)):
    """
    Authenticate user and return JWT access & refresh tokens.
    Locks account after 5 failed attempts.
    """

    auth_service = AuthService(db)

    user = db.query(User).filter(User.email == request.email).first()

    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials"
        )

    if user.is_locked:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is locked due to multiple failed login attempts"
        )

    # Verify password
    if not auth_service.verify_password(request.password, user.hashed_password):
        user.failed_attempts += 1

        if user.failed_attempts >= 5:
            user.is_locked = True

        db.commit()

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials"
        )

    # Reset failed attempts on success
    user.failed_attempts = 0
    db.commit()

    return auth_service.get_tokens_for_user(user)


# =====================================
# Refresh Token Endpoint
# =====================================

@router.post("/refresh", response_model=TokenResponse)
def refresh_token(request: RefreshRequest, db: Session = Depends(get_db)):
    """
    Refresh JWT access token using a valid refresh token.
    """

    auth_service = AuthService(db)

    try:
        payload = auth_service.decode_token(request.refresh_token)

        user_id = payload.get("sub")
        token_version = payload.get("token_version")

        if user_id is None or token_version is None:
            raise AuthError("Invalid token payload")

        # UUID is string — DO NOT cast to int
        user = db.query(User).filter(User.id == user_id).first()

        if not user:
            raise AuthError("User not found")

        if user.token_version != token_version:
            raise AuthError("Token version mismatch")

        if user.is_locked or not user.is_active:
            raise AuthError("Account disabled")

        return auth_service.get_tokens_for_user(user)

    except AuthError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token"
        )

    except Exception as e:
        print("REFRESH ERROR:", str(e))
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal server error"
        )


# =====================================
# Logout Endpoint (Token Invalidation)
# =====================================

@router.post("/logout")
def logout(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Invalidate all tokens for the current user
    by bumping token_version.
    """

    current_user.token_version += 1
    db.commit()

    return {"message": "Successfully logged out"}