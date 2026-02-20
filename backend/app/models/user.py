"""
User Model
==========

Security Features:
- Strict tenant isolation (tenant_id required)
- Account lock after 5 failed attempts
- Token version for JWT invalidation
- Enum-based role enforcement (STRICT MODE)
"""

import uuid
from sqlalchemy import (
    Column,
    String,
    Boolean,
    Integer,
    DateTime,
    ForeignKey,
    Enum
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.sql import func
from sqlalchemy.orm import relationship
from app.db.base import Base
from app.models.role_enum import Role


class User(Base):
    """
    User entity representing authenticated system users.

    Multi-Tenant Enforcement:
    Every user must belong to an organization.

    Security Controls:
    - failed_attempts counter
    - account lock flag
    - token_version for forced logout
    - Strict Enum-based role enforcement
    """

    __tablename__ = "users"

    id = Column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4
    )

    # ==========================
    # Tenant Isolation
    # ==========================
    tenant_id = Column(
        UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )

    organization = relationship("Organization")

    # ==========================
    # Authentication
    # ==========================
    email = Column(
        String(255),
        unique=True,
        nullable=False,
        index=True
    )

    hashed_password = Column(
        String,
        nullable=False
    )

    # ==========================
    # Authorization (STRICT ENUM)
    # ==========================
    role = Column(
        Enum(Role, name="role_enum"),
        nullable=False,
        default=Role.READ_ONLY
    )

    # ==========================
    # Account Status
    # ==========================
    is_active = Column(
        Boolean,
        default=True
    )

    # Lockout Protection
    failed_attempts = Column(
        Integer,
        default=0
    )

    is_locked = Column(
        Boolean,
        default=False
    )

    # JWT Version Control
    token_version = Column(
        Integer,
        default=1
    )

    created_at = Column(
        DateTime(timezone=True),
        server_default=func.now()
    )

    def __repr__(self) -> str:
        return f"<User(email={self.email}, role={self.role.name})>"