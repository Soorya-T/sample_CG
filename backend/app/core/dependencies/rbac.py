from fastapi import Depends, HTTPException, status
from app.models.user import User
from app.models.role_enum import Role
from app.core.dependencies.auth import get_current_user


def require_role(*allowed_roles: Role):
    """
    Strict RBAC enforcement.
    Role is validated against DB-backed Enum.
    """

    def role_checker(current_user: User = Depends(get_current_user)):

        if current_user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions"
            )

        return current_user

    return role_checker