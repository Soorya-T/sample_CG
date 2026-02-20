from fastapi import APIRouter, Depends
from app.core.dependencies.rbac import require_role
from app.models.role_enum import Role
from app.models.user import User

router = APIRouter(
    prefix="/admin",
    tags=["Admin"]
)


@router.get("/dashboard")
def admin_dashboard(
    current_user: User = Depends(require_role(Role.SUPER_ADMIN))
):
    return {
        "message": "Admin access granted",
        "user": current_user.email
    }