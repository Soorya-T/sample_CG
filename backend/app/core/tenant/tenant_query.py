from sqlalchemy.orm import Session
from fastapi import HTTPException, status
from app.models.role_enum import Role


def tenant_query(db: Session, model, current_user):
    """
    Automatically filters queries by tenant_id.
    SUPER_ADMIN can access all tenants.
    """

    if current_user.role == Role.SUPER_ADMIN:
        return db.query(model)

    return db.query(model).filter(
        model.tenant_id == current_user.tenant_id
    )