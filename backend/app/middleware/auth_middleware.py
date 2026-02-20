from starlette.middleware.base import BaseHTTPMiddleware
from fastapi import Request
from jose import jwt, JWTError

from app.core.config import settings


class AuthMiddleware(BaseHTTPMiddleware):
    """
    Extracts JWT from Authorization header
    and injects tenant_id + user_id into request.state
    """

    async def dispatch(self, request: Request, call_next):

        request.state.user_id = None
        request.state.tenant_id = None

        auth_header = request.headers.get("Authorization")

        if auth_header and auth_header.startswith("Bearer "):
            token = auth_header.split(" ")[1]

            try:
                payload = jwt.decode(
                    token,
                    settings.SECRET_KEY,
                    algorithms=[settings.ALGORITHM],
                )

                request.state.user_id = payload.get("sub")
                request.state.tenant_id = payload.get("tenant_id")

            except JWTError:
                pass  # Let dependency handle failure

        response = await call_next(request)
        return response