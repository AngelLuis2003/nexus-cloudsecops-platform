import os
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pwdlib import PasswordHash
from sqlalchemy.orm import Session

from app.database import User, get_db

_password_hash = PasswordHash.recommended()
_bearer = HTTPBearer(auto_error=False)
_ALGORITHM = "HS256"
_ACCESS_TOKEN_MINUTES = 30


def hash_password(password: str) -> str:
    return _password_hash.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    return _password_hash.verify(password, password_hash)


def _secret_key() -> str:
    secret = os.getenv("JWT_SECRET_KEY", "")
    if len(secret) < 32:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication is not configured on this server.",
        )
    return secret


def create_access_token(user: User) -> str:
    now = datetime.now(timezone.utc)
    payload: dict[str, Any] = {
        "sub": user.id,
        "role": user.role,
        "iat": now,
        "exp": now + timedelta(minutes=_ACCESS_TOKEN_MINUTES),
    }
    return jwt.encode(payload, _secret_key(), algorithm=_ALGORITHM)


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    db: Session = Depends(get_db),
) -> User:
    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired access token.",
        headers={"WWW-Authenticate": "Bearer"},
    )
    if credentials is None:
        raise unauthorized
    try:
        payload = jwt.decode(
            credentials.credentials,
            _secret_key(),
            algorithms=[_ALGORITHM],
        )
        user_id = payload.get("sub")
        if not user_id:
            raise unauthorized
    except HTTPException:
        raise
    except jwt.InvalidTokenError:
        raise unauthorized

    user = db.query(User).filter(User.id == user_id).first()
    if user is None or not user.is_active:
        raise unauthorized
    return user


_ALLOWED_ROLES = {"admin", "analyst", "viewer"}
_WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def enforce_role_permissions(
    request: Request,
    current_user: User = Depends(get_current_user),
) -> User:
    """Enforce the platform's baseline role policy for protected API routes.

    Administrators and analysts may perform operational changes. Viewers are
    read-only. Unknown or disabled role values fail closed.
    """
    role = (current_user.role or "").strip().lower()
    if role not in _ALLOWED_ROLES:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This account role is not authorized to access NEXUS operations.",
        )
    if request.method.upper() in _WRITE_METHODS and role == "viewer":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Viewer accounts have read-only access.",
        )
    return current_user
