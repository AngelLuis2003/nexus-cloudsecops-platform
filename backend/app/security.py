import os
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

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


_WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

# Least-privilege role matrix. Administrators retain full access; viewers are
# read-only; analysts can change operational response records but cannot alter
# governance/compliance assessments or identity/administrative configuration.
_MODULE_PERMISSIONS: dict[str, dict[str, set[str]]] = {
    "admin": {"*": {"read", "write"}},
    "analyst": {
        "assets": {"read"},
        "audit_events": {"read"},
        "compliance": {"read"},
        "incidents": {"read", "write"},
        "overview": {"read"},
        "risk_cases": {"read", "write"},
        "risk_correlation": {"read"},
        "threats": {"read", "write"},
        "vulnerabilities": {"read", "write"},
    },
    "viewer": {
        "assets": {"read"},
        "audit_events": {"read"},
        "compliance": {"read"},
        "incidents": {"read"},
        "overview": {"read"},
        "risk_cases": {"read"},
        "risk_correlation": {"read"},
        "threats": {"read"},
        "vulnerabilities": {"read"},
    },
}


def require_module_access(module: str) -> Callable:
    """Build a dependency enforcing read/write access for one API module."""
    def dependency(
        request: Request,
        current_user: User = Depends(get_current_user),
    ) -> User:
        role = (current_user.role or "").strip().lower()
        action = "write" if request.method.upper() in _WRITE_METHODS else "read"
        permissions = _MODULE_PERMISSIONS.get(role, {})
        allowed = permissions.get("*", set()) | permissions.get(module, set())
        if action not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{role or 'unknown'}' does not have {action} access to module '{module}'.",
            )
        return current_user

    return dependency


def enforce_role_permissions(
    request: Request,
    current_user: User = Depends(get_current_user),
) -> User:
    """Backward-compatible baseline guard; new routers should use module policies."""
    role = (current_user.role or "").strip().lower()
    if role not in _MODULE_PERMISSIONS:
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
