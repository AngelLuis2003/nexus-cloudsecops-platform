from datetime import datetime, timezone
from typing import Literal
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy.orm import Session

from app.audit import append_audit_event
from app.database import User, get_db
from app.security import get_current_user, hash_password

router = APIRouter(prefix="/api/v1/users", tags=["User Administration"])
Role = Literal["admin", "analyst", "viewer"]


class UserResponse(BaseModel):
    id: str
    email: EmailStr
    role: str
    is_active: bool
    created_at: datetime


class UserCreate(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=256)
    role: Role = "analyst"


class UserUpdate(BaseModel):
    role: Role | None = None
    is_active: bool | None = None


def _require_admin(user: User) -> None:
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Administrator role required.")


def _response(user: User) -> UserResponse:
    return UserResponse(
        id=user.id,
        email=user.email,
        role=user.role,
        is_active=user.is_active,
        created_at=user.created_at,
    )


@router.get("", response_model=list[UserResponse])
def list_users(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[UserResponse]:
    _require_admin(current_user)
    return [_response(user) for user in db.query(User).order_by(User.email.asc()).all()]


@router.post("", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def create_user(
    payload: UserCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> UserResponse:
    _require_admin(current_user)
    email = str(payload.email).strip().lower()
    if db.query(User).filter(User.email == email).first():
        raise HTTPException(status_code=409, detail="An account with this email already exists.")

    user = User(
        id=str(uuid4()),
        email=email,
        password_hash=hash_password(payload.password),
        role=payload.role,
        is_active=True,
        created_at=datetime.now(timezone.utc),
    )
    db.add(user)
    append_audit_event(
        db,
        module="identity",
        entity_type="user",
        entity_id=user.id,
        action="created",
        summary=f"Created {payload.role} account {email}.",
        actor=current_user.email,
        changes={"role": payload.role, "is_active": True},
    )
    db.commit()
    db.refresh(user)
    return _response(user)


@router.patch("/{user_id}", response_model=UserResponse)
def update_user(
    user_id: str,
    payload: UserUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> UserResponse:
    _require_admin(current_user)
    changes = payload.model_dump(exclude_unset=True)
    if not changes:
        raise HTTPException(status_code=422, detail="Provide a role or account status to update.")
    if any(value is None for value in changes.values()):
        raise HTTPException(status_code=422, detail="Role and account status cannot be null.")

    user = db.query(User).filter(User.id == user_id).first()
    if user is None:
        raise HTTPException(status_code=404, detail="User account not found.")

    if user.id == current_user.id and (
        changes.get("is_active") is False or changes.get("role", user.role) != "admin"
    ):
        raise HTTPException(status_code=409, detail="You cannot disable or demote your own administrator account.")

    will_remain_admin = user.role == "admin" and (
        changes.get("role", user.role) == "admin" and changes.get("is_active", user.is_active)
    )
    if user.role == "admin" and user.is_active and not will_remain_admin:
        active_admins = db.query(User).filter(User.role == "admin", User.is_active.is_(True)).count()
        if active_admins <= 1:
            raise HTTPException(status_code=409, detail="The last active administrator cannot be demoted or disabled.")

    previous = {"role": user.role, "is_active": user.is_active}
    for field, value in changes.items():
        setattr(user, field, value)
    updated = {"role": user.role, "is_active": user.is_active}
    append_audit_event(
        db,
        module="identity",
        entity_type="user",
        entity_id=user.id,
        action="updated",
        summary=f"Updated account access for {user.email}.",
        actor=current_user.email,
        changes={"before": previous, "after": updated},
    )
    db.commit()
    db.refresh(user)
    return _response(user)
