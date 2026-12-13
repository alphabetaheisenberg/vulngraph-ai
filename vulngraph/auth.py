import os
import time
import uuid
from datetime import datetime, timedelta, timezone
import jwt
from argon2 import PasswordHasher
from argon2.exceptions import Argon2Error
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from sqlalchemy import select
from sqlalchemy.orm import Session
from .db import Membership, User, session

SECRET = os.getenv("SECRET_KEY", "")
if len(SECRET) < 32:
    raise RuntimeError("Set SECRET_KEY to a random value of at least 32 characters")

ROLES = ("TENANT_ADMIN", "SECURITY_ANALYST", "DEVELOPER", "VIEWER")
hasher = PasswordHasher()  # Argon2id
DUMMY = hasher.hash("timing-equaliser")
failures: dict[tuple, list[float]] = {}  # per process
bearer = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")
router = APIRouter(prefix="/api/v1/auth")

@router.post("/login")
def login(request: Request, form: OAuth2PasswordRequestForm = Depends(), s: Session = Depends(session)):
    email = form.username.strip().lower()
    key = (request.client.host if request.client else "", email)
    recent = [t for t in failures.get(key, []) if time.monotonic() - t < 900]
    if len(recent) >= 5:
        raise HTTPException(429, "Too many attempts, try again later")
    user = s.scalar(select(User).where(User.email == email))
    try:
        hasher.verify(user.password_hash if user else DUMMY, form.password)
    except Argon2Error:
        user = None
    if not user or not user.is_active:
        failures[key] = recent + [time.monotonic()]
        raise HTTPException(401, "Wrong email or password")
    failures.pop(key, None)
    expires = datetime.now(timezone.utc) + timedelta(hours=1)
    token = jwt.encode({"sub": str(user.id), "exp": expires}, SECRET, algorithm="HS256")
    return {"access_token": token, "token_type": "bearer"}

def current(token: str = Depends(bearer), s: Session = Depends(session)) -> tuple[User, Membership]:
    """Role and tenant come from the database on each request, never from the client."""
    try:
        claims = jwt.decode(token, SECRET, algorithms=["HS256"], options={"require": ["sub", "exp"]})
        user = s.get(User, uuid.UUID(claims["sub"]))
    except (jwt.PyJWTError, ValueError):
        user = None
    member = user and user.is_active and s.scalar(select(Membership).where(Membership.user_id == user.id))
    if not member:
        raise HTTPException(401, "Not authenticated", headers={"WWW-Authenticate": "Bearer"})
    return user, member

def requires(*roles: str):
    def check(who=Depends(current)) -> uuid.UUID:
        if who[1].role not in (roles or ROLES):
            raise HTTPException(403, "Your role does not allow this")
        return who[1].tenant_id
    return check

@router.get("/me")
def me(who=Depends(current)):
    return {"email": who[0].email, "role": who[1].role, "tenant_id": who[1].tenant_id}
