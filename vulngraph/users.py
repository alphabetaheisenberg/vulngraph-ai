"""Create a user: python -m vulngraph.users EMAIL ORGANISATION ROLE"""
import argparse
from getpass import getpass
from sqlalchemy import select
from sqlalchemy.orm import Session
from .auth import ROLES, hasher
from .db import Membership, Tenant, User, engine

def create(email: str, organisation: str, role: str, password: str):
    if role not in ROLES or len(password) < 12:
        raise ValueError("Role must be valid and password at least 12 characters")
    with Session(engine) as s:
        tenant = s.scalar(select(Tenant).where(Tenant.name == organisation).limit(1))
        if not tenant:
            tenant = Tenant(name=organisation)
            s.add(tenant)
        user = User(email=email.strip().lower(), password_hash=hasher.hash(password))
        s.add(user)
        s.flush()
        s.add(Membership(tenant_id=tenant.id, user_id=user.id, role=role))
        s.commit()

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("email")
    ap.add_argument("organisation")
    ap.add_argument("role", choices=ROLES)
    a = ap.parse_args()
    create(a.email, a.organisation, a.role, getpass("Password (12+ characters): "))
    print("User created")
