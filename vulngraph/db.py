import os
import uuid
from datetime import datetime
from sqlalchemy import JSON, ForeignKey, ForeignKeyConstraint, UniqueConstraint, create_engine, func
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column

engine = create_engine(os.getenv("DATABASE_URL", "postgresql+psycopg://vulngraph:localdev@127.0.0.1:5432/vulngraph"),
                       pool_pre_ping=True)

class Base(DeclarativeBase):
    pass

def pk():
    return mapped_column(primary_key=True, default=uuid.uuid4)

def ref(target: str):
    return mapped_column(ForeignKey(target, ondelete="CASCADE"), index=True)

class Tenant(Base):
    __tablename__ = "tenants"
    id: Mapped[uuid.UUID] = pk()
    name: Mapped[str]

class Application(Base):
    __tablename__ = "applications"
    __table_args__ = (UniqueConstraint("id", "tenant_id"), UniqueConstraint("tenant_id", "name"))
    id: Mapped[uuid.UUID] = pk()
    tenant_id: Mapped[uuid.UUID] = ref("tenants.id")
    name: Mapped[str]
    criticality: Mapped[float] = mapped_column(default=0.5)

class Sbom(Base):
    __tablename__ = "sboms"
    __table_args__ = (
        UniqueConstraint("application_id", "sha256"),
        # an SBOM can never point at another tenant's application
        ForeignKeyConstraint(["application_id", "tenant_id"], ["applications.id", "applications.tenant_id"],
                             ondelete="CASCADE"),
    )
    id: Mapped[uuid.UUID] = pk()
    tenant_id: Mapped[uuid.UUID] = ref("tenants.id")
    application_id: Mapped[uuid.UUID] = mapped_column(index=True)
    filename: Mapped[str]
    spec_version: Mapped[str]
    sha256: Mapped[str]
    warnings: Mapped[list] = mapped_column(JSON)
    document: Mapped[dict | None] = mapped_column(JSON)
    uploaded_at: Mapped[datetime] = mapped_column(server_default=func.now())

class Component(Base):
    __tablename__ = "components"
    __table_args__ = (UniqueConstraint("sbom_id", "bom_ref"),)
    id: Mapped[uuid.UUID] = pk()
    sbom_id: Mapped[uuid.UUID] = ref("sboms.id")
    bom_ref: Mapped[str]
    name: Mapped[str]
    version: Mapped[str | None]
    purl: Mapped[str | None] = mapped_column(index=True)
    relation: Mapped[str]
    raw: Mapped[dict] = mapped_column(JSON)

class DependencyEdge(Base):
    __tablename__ = "dependency_edges"
    __table_args__ = (UniqueConstraint("sbom_id", "parent_ref", "child_ref"),)
    id: Mapped[uuid.UUID] = pk()
    sbom_id: Mapped[uuid.UUID] = ref("sboms.id")
    parent_ref: Mapped[str]
    child_ref: Mapped[str]

class User(Base):
    __tablename__ = "users"
    id: Mapped[uuid.UUID] = pk()
    email: Mapped[str] = mapped_column(unique=True)
    password_hash: Mapped[str]
    is_active: Mapped[bool] = mapped_column(default=True)

class Membership(Base):
    __tablename__ = "tenant_memberships"
    id: Mapped[uuid.UUID] = pk()
    tenant_id: Mapped[uuid.UUID] = ref("tenants.id")
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), unique=True)
    role: Mapped[str]

def session():
    with Session(engine) as s:
        yield s

class ScanJob(Base):
    __tablename__ = "scan_jobs"
    id: Mapped[uuid.UUID] = pk()
    sbom_id: Mapped[uuid.UUID] = ref("sboms.id")
    status: Mapped[str] = mapped_column(default="queued")
    error: Mapped[str | None]
    result: Mapped[dict | None] = mapped_column(JSON)  # unchecked components, source errors
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]

class Finding(Base):
    __tablename__ = "vulnerability_findings"
    id: Mapped[uuid.UUID] = pk()
    sbom_id: Mapped[uuid.UUID] = ref("sboms.id")
    score: Mapped[float]
    priority: Mapped[str]
    data: Mapped[dict] = mapped_column(JSON)
