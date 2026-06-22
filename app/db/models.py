"""SQLAlchemy models, engine, and pgvector wiring."""
from datetime import datetime, timezone

from pgvector.sqlalchemy import Vector
from sqlalchemy import (
    JSON,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    create_engine,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import declarative_base, sessionmaker

from app.core.config import get_settings

settings = get_settings()

# psycopg3 driver
_db_url = settings.database_url.replace(
    "postgresql://", "postgresql+psycopg://"
)
engine = create_engine(_db_url, pool_pre_ping=True, pool_size=10, max_overflow=20)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
Base = declarative_base()


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Batch(Base):
    __tablename__ = "batches"
    id = Column(Integer, primary_key=True)
    name = Column(String(255), default="scan")
    status = Column(String(50), default="created")  # created|ingesting|enriching|scoring|done|failed
    progress = Column(Integer, default=0)
    summary = Column(Text, default="")
    created_at = Column(DateTime, default=_utcnow)


class Host(Base):
    __tablename__ = "hosts"
    id = Column(Integer, primary_key=True)
    batch_id = Column(Integer, ForeignKey("batches.id", ondelete="CASCADE"), index=True)
    ip = Column(String(64), index=True)
    hostname = Column(String(512), default="")
    open_ports = Column(ARRAY(Integer), default=list)
    banners = Column(JSON, default=dict)
    http_title = Column(String(1024), default="")
    status_code = Column(Integer, default=0)

    # enrichment
    technologies = Column(JSON, default=list)     # ["Nginx 1.18", "WordPress 6.2"]
    sensitive_paths = Column(JSON, default=list)  # ["/.env", "/.git/HEAD"]
    country = Column(String(8), default="")
    asn = Column(String(64), default="")
    organization = Column(String(256), default="")

    # scoring
    anomaly_score = Column(Float, default=0.0)
    exposure_score = Column(Float, default=0.0)
    business_value_score = Column(Float, default=0.0)
    cve_score = Column(Float, default=0.0)
    priority_score = Column(Float, default=0.0)
    cves = Column(JSON, default=list)

    # clustering
    embedding = Column(Vector(settings.embedding_dim), nullable=True)
    cluster_id = Column(Integer, default=-1, index=True)
    umap_x = Column(Float, default=0.0)
    umap_y = Column(Float, default=0.0)

    # AI output
    rank_reason = Column(Text, default="")
    next_step = Column(Text, default="")
    attack_chain = Column(String(512), default="")

    created_at = Column(DateTime, default=_utcnow)


class Cluster(Base):
    __tablename__ = "clusters"
    id = Column(Integer, primary_key=True)
    batch_id = Column(Integer, ForeignKey("batches.id", ondelete="CASCADE"), index=True)
    cluster_id = Column(Integer)
    name = Column(String(256), default="")
    description = Column(Text, default="")


def init_db() -> None:
    """Create pgvector extension and all tables."""
    with engine.connect() as conn:
        conn.execute(text("CREATE EXTENSION IF NOT EXISTS vector"))
        conn.commit()
    Base.metadata.create_all(engine)
