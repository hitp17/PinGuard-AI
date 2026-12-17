import datetime
from typing import Generator
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
    create_engine,
)
from sqlalchemy.orm import declarative_base, relationship, sessionmaker
import os

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./pinguard.db")



# connect_args={"check_same_thread": False} is required for SQLite with FastAPI
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


# In database.py, update PinScanRecord table:
class PinScanRecord(Base):
    __tablename__ = "pin_scans"

    scan_id = Column(String(64), primary_key=True, index=True)
    scanned_at = Column(DateTime, default=datetime.datetime.utcnow, index=True)
    pin_url = Column(String(512), nullable=False, index=True)

    # --- NEW: Task Lifecycle Status ---
    status = Column(String(32), default="QUEUED", nullable=False, index=True) # QUEUED, PROCESSING, COMPLETED, FAILED
    error_message = Column(Text, nullable=True)
    # ----------------------------------

    # Ingested Pin Metadata
    title = Column(String(512), nullable=True)
    description = Column(Text, nullable=True)
    image_url = Column(String(1024), nullable=True)
    raw_destination_link = Column(String(1024), nullable=True)
    unshortened_destination_url = Column(String(1024), nullable=True)
    redirect_chain = Column(JSON, nullable=True)
    ocr_full_text = Column(Text, nullable=True)

    # NLP Signals
    nlp_scam_risk_score = Column(Float, default=0.0)
    nlp_classification_label = Column(String(64), nullable=True)
    nlp_confidence = Column(Float, default=0.0)
    nlp_matched_heuristics = Column(JSON, nullable=True)

    # URL Threat Intel
    target_domain = Column(String(256), nullable=True, index=True)
    domain_age_days = Column(Integer, nullable=True)
    is_newly_registered = Column(Boolean, default=False)
    ssl_valid = Column(Boolean, default=True)
    ssl_issuer = Column(String(256), nullable=True)
    vt_malicious_count = Column(Integer, default=0)
    vt_suspicious_count = Column(Integer, default=0)
    url_threat_flags = Column(JSON, nullable=True)

    # Brand Vision
    brand_detected = Column(String(128), nullable=True)
    brand_confidence = Column(Float, default=0.0)
    is_brand_impersonation = Column(Boolean, default=False)
    brand_evidence = Column(Text, nullable=True)

    # Sandbox Evidence
    landing_resolved_url = Column(String(1024), nullable=True)
    landing_page_title = Column(String(512), nullable=True)
    has_password_field = Column(Boolean, default=False)
    has_credit_card_field = Column(Boolean, default=False)
    screenshot_path = Column(String(512), nullable=True)
    landing_threat_indicators = Column(JSON, nullable=True)

    # Scoring & Explanations (nullable until scan completes)
    risk_score = Column(Float, nullable=True, index=True)
    risk_level = Column(String(32), nullable=True)
    verdict = Column(String(32), nullable=True)
    base_expected_score = Column(Float, default=0.0)
    top_explanations = Column(JSON, nullable=True)
    raw_feature_vector = Column(JSON, nullable=True)

    # MITRE ATT&CK
    primary_mitre_tactic = Column(String(64), nullable=True)
    mitre_tags = Column(JSON, nullable=True)
    mitre_techniques_detail = Column(JSON, nullable=True)

    incident = relationship("IncidentRecord", back_populates="scan", uselist=False)


class IncidentRecord(Base):
    __tablename__ = "incidents"

    incident_id = Column(String(64), primary_key=True, index=True)
    scan_id = Column(String(64), ForeignKey("pin_scans.scan_id"), nullable=False, unique=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow, index=True)
    pin_url = Column(String(512), nullable=False)
    verdict = Column(String(32), nullable=False)
    risk_score = Column(Float, nullable=False)
    risk_level = Column(String(32), nullable=False)
    mitre_tags = Column(JSON, nullable=True)

    # Analyst Review & Feedback
    analyst_review_status = Column(
        String(64), default="PENDING_REVIEW", nullable=False, index=True
    )
    analyst_id = Column(String(128), nullable=True)
    analyst_notes = Column(Text, nullable=True)
    corrected_risk_label = Column(String(32), nullable=True)
    resolved_at = Column(DateTime, nullable=True)

    # Relations
    scan = relationship("PinScanRecord", back_populates="incident")


def init_db():
    """Initializes tables on startup."""
    Base.metadata.create_all(bind=engine)


def get_db() -> Generator:
    """Dependency injector yielding a transactional SQLAlchemy session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()