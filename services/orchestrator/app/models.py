"""
SQLAlchemy models for the orchestrator's PostgreSQL database.
You own this schema 100% - this is the single source of truth for job persistence.
"""

from sqlalchemy import Column, String, DateTime, Boolean, Float, Integer, Text, JSON, ForeignKey
from sqlalchemy.orm import declarative_base, relationship
from datetime import datetime
import uuid

Base = declarative_base()


class AnalysisJob(Base):
    """Main job record tracking the entire pipeline lifecycle."""
    __tablename__ = "analysis_jobs"
    
    job_id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    submitted_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    source = Column(String, nullable=False)  # ANALYST_UPLOAD, CUSTOMER_COMPLAINT_PORTAL, INTERBANK_API
    apk_filename = Column(String, nullable=False)
    apk_sha256 = Column(String, nullable=True)
    status = Column(String, nullable=False, default="QUEUED")  # JobStatus enum
    # FIX: the reaper and SLA-escalation tasks originally compared against
    # `submitted_at`, which is set once at upload time. That meant a job
    # that spent a while in Stage 1/2 could be reaped the instant it entered
    # Stage 3, and a CRITICAL alert's SLA clock effectively started at
    # upload instead of at "alert sent". Track the actual moments those
    # clocks should run from.
    stage_entered_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    alert_sent_at = Column(DateTime, nullable=True)
    incident_state = Column(String, nullable=False, default="OPEN")  # IncidentState enum
    
    # Store results as JSON for flexibility - these match the contract schemas
    ai_result = Column(JSON, nullable=True)
    sandbox_result = Column(JSON, nullable=True)
    risk_score = Column(JSON, nullable=True)
    
    # Report URLs
    report_pdf_url = Column(String, nullable=True)
    ioc_export_json_url = Column(String, nullable=True)
    
    # Alert tracking
    alert_webhook_sent = Column(Boolean, default=False, nullable=False)
    alert_escalated = Column(Boolean, default=False, nullable=False)
    
    # Timestamps for incident state transitions
    incident_opened_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    incident_under_review_at = Column(DateTime, nullable=True)
    incident_actioned_at = Column(DateTime, nullable=True)
    incident_closed_at = Column(DateTime, nullable=True)
    
    # Relationships
    findings = relationship("Finding", back_populates="job", cascade="all, delete-orphan")
    chat_messages = relationship("AnalystChatMessage", back_populates="job", cascade="all, delete-orphan")


class Finding(Base):
    """Findings from both AI_STATIC and SANDBOX_DYNAMIC sources."""
    __tablename__ = "findings"
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    job_id = Column(String, ForeignKey("analysis_jobs.job_id"), nullable=False)
    finding_id = Column(String, nullable=False)  # From contract
    
    source = Column(String, nullable=False)  # FindingSource enum
    severity = Column(String, nullable=False)  # FindingSeverity enum
    title = Column(String, nullable=False)
    class_name = Column(String, nullable=True)
    method_signature = Column(String, nullable=True)
    description = Column(Text, nullable=False)
    evidence_weight = Column(Float, nullable=False)
    citation_validated = Column(Boolean, default=False, nullable=False)
    corroborated_at_runtime = Column(Boolean, nullable=True)
    
    job = relationship("AnalysisJob", back_populates="findings")


class AnalystChatMessage(Base):
    """Chat messages for the evidence-grounded AI analyst feature."""
    __tablename__ = "analyst_chat_messages"
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    job_id = Column(String, ForeignKey("analysis_jobs.job_id"), nullable=False)
    question = Column(Text, nullable=False)
    answer = Column(Text, nullable=False)
    evidence_cited = Column(JSON, nullable=True)  # List of finding_ids used
    confidence_score = Column(Float, nullable=True)  # Based on evidence density
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    
    job = relationship("AnalysisJob", back_populates="chat_messages")
