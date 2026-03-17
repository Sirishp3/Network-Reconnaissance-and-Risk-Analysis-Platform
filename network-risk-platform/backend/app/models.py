from sqlalchemy import Column, Integer, String, Float, ForeignKey, DateTime
from sqlalchemy.orm import relationship
from datetime import datetime

from app.database import Base

class CVECache(Base):
    __tablename__ = "cve_cache"

    id = Column(Integer, primary_key=True, index=True)
    keyword = Column(String, nullable=False, index=True)
    cve_id = Column(String, nullable=False)
    severity = Column(String, nullable=True)
    score = Column(Float, nullable=True)
    published = Column(String, nullable=True)
    description = Column(String, nullable=True)
    fetched_at = Column(DateTime, default=datetime.utcnow)

class Scan(Base):
    __tablename__ = "scans"

    id = Column(Integer, primary_key=True, index=True)
    target = Column(String, nullable=False)
    hosts_scanned = Column(Integer, nullable=False)
    port_count_requested = Column(Integer, nullable=False)
    open_ports_found = Column(Integer, nullable=False)
    scan_duration_seconds = Column(Float, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)

    hosts = relationship("Host", back_populates="scan", cascade="all, delete-orphan")


class Host(Base):
    __tablename__ = "hosts"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scans.id"), nullable=False)
    ip_address = Column(String, nullable=False)
    risk_score = Column(Integer, nullable=False)
    risk_level = Column(String, nullable=False)
    ml_priority_score = Column(Integer, nullable=True)
    ml_priority_level = Column(String, nullable=True)

    scan = relationship("Scan", back_populates="hosts")
    findings = relationship("Finding", back_populates="host", cascade="all, delete-orphan")


class Finding(Base):
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, index=True)
    host_id = Column(Integer, ForeignKey("hosts.id"), nullable=False)
    port = Column(Integer, nullable=False)
    status = Column(String, nullable=False)
    service = Column(String, nullable=False)
    banner = Column(String, nullable=True)

    host = relationship("Host", back_populates="findings")