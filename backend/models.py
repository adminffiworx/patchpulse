from datetime import datetime, timezone
from sqlalchemy import String, DateTime, Text, Float, ForeignKey

from sqlalchemy.orm import Mapped, mapped_column
from database import Base


class Asset(Base):
    __tablename__ = "assets"
    from sqlalchemy import String, DateTime, Text, Float, ForeignKey

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    hostname: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    ip_address: Mapped[str | None] = mapped_column(String(45), nullable=True) # supports IPv4 & IPv6
    asset_type: Mapped[str] = mapped_column(String(50), default="server") # e.g., server, portal, workstation
    os_name: Mapped[str | None] = mapped_column(String(100), nullable=True)
    os_version: Mapped[str | None] = mapped_column(String(50), nullable=True)
    owner_agency: Mapped[str | None] = mapped_column(String(150), nullable=True)
    criticality: Mapped[str] = mapped_column(String(20), default="medium") # low, medium, high, critical
    status: Mapped[str] = mapped_column(String(30), default="active") # active, quarantined, decommissioned
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )

class Vulnerability(Base):
        __tablename__ = "vulnerabilities"

        id: Mapped[int] = mapped_column(primary_key=True, index=True)
        asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), index=True)
        cve_id: Mapped[str] = mapped_column(String(30), index=True)  # e.g., CVE-2026-12345
        title: Mapped[str] = mapped_column(String(255))
        cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)  # 0.0 - 10.0
        severity: Mapped[str] = mapped_column(String(20), default="medium")  # low, medium, high, critical
        patch_status: Mapped[str] = mapped_column(String(30), default="open")  # open, in_progress, patched, mitigated
        description: Mapped[str | None] = mapped_column(Text, nullable=True)
        detected_at: Mapped[datetime] = mapped_column(
            DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
        )
        resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)