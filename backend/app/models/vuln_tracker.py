"""
VulnOps — Vulnerability Tracker Model
Operational tracking layer for remediation management.
Maps 1:1 to the spreadsheet tracker — no scan/scoring data, just workflow.
"""
from sqlalchemy import Column, String, Text, Integer, Boolean, Date, ForeignKey, DateTime
from sqlalchemy.orm import relationship
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy import text as sa_text
from app.models.base import Base


class TrackerTenant(Base):
    """Tenant-addable label for grouping tracked vulns (e.g. CLOUD, OPS, ENG)."""
    __tablename__ = "tracker_tenants"

    tenant_id = Column(String, ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(120), nullable=False)

    tenant = relationship("Tenant")


class TrackerEntry(Base):
    """One row per tracked vulnerability — the operational spreadsheet in DB form."""
    __tablename__ = "vuln_tracker"

    tenant_id = Column(String, ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)

    # Which tracker tenant label (CLOUD, OPS, etc.)
    tracker_tenant_id = Column(String, ForeignKey("tracker_tenants.id", ondelete="SET NULL"), nullable=True, index=True)

    # Vuln identity — from Tenable CSV
    plugin_id = Column(String(32), nullable=True, index=True)
    plugin_name = Column(String(512), nullable=False)
    solution = Column(Text, nullable=True)

    # Operational fields
    count = Column(Integer, nullable=True, default=0)
    assigned_to = Column(String(255), nullable=True)
    # Owning engineer (P0 batch 3a). tenant_user sees/updates only rows assigned
    # to them unless granted tracker.read_all / tracker.write_all.
    assigned_user_id = Column(String, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    engineer_comment = Column(Text, nullable=True)
    status = Column(String(60), nullable=False, default="Open", index=True)
    blocker_comment = Column(Text, nullable=True)
    risk_register = Column(Boolean, nullable=False, default=False)
    alternative_control = Column(Text, nullable=True)

    # Dates
    date_identified = Column(Date, nullable=True)
    target_fix_date = Column(Date, nullable=True)
    date_resolved = Column(Date, nullable=True)

    # ── Vulnerability Manager fields (P4) ─────────────────────────────
    estate_id = Column(String, ForeignKey("client_estates.id", ondelete="SET NULL"), nullable=True, index=True)
    host_type = Column(String(1), nullable=True)          # S | D (spec: one item per estate+ht+plugin)
    severity = Column(String(10), nullable=True)
    ticket_ref = Column(String(120), nullable=True)
    change_ref = Column(String(120), nullable=True)
    patching = Column(String(120), nullable=True)
    it_team_at = Column(DateTime(timezone=True), nullable=True)
    it_team_by = Column(String, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    it_team_note = Column(Text, nullable=True)
    dev_start = Column(Integer, nullable=True)            # devices open when tracking started
    last_open = Column(Integer, nullable=True)            # devices open in latest upload
    start_upload_id = Column(String, nullable=True)
    checked_upload_id = Column(String, nullable=True)
    resolved_at = Column(DateTime(timezone=True), nullable=True)
    mostly_fixed = Column(Boolean, nullable=False, default=False, server_default="false")
    # Addendum 2 §7: prepared for a bulk untrack ("Marked to untrack" filter)
    mark_untrack = Column(Boolean, nullable=False, default=False, server_default="false")
    # short device keys open when tracking started (spec 6.8 devStart set)
    device_keys = Column(JSONB, nullable=False, default=list, server_default=sa_text("'[]'::jsonb"))
    created_by = Column(String, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    updated_by = Column(String, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)

    # Relationships
    tenant = relationship("Tenant")
    tracker_tenant = relationship("TrackerTenant")
