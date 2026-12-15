"""
VulnOps — Vulnerability Manager models (P1–P5).

Hierarchy: tenants (organisation, hard boundary) -> client_estates -> estate-owned records.
Every table carries tenant_id; estate-owned tables also carry estate_id.
Days are stored as DATE (the spec's day numbers are a presentation detail).
"""
from datetime import date, datetime
from typing import Optional

from sqlalchemy import (Boolean, Date, DateTime, Float, ForeignKey, Index, Integer, String, Text,
                        UniqueConstraint)
from sqlalchemy import text as sa_text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base

_JSON_LIST = sa_text("'[]'::jsonb")
_JSON_OBJ = sa_text("'{}'::jsonb")


# ── P1 estates ────────────────────────────────────────────────────────────
class ClientEstate(Base):
    __tablename__ = "client_estates"
    __table_args__ = (UniqueConstraint("tenant_id", "code", name="uq_client_estates_tenant_code"),
                      Index("ix_client_estates_tenant_id", "tenant_id"))

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    code: Mapped[str] = mapped_column(String(16), nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    color: Mapped[str] = mapped_column(String(16), nullable=False, default="#64748b")
    sort_order: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    # Archived by a superadmin (reversible): hidden from the VM (is_active false); data kept.
    archived_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    archived_by: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    subdivision_config: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict, server_default=_JSON_OBJ)
    # Tenable AssetOwner tag values that map to this estate (spec 2.4)
    asset_owner_tags: Mapped[list] = mapped_column(JSONB, nullable=False, default=list, server_default=_JSON_LIST)
    # File-name tokens for detection (spec 4.4), checked in sort_order
    filename_hints: Mapped[list] = mapped_column(JSONB, nullable=False, default=list, server_default=_JSON_LIST)
    # FNV-1a 8-hex hashes of asset ids in the newest upload (spec 4.1)
    fingerprint: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    fingerprint_week: Mapped[Optional[date]] = mapped_column(Date, nullable=True)


class UserEstateAccess(Base):
    """Explicit estate grants. A user with NO rows can see every estate in
    their tenant (spec: engineers work across all estates)."""
    __tablename__ = "user_estate_access"
    __table_args__ = (UniqueConstraint("user_id", "estate_id", name="uq_user_estate_access"),
                      Index("ix_user_estate_access_user_id", "user_id"))

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    estate_id: Mapped[str] = mapped_column(ForeignKey("client_estates.id", ondelete="CASCADE"), nullable=False)
    access: Mapped[str] = mapped_column(String(10), nullable=False, default="write")  # read | write


# ── P2 uploads / snapshots ────────────────────────────────────────────────
class VmUploadBatch(Base):
    """A multi-file upload awaiting review (preview), then committed."""
    __tablename__ = "vm_upload_batches"
    __table_args__ = (Index("ix_vm_upload_batches_tenant_id", "tenant_id"),)

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    kind: Mapped[str] = mapped_column(String(20), nullable=False)          # weekly | scan_health
    week_ending: Mapped[date] = mapped_column(Date, nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="parsing")
    items: Mapped[list] = mapped_column(JSONB, nullable=False, default=list, server_default=_JSON_LIST)
    created_by: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    committed_by: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    result: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict, server_default=_JSON_OBJ)


class VmUpload(Base):
    """One saved weekly (or scan-health) upload for an estate and week."""
    __tablename__ = "vm_uploads"
    __table_args__ = (
        Index("ix_vm_uploads_tenant_estate_kind", "tenant_id", "estate_id", "kind", "week_ending"),
        Index("uq_vm_uploads_current", "estate_id", "kind", "week_ending", unique=True,
              postgresql_where=sa_text("is_current")),
    )

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    estate_id: Mapped[str] = mapped_column(ForeignKey("client_estates.id", ondelete="CASCADE"), nullable=False)
    kind: Mapped[str] = mapped_column(String(20), nullable=False, default="weekly")
    week_ending: Mapped[date] = mapped_column(Date, nullable=False)
    file_name: Mapped[str] = mapped_column(String(500), nullable=False)
    is_current: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    replaces_upload_id: Mapped[Optional[str]] = mapped_column(
        ForeignKey("vm_uploads.id", ondelete="SET NULL"), nullable=True)
    uploaded_by: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    batch_id: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    detection: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict, server_default=_JSON_OBJ)
    warnings: Mapped[list] = mapped_column(JSONB, nullable=False, default=list, server_default=_JSON_LIST)
    counts: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict, server_default=_JSON_OBJ)


class VmPlugin(Base):
    __tablename__ = "vm_plugins"
    __table_args__ = (UniqueConstraint("tenant_id", "plugin_id", name="uq_vm_plugins_tenant_plugin"),)

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    plugin_id: Mapped[str] = mapped_column(String(16), nullable=False)
    name: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    family: Mapped[Optional[str]] = mapped_column(String(256), nullable=True)
    severity: Mapped[str] = mapped_column(String(10), nullable=False, default="Info")
    cvss: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    cvss_source: Mapped[Optional[str]] = mapped_column(String(2), nullable=True)
    vpr: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    epss: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    kev: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    exploit: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    patch_published: Mapped[Optional[date]] = mapped_column(Date, nullable=True)
    unsupported: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    cves: Mapped[Optional[str]] = mapped_column(String(8000), nullable=True)


class VmAsset(Base):
    __tablename__ = "vm_assets"
    __table_args__ = (UniqueConstraint("estate_id", "tenable_asset_id", name="uq_vm_assets_estate_asset"),
                      Index("ix_vm_assets_tenant_short_key", "tenant_id", "short_key"),
                      Index("ix_vm_assets_tenant_ipv4", "tenant_id", "ipv4"))

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    estate_id: Mapped[str] = mapped_column(ForeignKey("client_estates.id", ondelete="CASCADE"), nullable=False)
    tenable_asset_id: Mapped[str] = mapped_column(String(64), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    short_key: Mapped[str] = mapped_column(String(255), nullable=False)
    aliases: Mapped[Optional[str]] = mapped_column(String(300), nullable=True)
    host_type: Mapped[str] = mapped_column(String(1), nullable=False, default="O")   # S | D | O
    os: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    ipv4: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    fqdn: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    asset_owner: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    last_auth_scan: Mapped[Optional[date]] = mapped_column(Date, nullable=True)
    last_licensed_scan: Mapped[Optional[date]] = mapped_column(Date, nullable=True)
    last_upload_id: Mapped[Optional[str]] = mapped_column(String, nullable=True)


class VmFinding(Base):
    __tablename__ = "vm_findings"
    __table_args__ = (Index("ix_vm_findings_upload", "upload_id"),
                      Index("ix_vm_findings_estate_plugin", "estate_id", "plugin_id"),
                      Index("ix_vm_findings_asset", "asset_id"))

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    estate_id: Mapped[str] = mapped_column(ForeignKey("client_estates.id", ondelete="CASCADE"), nullable=False)
    upload_id: Mapped[str] = mapped_column(ForeignKey("vm_uploads.id", ondelete="CASCADE"), nullable=False)
    asset_id: Mapped[str] = mapped_column(ForeignKey("vm_assets.id", ondelete="CASCADE"), nullable=False)
    finding_key: Mapped[str] = mapped_column(String(80), nullable=False)
    plugin_id: Mapped[str] = mapped_column(String(16), nullable=False)
    state: Mapped[str] = mapped_column(String(1), nullable=False)        # A N R F
    first_seen: Mapped[Optional[date]] = mapped_column(Date, nullable=True)
    resurfaced: Mapped[Optional[date]] = mapped_column(Date, nullable=True)
    last_fixed: Mapped[Optional[date]] = mapped_column(Date, nullable=True)
    last_seen: Mapped[Optional[date]] = mapped_column(Date, nullable=True)
    age_days: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    port: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    risk_modified: Mapped[Optional[str]] = mapped_column(String(1), nullable=True)  # A | R
    sla_start: Mapped[Optional[date]] = mapped_column(Date, nullable=True)
    # Snapshot rating. Legacy rows may have no rating and fall back to the plugin definition.
    severity: Mapped[Optional[str]] = mapped_column(String(10), nullable=True)
    scanner_detail: Mapped[Optional[dict]] = mapped_column(JSONB, nullable=True)



# ── P4 workflow ───────────────────────────────────────────────────────────
class Risk(Base):
    """Client risk register row (spec 7.3, RK_COLS kept in `fields`)."""
    __tablename__ = "vm_risks"
    __table_args__ = (UniqueConstraint("tenant_id", "risk_code", name="uq_vm_risks_tenant_code"),)

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    risk_code: Mapped[str] = mapped_column(String(64), nullable=False)
    fields: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict, server_default=_JSON_OBJ)
    created_by: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    updated_by: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)


class RiskLink(Base):
    """Links a risk to a plugin for an estate + host type (spec riskreg)."""
    __tablename__ = "vm_risk_links"
    __table_args__ = (UniqueConstraint("estate_id", "host_type", "plugin_id", name="uq_vm_risk_links"),)

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    estate_id: Mapped[str] = mapped_column(ForeignKey("client_estates.id", ondelete="CASCADE"), nullable=False)
    host_type: Mapped[str] = mapped_column(String(1), nullable=False)
    plugin_id: Mapped[str] = mapped_column(String(16), nullable=False)
    risk_id: Mapped[Optional[str]] = mapped_column(ForeignKey("vm_risks.id", ondelete="SET NULL"), nullable=True)
    reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    approved_by: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    accepted_on: Mapped[Optional[date]] = mapped_column(Date, nullable=True)
    review_by: Mapped[Optional[date]] = mapped_column(Date, nullable=True)
    alt_control: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    ref: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    hosts: Mapped[list] = mapped_column(JSONB, nullable=False, default=list, server_default=_JSON_LIST)
    created_by: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)


class DeviceExclusion(Base):
    """Decommissioned devices, findings marked fixed by hand, and devices kept
    out of an estate (spec 5.1 decom / manualFix / tenantExclude)."""
    __tablename__ = "vm_device_exclusions"
    __table_args__ = (Index("ix_vm_device_exclusions_estate_kind", "estate_id", "kind"),)

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    estate_id: Mapped[str] = mapped_column(ForeignKey("client_estates.id", ondelete="CASCADE"), nullable=False)
    kind: Mapped[str] = mapped_column(String(20), nullable=False)    # decommissioned | manual_fix | keep_out
    device_key: Mapped[str] = mapped_column(String(255), nullable=False)
    match_text: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    plugin_ids: Mapped[list] = mapped_column(JSONB, nullable=False, default=list, server_default=_JSON_LIST)
    effective_on: Mapped[date] = mapped_column(Date, nullable=False)
    until_week: Mapped[Optional[date]] = mapped_column(Date, nullable=True)
    reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_by: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)


class EstateRule(Base):
    """Per-estate rules (spec 5.1): accepted_risk / scheduled_exclusion by
    plugin name or host pattern."""
    __tablename__ = "vm_estate_rules"

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    estate_id: Mapped[str] = mapped_column(ForeignKey("client_estates.id", ondelete="CASCADE"), nullable=False)
    rule_type: Mapped[str] = mapped_column(String(30), nullable=False)   # accepted_risk | scheduled_exclusion
    plugin_pattern: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    host_pattern: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    note: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_by: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)


class TrackerComment(Base):
    __tablename__ = "vm_tracker_comments"
    __table_args__ = (Index("ix_vm_tracker_comments_entry", "entry_id"),)

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    entry_id: Mapped[str] = mapped_column(ForeignKey("vuln_tracker.id", ondelete="CASCADE"), nullable=False)
    author_id: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    text: Mapped[str] = mapped_column(Text, nullable=False)


class ChangeLog(Base):
    """Who-did-what history for every VM mutation (spec: log arrays)."""
    __tablename__ = "vm_change_log"
    __table_args__ = (Index("ix_vm_change_log_entity", "entity_type", "entity_id"),)

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    entity_type: Mapped[str] = mapped_column(String(40), nullable=False)
    entity_id: Mapped[str] = mapped_column(String, nullable=False)
    actor_id: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    action: Mapped[str] = mapped_column(String(255), nullable=False)
    detail: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict, server_default=_JSON_OBJ)


# ── P5 scan health / inventory ────────────────────────────────────────────
class ScanHealthDevice(Base):
    __tablename__ = "vm_scan_health_devices"
    __table_args__ = (Index("ix_vm_scan_health_upload", "upload_id"),)

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    estate_id: Mapped[str] = mapped_column(ForeignKey("client_estates.id", ondelete="CASCADE"), nullable=False)
    upload_id: Mapped[str] = mapped_column(ForeignKey("vm_uploads.id", ondelete="CASCADE"), nullable=False)
    tenable_asset_id: Mapped[str] = mapped_column(String(64), nullable=False)
    host: Mapped[str] = mapped_column(String(255), nullable=False)
    short_key: Mapped[str] = mapped_column(String(255), nullable=False)
    ipv4: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    fqdn: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    host_type: Mapped[str] = mapped_column(String(1), nullable=False)
    os: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    last_auth: Mapped[Optional[date]] = mapped_column(Date, nullable=True)
    last_cred_seen: Mapped[Optional[date]] = mapped_column(Date, nullable=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False)
    reasons: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict, server_default=_JSON_OBJ)
    plugins: Mapped[list] = mapped_column(JSONB, nullable=False, default=list, server_default=_JSON_LIST)


class InventorySource(Base):
    __tablename__ = "vm_inventory_sources"
    __table_args__ = (Index("ix_vm_inventory_sources_tenant_kind", "tenant_id", "kind"),)

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    kind: Mapped[str] = mapped_column(String(20), nullable=False)    # master | azure | accountability
    label: Mapped[str] = mapped_column(String(120), nullable=False)
    estate_id: Mapped[Optional[str]] = mapped_column(ForeignKey("client_estates.id", ondelete="SET NULL"),
                                                     nullable=True)
    file_name: Mapped[str] = mapped_column(String(500), nullable=False)
    is_current: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    counts: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict, server_default=_JSON_OBJ)
    imported_by: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)


class InventoryItem(Base):
    """One row from an inventory source. item_type: server | aws | owner |
    decom | accountability. Searchable keys are columns; the rest is data."""
    __tablename__ = "vm_inventory_items"
    __table_args__ = (Index("ix_vm_inventory_items_source", "source_id"),
                      Index("ix_vm_inventory_items_tenant_key", "tenant_id", "short_key"),
                      Index("ix_vm_inventory_items_tenant_ip", "tenant_id", "ip"),
                      Index("ix_vm_inventory_items_tenant_instance", "tenant_id", "instance_id"))

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    source_id: Mapped[str] = mapped_column(ForeignKey("vm_inventory_sources.id", ondelete="CASCADE"), nullable=False)
    item_type: Mapped[str] = mapped_column(String(20), nullable=False)
    name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    short_key: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    instance_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    data: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict, server_default=_JSON_OBJ)


class ServerNote(Base):
    __tablename__ = "vm_server_notes"
    __table_args__ = (UniqueConstraint("tenant_id", "device_key", name="uq_vm_server_notes"),)

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    device_key: Mapped[str] = mapped_column(String(255), nullable=False)
    fields: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict, server_default=_JSON_OBJ)
    updated_by: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)


# ── P6/P7 stored metrics (derived from snapshots; rebuilt, never edited) ───
class VmDerivedState(Base):
    """Which inputs the stored trend points and fix events were computed from.
    inputs_key is a digest of everything the calculation reads for the estate
    (uploads, plugin details, risk links/responses, rules, exclusions, tracker
    status fields, accountability, settings), so any change marks it stale."""
    __tablename__ = "vm_derived_state"
    __table_args__ = (UniqueConstraint("estate_id", name="uq_vm_derived_state_estate"),)

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    estate_id: Mapped[str] = mapped_column(ForeignKey("client_estates.id", ondelete="CASCADE"), nullable=False)
    inputs_key: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    computed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    requested_key: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    requested_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    seconds: Mapped[Optional[float]] = mapped_column(Float, nullable=True)


class VmTrendPoint(Base):
    """Per upload and host-type view ('A' all, 'S', 'D'): the weekly figures."""
    __tablename__ = "vm_trend_points"
    __table_args__ = (Index("ix_vm_trend_points_estate", "estate_id", "variant", "week_ending"),)

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    estate_id: Mapped[str] = mapped_column(ForeignKey("client_estates.id", ondelete="CASCADE"), nullable=False)
    upload_id: Mapped[str] = mapped_column(ForeignKey("vm_uploads.id", ondelete="CASCADE"), nullable=False)
    variant: Mapped[str] = mapped_column(String(1), nullable=False)
    week_ending: Mapped[date] = mapped_column(Date, nullable=False)
    data: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict, server_default=_JSON_OBJ)


class VmFixEvent(Base):
    """One fixed finding (explicit, inferred or workflow-dated), per host-type view."""
    __tablename__ = "vm_fix_events"
    __table_args__ = (Index("ix_vm_fix_events_estate", "estate_id", "variant", "fixed_on"),)

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    estate_id: Mapped[str] = mapped_column(ForeignKey("client_estates.id", ondelete="CASCADE"), nullable=False)
    variant: Mapped[str] = mapped_column(String(1), nullable=False)
    finding_key: Mapped[str] = mapped_column(String(80), nullable=False)
    plugin_id: Mapped[str] = mapped_column(String(16), nullable=False)
    plugin_name: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    asset_id: Mapped[str] = mapped_column(String, nullable=False)
    host: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    severity: Mapped[str] = mapped_column(String(10), nullable=False)
    host_type: Mapped[str] = mapped_column(String(1), nullable=False)
    fixed_on: Mapped[date] = mapped_column(Date, nullable=False)
    kind: Mapped[str] = mapped_column(String(10), nullable=False)
    time_to_fix: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    met: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)


# ── P6 saved searches and ideas board ─────────────────────────────────────
class SavedSearch(Base):
    """Shared saved search (spec 8.2): name + the search request it replays."""
    __tablename__ = "vm_saved_searches"
    __table_args__ = (UniqueConstraint("tenant_id", "name", name="uq_vm_saved_searches_name"),)

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    query: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict, server_default=_JSON_OBJ)
    created_by: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    updated_by: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)


class Idea(Base):
    """Shared ideas board (spec 8.2 Ideas): history lives in vm_change_log."""
    __tablename__ = "vm_ideas"

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    body: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="New", server_default="New")
    owner_id: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_by: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)


class VmFixPin(Base):
    """A fix event preserved when retention deletes intermediate uploads, so its
    date and on-time/late result survive (Addendum 1 §5). Applied by
    analysis.compute_fixes unless the finding is open again in a later upload."""
    __tablename__ = "vm_fix_pins"
    __table_args__ = (UniqueConstraint("estate_id", "finding_key", name="uq_vm_fix_pins_estate_key"),)

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    estate_id: Mapped[str] = mapped_column(ForeignKey("client_estates.id", ondelete="CASCADE"), nullable=False)
    finding_key: Mapped[str] = mapped_column(String(80), nullable=False)
    plugin_id: Mapped[str] = mapped_column(String(16), nullable=False)
    plugin_name: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    asset_id: Mapped[str] = mapped_column(String, nullable=False)
    host: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    severity: Mapped[str] = mapped_column(String(10), nullable=False)
    host_type: Mapped[str] = mapped_column(String(1), nullable=False)
    fixed_on: Mapped[date] = mapped_column(Date, nullable=False)
    kind: Mapped[str] = mapped_column(String(10), nullable=False)
    time_to_fix: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    met: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    reason: Mapped[str] = mapped_column(String(255), nullable=False, default="")


class AcctRow(Base):
    """Server fix ownership register row."""
    __tablename__ = "vm_acct_rows"
    __table_args__ = (Index("ix_vm_acct_rows_tenant", "tenant_id"),)

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    sheet: Mapped[str] = mapped_column(String(1), nullable=False, default="S")
    tenant_label: Mapped[str] = mapped_column(String(40), nullable=False, default="Unassigned")
    plugin_id: Mapped[str] = mapped_column(String(16), nullable=False, default="")
    name: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    severity: Mapped[str] = mapped_column(String(10), nullable=False, default="")
    devices: Mapped[list] = mapped_column(JSONB, nullable=False, default=list, server_default=_JSON_LIST)
    disposition: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    extra: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict, server_default=_JSON_OBJ)
    order: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_by: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    updated_by: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    log: Mapped[list] = mapped_column(JSONB, nullable=False, default=list, server_default=_JSON_LIST)


class VmWorklistServer(Base):
    """Workflow state for a stable asset; scanner data stays in the snapshot tables."""
    __tablename__ = "vm_worklist_servers"

    asset_id: Mapped[str] = mapped_column(ForeignKey("vm_assets.id", ondelete="CASCADE"), unique=True, nullable=False)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    estate_id: Mapped[str] = mapped_column(ForeignKey("client_estates.id", ondelete="CASCADE"), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False)
    note: Mapped[str] = mapped_column(Text, nullable=False)


class VmWorklistTrim(Base):
    __tablename__ = "vm_worklist_trims"
    __table_args__ = (UniqueConstraint("asset_id", "finding_ref", name="uq_vm_worklist_trim_scope"),)

    asset_id: Mapped[str] = mapped_column(ForeignKey("vm_assets.id", ondelete="CASCADE"), nullable=False)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    estate_id: Mapped[str] = mapped_column(ForeignKey("client_estates.id", ondelete="CASCADE"), nullable=False)
    finding_ref: Mapped[str] = mapped_column(String(100), nullable=False)
    reason: Mapped[str] = mapped_column(String(30), nullable=False)


class VmConnection(Base):
    """An external provider connection bound to one VulnOps estate."""
    __tablename__ = "vm_connections"
    __table_args__ = (UniqueConstraint("estate_id", "name", name="uq_vm_connection_estate_name"),)

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    estate_id: Mapped[str] = mapped_column(ForeignKey("client_estates.id", ondelete="CASCADE"), nullable=False)
    provider: Mapped[str] = mapped_column(String(20), nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    source_account: Mapped[str] = mapped_column(String(120), nullable=False)
    encrypted_credentials: Mapped[str] = mapped_column(Text, nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    generation: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    last_test_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    last_test_status: Mapped[Optional[str]] = mapped_column(String(20))
    sync_cursor: Mapped[Optional[dict]] = mapped_column(JSONB)
    provider_mapping: Mapped[Optional[dict]] = mapped_column(JSONB)
    schedule_minutes: Mapped[Optional[int]] = mapped_column(Integer)
    schedule_actor: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL", name="fk_vm_connections_schedule_actor"))
    next_sync_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))


class VmIntegrationJob(Base):
    __tablename__ = "vm_integration_jobs"
    __table_args__ = (
        UniqueConstraint("connection_id", "idempotency_key", name="uq_vm_job_idempotency"),
        Index("uq_vm_job_active", "connection_id", unique=True,
              postgresql_where=sa_text("status::text = ANY (ARRAY['queued'::text, 'running'::text])")),
        Index("ix_vm_job_tenant_connection", "tenant_id", "connection_id", "created_at"),
    )

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    estate_id: Mapped[str] = mapped_column(ForeignKey("client_estates.id", ondelete="CASCADE"), nullable=False)
    connection_id: Mapped[str] = mapped_column(ForeignKey("vm_connections.id", ondelete="CASCADE"), nullable=False)
    actor_id: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    idempotency_key: Mapped[str] = mapped_column(String(36), nullable=False)
    generation: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="queued")
    attempt: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    provider_checkpoint: Mapped[Optional[dict]] = mapped_column(JSONB)
    failure_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    progress: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    source: Mapped[str] = mapped_column(String(20), nullable=False)
    result: Mapped[Optional[dict]] = mapped_column(JSONB)
    error: Mapped[Optional[str]] = mapped_column(String(100))
    run_after: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    lease_until: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))


class VmAssetCorrection(Base):
    """Presentation and classification overrides on a stable scanner asset."""
    __tablename__ = "vm_asset_corrections"

    asset_id: Mapped[str] = mapped_column(ForeignKey("vm_assets.id", ondelete="CASCADE"), unique=True, nullable=False)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    estate_id: Mapped[str] = mapped_column(ForeignKey("client_estates.id", ondelete="CASCADE"), nullable=False)
    display_name: Mapped[Optional[str]] = mapped_column(String(255))
    host_type: Mapped[Optional[str]] = mapped_column(String(1))
    reason: Mapped[Optional[str]] = mapped_column(String(500))
