"""Deterministic synthetic VM data. All input records are fictional."""
import csv
import json
from dataclasses import dataclass
from datetime import date, timedelta
from ipaddress import ip_network
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import NAMESPACE_URL, uuid5

from sqlalchemy import text

from app.config import get_settings
from app.models.tenant import Tenant
from app.models.user import User, UserRole
from app.models.vm import (
    ChangeLog, ClientEstate, DeviceExclusion, Risk, RiskLink, ServerNote, TrackerComment, UserEstateAccess,
    VmAsset, VmFinding, VmPlugin, VmUpload, VmUploadBatch, VmWorklistServer, VmWorklistTrim,
)
from app.models.vuln_tracker import TrackerEntry
from app.services.auth_service import hash_password
from app.services.vm import derived, ingest

VERSION = 2
WEEKS = 10
ASSETS_PER_ESTATE = 24
ORGS = ("Aster Kite Research", "Copper Lark Logistics", "Juniper Lantern Arts")
ESTATES = ("Corporate IT", "Cloud Infrastructure")
CLASS = ("Server", "Desktop", "Other")
SYSTEMS = ("Linux Server", "Microsoft Windows 11 Enterprise", "Linux Cloud Instance")
DOCUMENTATION_NETS = ("192.0.2", "198.51.100", "203.0.113")
SEVERITY = ("Critical", "High", "Medium", "Low")
TITLES = (
    "Demo gateway authentication update", "Demo web runtime security rollup",
    "Demo operating system privilege update", "Demo desktop browser security rollup",
    "Demo SSH configuration exposure", "Demo document viewer security update",
    "Demo TLS certificate policy", "Demo service information disclosure",
)
COLUMNS = (
    "id", "state", "severity", "definition.id", "definition.name", "definition.family",
    "definition.cvss3.base_score", "definition.epss.score", "definition.description", "definition.solution",
    "asset.id", "asset.name", "asset.host_name", "asset.display_fqdn", "asset.display_ipv4_address",
    "asset.operating_system", "asset.tags", "first_observed", "resurfaced_date", "last_fixed", "last_seen",
    "port", "protocol",
)


@dataclass(frozen=True)
class Profile:
    elevated: int = 40

    def __post_init__(self):
        if self.elevated not in (20, 30, 40, 50, 60):
            raise ValueError("Expected a coarse severity bucket from 20 through 60")


def uid(key):
    return str(uuid5(NAMESPACE_URL, f"urn:vulnops:fictional-demo:v{VERSION}:{key}"))


def assets(org, estate):
    for i in range(ASSETS_PER_ESTATE):
        kind = 0 if i < 10 else 1 if i < 20 else 2
        host = f"demo-{org + 1}-{estate + 1}-{CLASS[kind].lower()[:3]}-{i + 1:02d}"
        fqdn = f"{host}.example"
        yield (i, kind, {
            "asset.id": uid(host), "asset.name": fqdn, "asset.host_name": host, "asset.display_fqdn": fqdn,
            "asset.display_ipv4_address": f"{DOCUMENTATION_NETS[org]}.{estate * 32 + i + 11}",
            "asset.operating_system": SYSTEMS[kind],
            "asset.tags": json.dumps([{"category": "Host Type", "value": CLASS[kind]},
                                      {"category": "AssetOwner", "value": f"DEMO-E{estate + 1}"}]),
        })


def rows(org, estate, week_index, start, profile):
    day = start + timedelta(weeks=week_index)
    for i, kind, asset in assets(org, estate):
        for slot in range(6):
            rank = (i * 37 + slot * 23 + org * 13 + estate * 7) % 100
            severity = 0 if rank < 8 else 1 if rank < profile.elevated else 2 if rank < 80 else 3
            kit = severity * 2 + (slot % 2)
            introduced = 0 if slot < 4 else (7 + i % 3 if slot == 4 else (i + slot) % 7)
            fixed = 3 + (i + slot) % 5 if slot not in (0, 4) else 30
            fixed = max(fixed, introduced + 2)
            reopen = fixed + 2 if (i + slot) % 4 == 0 else 30
            if week_index < introduced or fixed < week_index < reopen:
                continue
            state = ("FIXED" if week_index == fixed else "RESURFACED" if reopen == week_index
                     else "NEW" if week_index == introduced and introduced else "ACTIVE")
            first = start + timedelta(weeks=introduced)
            if introduced == 0 and (i + slot) % 3:
                first -= timedelta(days=10 + (i * 3 % 65))
            if slot == 4 and i % 3 == 0:
                first = start + timedelta(days=7 * introduced)
            yield asset | {
                "id": uid(f"{asset['asset.id']}:{slot}"), "state": state, "severity": SEVERITY[severity],
                "definition.id": str(990000 + kit), "definition.name": TITLES[kit],
                "definition.family": "Synthetic platform security", "definition.cvss3.base_score": (9.8, 8.2, 5.9, 3.1)[severity],
                "definition.epss.score": (0.62, 0.21, 0.03, 0.01)[severity],
                "definition.description": "Illustrative exposure in a fictional application component.",
                "definition.solution": "Install the demo maintenance release and validate service availability.",
                "first_observed": first.isoformat(), "last_seen": day.isoformat(),
                "last_fixed": day.isoformat() if state == "FIXED" else "",
                "resurfaced_date": (start + timedelta(weeks=reopen)).isoformat() if reopen <= week_index else "",
                "port": (443, 8443, 22)[kind], "protocol": "tcp",
            }


def _health(asset_rows, day):
    devices = {}
    for i, kind, asset in asset_rows:
        recent = i % 5 in (0, 1)
        plugin = ("141118", "117885", "104410", "110723", None)[i % 5]
        devices[asset["asset.id"]] = {
            "host": asset["asset.host_name"], "short_key": asset["asset.host_name"],
            "ipv4": asset["asset.display_ipv4_address"], "fqdn": asset["asset.display_fqdn"],
            "host_type": ("S", "D", "O")[kind], "os": SYSTEMS[kind],
            "last_auth": (day - timedelta(days=1 if recent else 23)).isoformat(),
            "reasons": {"demo": "Synthetic scan coverage scenario"},
            "plugins": [{"pid": plugin, "state": "A", "seen": day.isoformat(), "first": day.isoformat()}] if plugin else [],
        }
    return devices


def _workflow(db, tenant, estate, snapshot, viewer, latest):
    scope = {"tenant_id": tenant.id, "estate_id": estate.id}
    active = (db.query(VmFinding, VmAsset).join(VmAsset, VmAsset.id == VmFinding.asset_id)
              .filter(VmFinding.upload_id == snapshot.id, VmFinding.state != "F", VmAsset.host_type == "S")
              .order_by(VmFinding.plugin_id, VmAsset.name).all())
    by_plugin = {}
    for finding, asset in active:
        by_plugin.setdefault(finding.plugin_id, (finding, asset))
    for i, (plugin_id, (finding, asset)) in enumerate(list(by_plugin.items())[:3]):
        tracker = TrackerEntry(**scope, plugin_id=plugin_id, plugin_name=TITLES[int(plugin_id) - 990000],
                               host_type="S", severity=finding.severity, assigned_to=viewer.full_name,
                               assigned_user_id=viewer.id, status=("Open", "In Progress", "Remediated")[i],
                               ticket_ref=f"DEMO-{estate.code}-{i + 100}", last_open=1,
                               device_keys=[asset.short_key], date_identified=latest - timedelta(days=14))
        db.add(tracker)
        db.flush()
        db.add(TrackerComment(tenant_id=tenant.id, entry_id=tracker.id, author_id=viewer.id,
                              text="Demo review: maintenance scheduled for the next change window."))
        db.add(ChangeLog(tenant_id=tenant.id, actor_id=viewer.id, entity_type="tracker",
                         entity_id=tracker.id, action="Demo tracker status reviewed", detail={"status": tracker.status}))
    finding, asset = next(iter(by_plugin.values()))
    risk = Risk(tenant_id=tenant.id, risk_code=f"DEMO-{estate.code}-01",
                fields={"response": "Risk Accepted by Client (Retain)", "description": "Fictional maintenance exception"})
    db.add(risk)
    db.flush()
    db.add(RiskLink(**scope, risk_id=risk.id, host_type="S", plugin_id=finding.plugin_id,
                    hosts=[asset.short_key], accepted_on=latest - timedelta(days=2),
                    review_by=latest + timedelta(days=28), reason="Demo compensating control"))
    db.add(DeviceExclusion(**scope, kind="keep_out", device_key=active[-1][1].short_key,
                           effective_on=latest - timedelta(days=1), reason="Demo lab device outside reporting scope"))
    db.add(VmWorklistServer(**scope, asset_id=asset.id, status="In progress", note="Demo change staged for validation."))
    db.add(VmWorklistTrim(**scope, asset_id=asset.id, finding_ref=f"{finding.plugin_id}:{finding.finding_key}",
                          reason="Other"))
    db.add(ServerNote(tenant_id=tenant.id, device_key=asset.short_key,
                      fields={"notes": "Fictional maintenance owner and review schedule"}))


def import_demo(db, latest, profile, passwords, viewer_network="127.0.0.1/32", *, restore=False, public_viewers=False):
    """Import or restore the attested synthetic organisations in one transaction."""
    settings = get_settings()
    if settings.APP_MODE != "demo" or settings.is_single_tenant:
        raise ValueError("Demo seeding requires APP_MODE=demo with multiple organisations")
    if len(passwords) != len(ORGS) or len(set(passwords)) != len(ORGS):
        raise ValueError("Supply distinct demo viewer passwords")
    if any(not 16 <= len(p.encode()) <= 72 or p.isspace() for p in passwords):
        raise ValueError("Demo viewer passwords must be 16 to 72 UTF-8 bytes")
    if public_viewers:
        networks = "0.0.0.0/0,::/0"
    else:
        network = ip_network(viewer_network, strict=True)
        if not network.prefixlen:
            raise ValueError("Use a bounded viewer network or explicitly enable public viewers")
        networks = str(network)
    if not date(2020, 1, 1) <= latest <= date.today() or latest.weekday() != 4:
        raise ValueError("Use an elapsed Friday as the latest snapshot")
    signature = {"version": VERSION, "ending": latest.isoformat(), "elevated": profile.elevated}
    expected = {uid(f"org:{i}"): f"vulnops-demo-{i + 1}" for i in range(len(ORGS))}
    db.execute(text("LOCK TABLE tenants IN SHARE ROW EXCLUSIVE MODE"))
    current = db.query(Tenant).all()
    if not db.query(User.id).filter_by(tenant_id=None, role=UserRole.SUPERADMIN, is_active=True).first():
        raise ValueError("Bootstrap the tenantless platform administrator first")
    if current:
        if ({org.id: org.slug for org in current} != expected
                or any((org.features or {}).get("demo_data") is not True
                       or not (org.features or {}).get("demo_manifest") for org in current)):
            raise ValueError("Operation requires a dedicated synthetic demo database")
        if not restore:
            if any(org.features["demo_manifest"] != signature for org in current):
                raise ValueError("Existing demo differs from the requested seed")
            db.commit()
            return False
        from app.services import org_admin

        selection = org_admin.resolve(db, expected, [])
        org_admin.delete(db, selection)
        db.expunge_all()
    if db.query(User.id).filter(User.role != UserRole.SUPERADMIN).first():
        raise ValueError("Unexpected accounts remain in the demo database")
    start = latest - timedelta(weeks=WEEKS - 1)
    staging = Path(settings.VM_STAGING_DIR)
    staging.mkdir(mode=0o700, parents=True, exist_ok=True)
    with TemporaryDirectory(prefix="demo-", dir=staging) as temporary:
        path = Path(temporary) / "weekly.csv"
        for org_index, name in enumerate(ORGS):
            oid = uid(f"org:{org_index}")
            tenant = Tenant(id=oid, name=name, slug=expected[oid],
                            features={"vm": True, "demo_data": True, "demo_manifest": signature})
            db.add(tenant)
            db.flush()
            viewer = User(tenant_id=oid, email=f"viewer{org_index + 1}@vulnops-demo.example.com",
                          full_name=f"Demo Analyst {org_index + 1}", role=UserRole.TENANT_USER,
                          hashed_password=hash_password(passwords[org_index]), is_active=True, vm_all_estates=False,
                          permissions=["tracker.read_all", "demo.read_only"], allowed_ips=networks)
            db.add(viewer)
            db.flush()
            for estate_index, label in enumerate(ESTATES):
                code = f"E{estate_index + 1}"
                division_ids = [uid(f"{oid}:{code}:{kind}") for kind in ("Core", "Edge")]
                division_rules = [{"subdivision": division_ids[int(i >= 12)], "kind": "exception",
                                   "value": a["asset.host_name"]} for i, _, a in assets(org_index, estate_index)]
                estate = ClientEstate(tenant_id=oid, code=code, name=f"{label} Estate", sort_order=estate_index,
                                      asset_owner_tags=[f"DEMO-{code}"],
                                      subdivision_config={"subdivisions": [{"id": did, "name": kind, "enabled": True}
                                                                           for did, kind in zip(division_ids, ("Core", "Edge"))],
                                                          "rules": division_rules})
                db.add(estate)
                db.flush()
                db.add(UserEstateAccess(tenant_id=oid, estate_id=estate.id, user_id=viewer.id, access="read"))
                for index in range(WEEKS):
                    day = start + timedelta(weeks=index)
                    with path.open("w", encoding="utf-8", newline="") as stream:
                        writer = csv.DictWriter(stream, fieldnames=COLUMNS)
                        writer.writeheader()
                        writer.writerows(rows(org_index, estate_index, index, start, profile))
                    staged = ingest.parse_weekly(str(path))
                    batch = VmUploadBatch(tenant_id=oid, kind="weekly", week_ending=day, status="saved")
                    db.add(batch)
                    db.flush()
                    snapshot = ingest.commit_weekly_item(db, batch, {"file_name": f"demo-{code}-{day}.csv",
                        "staging": str(path), "counts": staged["stats"], "detection": {"synthetic": True}},
                        estate, None, False, staged=staged)
                    ingest.commit_scan_health(db, estate, day, [f"demo-scan-health-{code}.csv"],
                                              _health(assets(org_index, estate_index), day), None, None)
                _workflow(db, tenant, estate, snapshot, viewer, latest)
    db.commit()
    return True


def rebuild(db):
    if get_settings().APP_MODE != "demo":
        raise ValueError("Demo statistics require APP_MODE=demo")
    demo_ids = [uid(f"org:{i}") for i in range(len(ORGS))]
    estates = (db.query(ClientEstate).join(Tenant, Tenant.id == ClientEstate.tenant_id)
               .filter(Tenant.id.in_(demo_ids), Tenant.features["demo_data"].astext == "true").all())
    if len(estates) != len(ORGS) * len(ESTATES):
        raise ValueError("Complete demo import before rebuilding demo statistics")
    for estate in estates:
        derived.refresh(db, estate.tenant_id, estate, {})
