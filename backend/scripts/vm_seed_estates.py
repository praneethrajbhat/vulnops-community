"""Seed VM estates using an explicit organisation-specific JSON plan."""
# make 'app' importable when run as: python scripts/<name>.py (from backend/)
import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))

import argparse
from pathlib import Path

from pydantic import BaseModel, Field, ValidationError
from app.api.vm.estates import EstateIn, SettingsIn
import sys

from app.database import SessionLocal
from app.models.tenant import Tenant
from app.models.vm import ClientEstate
from app.models.vuln_tracker import TrackerEntry, TrackerTenant

class SeedPlan(BaseModel):
    estates: list[EstateIn] = Field(default_factory=list, max_length=200)
    tracker_labels: dict[str, str] = Field(default_factory=dict, max_length=200)
    settings: SettingsIn = Field(default_factory=SettingsIn)


def main(tenant_id: str, apply: bool, plan_path: Path | None = None) -> int:
    db = SessionLocal()
    try:
        t = db.get(Tenant, tenant_id)
        if t is None:
            print("tenant not found")
            return 2
        if plan_path is None:
            print("An explicit estate configuration is required")
            return 2
        try:
            with plan_path.open("rb") as config:
                raw = config.read(256_001)
            if len(raw) > 256_000:
                raise ValueError
            plan = SeedPlan.model_validate_json(raw)
        except (OSError, ValueError, ValidationError):
            print("Invalid estate configuration")
            return 2
        created = 0
        for estate in plan.estates:
            code = estate.code.upper()
            e = db.query(ClientEstate).filter(ClientEstate.tenant_id == t.id, ClientEstate.code == code).first()
            if e is None:
                created += 1
                if apply:
                    db.add(ClientEstate(tenant_id=t.id, **(estate.model_dump() | {"code": code})))
        if apply:
            db.flush()
            f = dict(t.features or {})
            f["vm"] = True
            f.setdefault("vm_settings", plan.settings.model_dump(exclude_none=True))
            t.features = f
        estates = {e.code: e.id for e in db.query(ClientEstate).filter(ClientEstate.tenant_id == t.id)}
        linked = 0
        for entry in db.query(TrackerEntry).filter(TrackerEntry.tenant_id == t.id, TrackerEntry.estate_id.is_(None),
                                                   TrackerEntry.tracker_tenant_id.isnot(None)):
            label = db.get(TrackerTenant, entry.tracker_tenant_id)
            code = plan.tracker_labels.get((label.name if label else "").strip().lower())
            if code and code in estates:
                linked += 1
                if apply:
                    entry.estate_id = estates[code]
        if apply:
            db.commit()
        print(f"{'applied' if apply else 'dry-run'}: estates to create={created}, tracker rows linked={linked}, "
              f"vm feature={'enabled' if apply else 'unchanged'}")
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--tenant-id", required=True)
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--config", type=Path)
    a = ap.parse_args()
    sys.exit(main(a.tenant_id, a.apply, a.config))
