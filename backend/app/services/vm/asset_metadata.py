"""Project corrections without changing scanner identity or historical rows."""
from app.models.vm import VmAssetCorrection


def overrides(db, tenant_id, estate_ids):
    if not estate_ids:
        return {}
    return {change.asset_id: change for change in db.query(VmAssetCorrection).filter(
        VmAssetCorrection.tenant_id == tenant_id, VmAssetCorrection.estate_id.in_(estate_ids))}


def host_type(os_name, original, correction=None, *, raw=False):
    if "hp jetdirect" in (os_name or "").casefold():
        return "O"
    if not raw and correction and correction.host_type:
        return correction.host_type
    return original


def project_finding(row, correction=None, *, raw=False):
    row["host_type"] = host_type(row.get("os"), row["host_type"], correction, raw=raw)
    if correction and correction.display_name:
        row["aliases"] = "|".join(filter(None, (row.get("aliases"), row["host"])))
        row["host"] = correction.display_name
    return row
