"""
system.py — System health and resource metrics endpoint.
"""
import psutil
from fastapi import APIRouter, Depends
from app.dependencies import get_current_user
from app.models.user import User

router = APIRouter(prefix="/system", tags=["System"])

@router.get("/metrics")
def get_system_metrics(
    current_user: User = Depends(get_current_user),
):
    # P0 S18: host metrics are platform information -> superadmin only.
    from app.services.authz import is_superadmin
    from fastapi import HTTPException

    if not is_superadmin(current_user):
        raise HTTPException(status_code=403, detail="Superadmin access required")

    # --- Server resources ---
    cpu_percent = psutil.cpu_percent(interval=0)
    ram = psutil.virtual_memory()
    disk = psutil.disk_usage("/")

    # --- IOPS (bytes read/written since boot) ---
    io = psutil.disk_io_counters()
    iops_read_mb  = round(io.read_bytes  / 1024**2, 1) if io else 0
    iops_write_mb = round(io.write_bytes / 1024**2, 1) if io else 0

    return {
        "server": {
            "cpu_percent": cpu_percent,
            "ram_used_gb": round(ram.used / 1024**3, 2),
            "ram_total_gb": round(ram.total / 1024**3, 2),
            "ram_percent": ram.percent,
            "disk_used_gb": round(disk.used / 1024**3, 2),
            "disk_total_gb": round(disk.total / 1024**3, 2),
            "disk_percent": disk.percent,
            "iops_read_mb": iops_read_mb,
            "iops_write_mb": iops_write_mb,
        },
    }
