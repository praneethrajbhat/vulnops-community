# VulnOps — Models Package
# All models must be imported here so Alembic can discover them for migrations.
from app.models.base import Base
from app.models.tenant import Tenant
from app.models.user import User
from app.models.upload import ScanUpload
from app.models.vulnerability import VulnerabilityFinding
from app.models.script import GeneratedScript
from app.models.ai_key import AIKey
from app.models.license import License
from app.models.intel_finding import IntelFinding  # NEW — ThreatIntel pipeline
from app.models.custom_pattern import CustomPattern
from app.models.vuln_tracker import TrackerEntry, TrackerTenant
from app.models.script_feedback import ScriptFeedback
from app.models.attack_chain import AttackChain
from app.models import vm as vm_models  # noqa: F401  (Vulnerability Manager)
from app.models.admin_audit import AdminAuditLog  # noqa: F401  (organisation administration audit)

__all__ = [
    "Base",
    "Tenant",
    "User",
    "ScanUpload",
    "VulnerabilityFinding",
    "GeneratedScript",
    "AIKey",
    "License",
    "IntelFinding",
]
from app.models.audit_log import UserAuditLog
