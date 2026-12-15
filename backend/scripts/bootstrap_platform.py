"""Create the first platform administrator on a freshly migrated SaaS database."""
from getpass import getpass
from ipaddress import ip_network
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pydantic import EmailStr, TypeAdapter, ValidationError
from sqlalchemy import select, text

from app.config import get_settings
from app.database import SessionLocal
from app.models.tenant import Tenant
from app.models.user import User, UserRole
from app.services.auth_service import hash_password


def bootstrap(db, email, password, allowed_network):
    if get_settings().is_single_tenant:
        raise ValueError("Platform bootstrap requires multi-organisation mode")
    address = str(TypeAdapter(EmailStr).validate_python(email)).lower()
    if not 16 <= len(password.encode()) <= 72 or password.isspace():
        raise ValueError("Choose a password between 16 and 72 UTF-8 bytes")
    allowed = ip_network(allowed_network, strict=True)
    if not allowed.prefixlen:
        raise ValueError("Choose a bounded administrative network")
    db.execute(text("LOCK TABLE tenants, users IN SHARE ROW EXCLUSIVE MODE"))
    if db.scalar(select(Tenant.id).limit(1)) or db.scalar(select(User.id).limit(1)):
        raise ValueError("Platform bootstrap requires an empty database")
    actor = User(email=address, hashed_password=hash_password(password), role=UserRole.SUPERADMIN,
                 is_active=True, tenant_id=None, allowed_ips=str(allowed), totp_required=True, vm_all_estates=False)
    db.add(actor)
    db.commit()
    return actor.id


def main():
    if not sys.stdin.isatty() or not sys.stderr.isatty():
        print("Platform bootstrap requires an interactive terminal", file=sys.stderr)
        return 2
    email = input("Platform administrator email: ").strip()
    network = input("Administrative IP address or CIDR: ").strip()
    password = getpass("Password: ")
    if password != getpass("Repeat password: "):
        print("Passwords differ", file=sys.stderr)
        return 2
    try:
        with SessionLocal() as db:
            bootstrap(db, email, password, network)
    except ValidationError:
        print("Enter a valid email address", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    print("Platform administrator created. Sign in and enrol MFA.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
