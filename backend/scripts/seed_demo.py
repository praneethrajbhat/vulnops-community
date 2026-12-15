"""Seed or restore synthetic data as the local installation operator."""
import argparse
from datetime import date
from getpass import getpass
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.config import get_settings
from app.database import SessionLocal
from app.services.vm.demo_data import ORGS, Profile, import_demo, rebuild


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("import", "restore", "rebuild"))
    parser.add_argument("--ending", type=date.fromisoformat)
    parser.add_argument("--elevated", type=int, choices=range(20, 61, 10), default=40)
    access = parser.add_mutually_exclusive_group()
    access.add_argument("--viewer-network", default="127.0.0.1/32")
    access.add_argument("--public-viewers", action="store_true", help="Allow the synthetic read-only viewer accounts from any IP")
    args = parser.parse_args()
    settings = get_settings()
    if settings.APP_MODE != "demo" or settings.is_single_tenant:
        parser.error("Use a separate multi-organisation installation configured with APP_MODE=demo")
    if not sys.stdin.isatty() or not sys.stderr.isatty():
        parser.error("The local operator must run this command in an interactive terminal")
    if args.operation != "rebuild" and not args.ending:
        parser.error("Specify an elapsed Friday with --ending")
    if args.operation == "restore" and input("Type RESTORE SYNTHETIC DEMO: ") != "RESTORE SYNTHETIC DEMO":
        parser.error("Restoration cancelled")

    try:
        with SessionLocal() as db:
            if args.operation != "rebuild":
                passwords = [getpass(f"Password for fictional viewer {i + 1}: ") for i in range(len(ORGS))]
                changed = import_demo(db, args.ending, Profile(args.elevated), passwords, args.viewer_network,
                                      restore=args.operation == "restore", public_viewers=args.public_viewers)
                print("Synthetic demo written." if changed else "Existing synthetic seed verified.")
            rebuild(db)
    except ValueError as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
