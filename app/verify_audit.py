"""Command-line check of the audit chain:  python -m app.verify_audit

Exit code 0 = chain intact, 1 = chain broken.
"""
import sys

from app.audit import verify_chain
from app.db import SessionLocal


def main() -> int:
    with SessionLocal() as db:
        result = verify_chain(db)
    if result.ok:
        print(f"OK: {result.checked} audit entries verified ({result.keyed} keyed), chain intact.")
        return 0
    print(f"BROKEN: entry {result.bad_entry_id} - {result.reason} ({result.checked} entries verified before it).")
    return 1


if __name__ == "__main__":
    sys.exit(main())