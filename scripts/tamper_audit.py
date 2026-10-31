"""TC-09: deliberately alter one audit-log row so the integrity check fails.

1. Sign in as admin, open Audit log > Verify integrity, and screenshot "Log intact".
2. Run this script from the project folder:   python scripts/tamper_audit.py
3. Reload Audit log > Verify integrity and screenshot "Tampering detected at entry #2".

This damages the audit log on purpose, so do it LAST and only on a test database.
"""
import sqlite3
import sys
from pathlib import Path

db_path = Path(__file__).resolve().parent.parent / "data" / "securefin.db"

if not db_path.exists():
    sys.exit("data/securefin.db not found. Start the app and use it first.")

if input("This corrupts audit row 2 on purpose. Type YES to continue: ").strip() != "YES":
    sys.exit("Cancelled. Nothing was changed.")

with sqlite3.connect(db_path) as conn:
    changed = conn.execute("UPDATE audit_log SET event = 'NOTHING' WHERE id = 2").rowcount

print(f"Rows changed: {changed}. The integrity check should now report tampering at entry #2.")