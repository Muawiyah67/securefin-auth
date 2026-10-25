
"""Keep audit log entries linked using hashes to detect changes.
Each entry includes the hash of the previous one, so changes
to existing entries can be detected by verify_chain().
"""

import hashlib

from .database import db
from .utils import now_iso

GENESIS = "0" * 64


def _clean(text: str) -> str:
    # Remove control characters to prevent log injection.
    text = text or ""
    return "".join(c if c.isprintable() else " " for c in text)[:200]


def _entry_hash(prev, ts, user_id, ref, event, detail):
    data = f"{prev}|{ts}|{user_id}|{ref}|{event}|{detail}"
    return hashlib.sha256(data.encode()).hexdigest()


def log(event: str, user_id: int | None = None,
        token_hash: str | None = None, detail: str = "") -> None:

    ts = now_iso()
    ref = token_hash[:12] if token_hash else None
    detail = _clean(detail)

    with db() as conn:
        # Lock the database before getting the last hash to prevent
        # simultaneous requests from creating separate chains.
        conn.execute("BEGIN IMMEDIATE")

        row = conn.execute(
            "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1"
        ).fetchone()

        prev = row["entry_hash"] if row else GENESIS

        entry_hash = _entry_hash(
            prev, ts, user_id, ref, event, detail
        )

        conn.execute(
            """INSERT INTO audit_log
            (ts, user_id, session_ref, event, detail, prev_hash, entry_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (ts, user_id, ref, event, detail, prev, entry_hash),
        )


def recent(limit: int = 200) -> list[dict]:
    with db() as conn:
        rows = conn.execute(
            """SELECT a.id, a.ts, a.event, a.detail, a.session_ref,
                      u.username
               FROM audit_log a
               LEFT JOIN users u ON u.id = a.user_id
               ORDER BY a.id DESC
               LIMIT ?""",
            (limit,),
        ).fetchall()

    return [dict(row) for row in rows]


def verify_chain() -> tuple[bool, int | None]:
    """Check the audit log and return the first row that fails verification."""

    with db() as conn:
        rows = conn.execute(
            "SELECT * FROM audit_log ORDER BY id ASC"
        ).fetchall()

    prev = GENESIS

    for row in rows:
        expected_hash = _entry_hash(
            prev,
            row["ts"],
            row["user_id"],
            row["session_ref"],
            row["event"],
            row["detail"],
        )

        if row["prev_hash"] != prev or row["entry_hash"] != expected_hash:
            return False, row["id"]

        prev = row["entry_hash"]

    return True, None
