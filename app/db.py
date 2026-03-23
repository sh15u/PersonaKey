from __future__ import annotations

import os
import json
import sqlite3
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional, Dict, Any, List

DB_PATH = os.getenv("IDENTITY_API_DB", "identity_api.sqlite3")


def _conn():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def _add_column_if_missing(cur: sqlite3.Cursor, table: str, column_def: str):
    """
    SQLite has no IF NOT EXISTS for ALTER TABLE ADD COLUMN in older versions.
    We do a safe try/except migration.
    """
    try:
        cur.execute(f"ALTER TABLE {table} ADD COLUMN {column_def};")
    except sqlite3.OperationalError:
        pass


def init_db():
    conn = _conn()
    cur = conn.cursor()

    # users
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            pw_hash TEXT NOT NULL,
            display_name TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
        """
    )

    # identities
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS identities (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner_user_id INTEGER NOT NULL,
            contexts_json TEXT NOT NULL,
            i18n_json TEXT,
            is_public INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now')),
            FOREIGN KEY(owner_user_id) REFERENCES users(id)
        );
        """
    )

    # migration
    _add_column_if_missing(cur, "identities", "profile_json TEXT")
    _add_column_if_missing(cur, "users", "deleted_at TEXT")
    _add_column_if_missing(cur, "identities", "deleted_at TEXT")

    # shares
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS shares (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            identity_id INTEGER NOT NULL,
            owner_user_id INTEGER NOT NULL,
            context TEXT NOT NULL,
            token TEXT UNIQUE NOT NULL,
            expires_at TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            revoked INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY(identity_id) REFERENCES identities(id),
            FOREIGN KEY(owner_user_id) REFERENCES users(id)
        );
        """
    )

    # audit log
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL DEFAULT (datetime('now')),
            actor_user_id INTEGER,
            action TEXT NOT NULL,
            identity_id INTEGER,
            context TEXT,
            share_token TEXT,
            outcome TEXT NOT NULL,
            detail TEXT,
            ip TEXT,
            user_agent TEXT,
            FOREIGN KEY(actor_user_id) REFERENCES users(id),
            FOREIGN KEY(identity_id) REFERENCES identities(id)
        );
        """
    )

    conn.commit()
    conn.close()


# users section below
def create_user(email: str, pw_hash: str, display_name: str) -> int:
    conn = _conn()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO users(email, pw_hash, display_name) VALUES(?,?,?)",
        (email.lower().strip(), pw_hash, display_name),
    )
    conn.commit()
    user_id = int(cur.lastrowid)
    conn.close()
    return user_id


def get_user_by_email(email: str) -> Optional[Dict[str, Any]]:
    conn = _conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE email=? AND deleted_at IS NULL", (email.lower().strip(),))
    row = cur.fetchone()
    conn.close()
    return dict(row) if row else None


def get_user_by_id(user_id: str) -> Optional[Dict[str, Any]]:
    conn = _conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE id=? AND deleted_at IS NULL", (int(user_id),))
    row = cur.fetchone()
    conn.close()
    return dict(row) if row else None


# identities section below
def create_identity(
    owner_user_id: int,
    contexts: Dict[str, str],
    i18n: Optional[Dict[str, Dict[str, str]]],
    is_public: bool,
    profile: Optional[Dict[str, Any]] = None,
) -> int:
    conn = _conn()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO identities(owner_user_id, contexts_json, i18n_json, is_public, profile_json) VALUES(?,?,?,?,?)",
        (
            owner_user_id,
            json.dumps(contexts, ensure_ascii=False),
            json.dumps(i18n, ensure_ascii=False) if i18n else None,
            1 if is_public else 0,
            json.dumps(profile, ensure_ascii=False) if profile else None,
        ),
    )
    conn.commit()
    new_id = int(cur.lastrowid)
    conn.close()
    return new_id


def _row_to_identity(row) -> Dict[str, Any]:
    d = dict(row)
    d["contexts"] = json.loads(d.pop("contexts_json"))
    i18n_json = d.pop("i18n_json")
    d["i18n"] = json.loads(i18n_json) if i18n_json else None

    profile_json = d.pop("profile_json", None)
    d["profile"] = json.loads(profile_json) if profile_json else None

    d["is_public"] = bool(d["is_public"])
    return d


def list_identities(owner_user_id: int) -> List[Dict[str, Any]]:
    conn = _conn()
    cur = conn.cursor()
    cur.execute(
    "SELECT * FROM identities WHERE owner_user_id=? AND deleted_at IS NULL ORDER BY id DESC",
    (owner_user_id,),
    )
    rows = cur.fetchall()
    conn.close()
    return [_row_to_identity(r) for r in rows]


def get_identity(identity_id: int, owner_user_id: int) -> Optional[Dict[str, Any]]:
    conn = _conn()
    cur = conn.cursor()
    cur.execute(
    "SELECT * FROM identities WHERE id=? AND owner_user_id=? AND deleted_at IS NULL",
    (identity_id, owner_user_id),
    )
    row = cur.fetchone()
    conn.close()
    return _row_to_identity(row) if row else None


def update_identity(
    identity_id: int,
    owner_user_id: int,
    contexts: Dict[str, str],
    i18n: Optional[Dict[str, Dict[str, str]]],
    is_public: bool,
    profile: Optional[Dict[str, Any]] = None,
) -> bool:
    conn = _conn()
    cur = conn.cursor()
    cur.execute(
        """
        UPDATE identities
        SET contexts_json=?, i18n_json=?, is_public=?, profile_json=?, updated_at=datetime('now')
        WHERE id=? AND owner_user_id=?
        """,
        (
            json.dumps(contexts, ensure_ascii=False),
            json.dumps(i18n, ensure_ascii=False) if i18n else None,
            1 if is_public else 0,
            json.dumps(profile, ensure_ascii=False) if profile else None,
            identity_id,
            owner_user_id,
        ),
    )
    conn.commit()
    ok = cur.rowcount > 0
    conn.close()
    return ok


# sharing section below
def create_share(
    owner_user_id: int,
    identity_id: int,
    context: str,
    expires_in_hours: int = 24,
) -> Dict[str, Any]:
    token = secrets.token_urlsafe(24)
    expires_at = (
        datetime.now(timezone.utc) + timedelta(hours=expires_in_hours)
    ).strftime("%Y-%m-%d %H:%M:%S")

    conn = _conn()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO shares(identity_id, owner_user_id, context, token, expires_at) VALUES(?,?,?,?,?)",
        (identity_id, owner_user_id, context, token, expires_at),
    )
    conn.commit()
    share_id = int(cur.lastrowid)
    conn.close()
    return {"id": share_id, "token": token, "context": context, "expires_at": expires_at}


def get_share_by_token(token: str) -> Optional[Dict[str, Any]]:
    conn = _conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM shares WHERE token=?", (token,))
    row = cur.fetchone()
    conn.close()
    return dict(row) if row else None


def is_share_valid(share_row: Dict[str, Any]) -> bool:
    if not share_row or int(share_row.get("revoked", 0)) == 1:
        return False
    expires_at = share_row.get("expires_at")
    if not expires_at:
        return True
    try:
        exp = datetime.strptime(expires_at, "%Y-%m-%d %H:%M:%S").replace(
            tzinfo=timezone.utc
        )
        return datetime.now(timezone.utc) <= exp
    except Exception:
        return False


def revoke_share(owner_user_id: int, token: str) -> bool:
    conn = _conn()
    cur = conn.cursor()
    cur.execute(
        "UPDATE shares SET revoked=1 WHERE token=? AND owner_user_id=?",
        (token, owner_user_id),
    )
    conn.commit()
    ok = cur.rowcount > 0
    conn.close()
    return ok


# audit logs section below
def audit_log(
    action: str,
    outcome: str,
    actor_user_id: Optional[int] = None,
    identity_id: Optional[int] = None,
    context: Optional[str] = None,
    share_token: Optional[str] = None,
    detail: Optional[str] = None,
    ip: Optional[str] = None,
    user_agent: Optional[str] = None,
):
    conn = _conn()
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO audit_log(actor_user_id, action, identity_id, context, share_token, outcome, detail, ip, user_agent)
        VALUES(?,?,?,?,?,?,?,?,?)
        """,
        (actor_user_id, action, identity_id, context, share_token, outcome, detail, ip, user_agent),
    )
    conn.commit()
    conn.close()


def list_audit_logs(actor_user_id: int, limit: int = 50) -> List[Dict[str, Any]]:
    conn = _conn()
    cur = conn.cursor()
    cur.execute(
        "SELECT * FROM audit_log WHERE actor_user_id=? ORDER BY id DESC LIMIT ?",
        (actor_user_id, limit),
    )
    rows = cur.fetchall()
    conn.close()
    return [dict(r) for r in rows]


def list_audit_logs_filtered(
    actor_user_id: int,
    action: Optional[str] = None,
    outcome: Optional[str] = None,
    limit: int = 50,
) -> List[Dict[str, Any]]:
    conn = _conn()
    cur = conn.cursor()

    query = "SELECT * FROM audit_log WHERE actor_user_id=?"
    params: List[Any] = [actor_user_id]

    if action:
        query += " AND action=?"
        params.append(action)

    if outcome:
        query += " AND outcome=?"
        params.append(outcome)

    query += " ORDER BY id DESC LIMIT ?"
    params.append(limit)

    cur.execute(query, tuple(params))
    rows = cur.fetchall()
    conn.close()
    return [dict(r) for r in rows]

def list_shares_for_owner(owner_user_id: int, limit: int = 20) -> List[Dict[str, Any]]:
    conn = _conn()
    cur = conn.cursor()
    cur.execute(
        """
        SELECT * FROM shares
        WHERE owner_user_id=?
        ORDER BY id DESC
        LIMIT ?
        """,
        (owner_user_id, limit),
    )
    rows = cur.fetchall()
    conn.close()
    return [dict(r) for r in rows]

def export_user_bundle(user_id: int) -> Dict[str, Any]:
    conn = _conn()
    cur = conn.cursor()

    cur.execute("SELECT * FROM users WHERE id=?", (user_id,))
    user = cur.fetchone()
    if not user:
        conn.close()
        return {}

    cur.execute(
        "SELECT * FROM identities WHERE owner_user_id=?",
        (user_id,),
    )
    identities_rows = cur.fetchall()

    cur.execute(
        "SELECT * FROM shares WHERE owner_user_id=?",
        (user_id,),
    )
    shares_rows = cur.fetchall()

    cur.execute(
        "SELECT * FROM audit_log WHERE actor_user_id=? ORDER BY id DESC",
        (user_id,),
    )
    audit_rows = cur.fetchall()

    conn.close()

    identities = []
    for r in identities_rows:
        identities.append(_row_to_identity(r))

    return {
        "user": dict(user),
        "identities": identities,
        "shares": [dict(r) for r in shares_rows],
        "audit_log": [dict(r) for r in audit_rows],
    }


def soft_delete_user(user_id: int) -> None:
    """
    Soft delete the user and their identities.
    Keep audit logs for accountability.
    Shares are revoked (so links stop working).
    """
    conn = _conn()
    cur = conn.cursor()

    cur.execute("UPDATE users SET deleted_at=datetime('now') WHERE id=?", (user_id,))
    cur.execute("UPDATE identities SET deleted_at=datetime('now') WHERE owner_user_id=?", (user_id,))
    cur.execute("UPDATE shares SET revoked=1 WHERE owner_user_id=?", (user_id,))

    conn.commit()
    conn.close()