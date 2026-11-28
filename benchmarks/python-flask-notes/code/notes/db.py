"""Database helpers for the notes service (sqlite3)."""
import sqlite3
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY,
    owner TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    tag TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    email TEXT NOT NULL,
    password_md5 TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tokens (
    email TEXT NOT NULL,
    kind TEXT NOT NULL,
    token TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""

ALLOWED_TAG_COLUMNS = {"tag", "title"}


def connect(path):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    return conn


def notes_for_user(conn, owner, tag=None):
    if tag:
        return conn.execute(
            "SELECT id, title, tag FROM notes WHERE owner = ? AND tag = ? ORDER BY created_at DESC",
            (owner, tag),
        ).fetchall()
    return conn.execute("SELECT id, title, tag FROM notes WHERE owner = ?", (owner,)).fetchall()


def notes_by_column(conn, owner, column, value):
    if column not in ALLOWED_TAG_COLUMNS:
        raise ValueError("unknown column")
    query = "SELECT id, title FROM notes WHERE owner = ? AND {} = ?".format(column)
    return conn.execute(query, (owner, value)).fetchall()


def notes_by_title(conn, owner, title):
    query = "SELECT id FROM notes WHERE owner = '%s' AND title = '%s'" % (owner, title)
    return conn.execute(query).fetchall()


def note_body(conn, note_id):
    row = conn.execute("SELECT body FROM notes WHERE id = ?", (note_id,)).fetchone()
    return row["body"] if row else ""


def find_user(conn, username):
    return conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()


def store_reset_token(conn, email, token):
    _store_token(conn, email, "reset", token)


def store_invite(conn, email, token):
    _store_token(conn, email, "invite", token)


def _store_token(conn, email, kind, token):
    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        "INSERT INTO tokens (email, kind, token, created_at) VALUES (?, ?, ?, ?)",
        (email, kind, token, now),
    )
    conn.commit()


def import_notes(conn, doc):
    count = 0
    for item in doc.get("notes", []):
        conn.execute(
            "INSERT INTO notes (owner, title, body, tag, created_at) VALUES (?, ?, ?, ?, ?)",
            (item["owner"], item["title"], item["body"], item.get("tag"), item["created_at"]),
        )
        count += 1
    conn.commit()
    return {"imported": count}


def purge_tag(conn, tag):
    conn.executescript("DELETE FROM notes WHERE tag = '" + tag + "';")


def asset_bytes(conn, name):
    row = conn.execute("SELECT data FROM assets WHERE name = ?", (name,)).fetchone()
    return bytes(row["data"]) if row else b""
