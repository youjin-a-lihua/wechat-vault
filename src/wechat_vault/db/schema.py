"""WeChat Vault v2.0 SQLite WAL + external-content FTS5 schema."""

from __future__ import annotations

SCHEMA_VERSION = 2

FTS_TYPES = ("text", "quote", "link", "system", "other")

FTS_TRIGGER_NAMES = ("messages_ai", "messages_ad", "messages_au")

FTS_TRIGGER_STATEMENTS = (
    """CREATE TRIGGER IF NOT EXISTS messages_ai AFTER INSERT ON messages
WHEN new.type IN ('text', 'quote', 'link', 'system', 'other') AND COALESCE(new.content, '') <> ''
BEGIN
    INSERT INTO messages_fts(rowid, content, sender)
    VALUES (new.id, new.content, new.sender);
END""",
    """CREATE TRIGGER IF NOT EXISTS messages_ad AFTER DELETE ON messages
WHEN old.type IN ('text', 'quote', 'link', 'system', 'other') AND COALESCE(old.content, '') <> ''
BEGIN
    INSERT INTO messages_fts(messages_fts, rowid, content, sender)
    VALUES ('delete', old.id, old.content, old.sender);
END""",
    """CREATE TRIGGER IF NOT EXISTS messages_au AFTER UPDATE ON messages
BEGIN
    INSERT INTO messages_fts(messages_fts, rowid, content, sender)
    SELECT 'delete', old.id, old.content, old.sender
    WHERE old.type IN ('text', 'quote', 'link', 'system', 'other') AND COALESCE(old.content, '') <> '';

    INSERT INTO messages_fts(rowid, content, sender)
    SELECT new.id, new.content, new.sender
    WHERE new.type IN ('text', 'quote', 'link', 'system', 'other') AND COALESCE(new.content, '') <> '';
END""",
)

FTS_TRIGGERS_SQL = ";\n\n".join(FTS_TRIGGER_STATEMENTS) + ";\n"


def drop_fts_triggers(conn) -> None:
    for trig in FTS_TRIGGER_NAMES:
        conn.execute(f"DROP TRIGGER IF EXISTS {trig}")


def create_fts_triggers(conn) -> None:
    for stmt in FTS_TRIGGER_STATEMENTS:
        conn.execute(stmt)


def rebuild_fts_filtered(conn) -> None:
    """Safely rebuild external-content FTS5 matching the exact filtered trigger predicate."""
    conn.execute("INSERT INTO messages_fts(messages_fts) VALUES('delete-all')")
    types_sql = ",".join(f"'{t}'" for t in FTS_TYPES)
    conn.execute(
        "INSERT INTO messages_fts(rowid, content, sender) "
        f"SELECT id, content, sender FROM messages WHERE type IN ({types_sql}) AND COALESCE(content, '') <> ''"
    )

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS meta (
    k TEXT PRIMARY KEY,
    v TEXT
);

CREATE TABLE IF NOT EXISTS accounts (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    key        TEXT UNIQUE NOT NULL,
    wxid       TEXT DEFAULT '',
    alias      TEXT DEFAULT '',
    created_at INTEGER,
    updated_at INTEGER
);

CREATE TABLE IF NOT EXISTS conversations (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id   INTEGER NOT NULL REFERENCES accounts(id),
    username     TEXT NOT NULL,
    title        TEXT NOT NULL,
    is_group     INTEGER DEFAULT 0,
    members_json TEXT DEFAULT '[]',
    msg_count    INTEGER DEFAULT 0,
    start_ts     INTEGER,
    end_ts       INTEGER,
    last_preview TEXT DEFAULT '',
    created_at   INTEGER,
    updated_at   INTEGER,
    UNIQUE(account_id, username)
);

CREATE TABLE IF NOT EXISTS messages (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    msg_uid         TEXT UNIQUE NOT NULL,
    conv_id         INTEGER NOT NULL REFERENCES conversations(id),
    account_id      INTEGER NOT NULL REFERENCES accounts(id),
    seq             INTEGER DEFAULT 0,
    ts              INTEGER,
    sender          TEXT DEFAULT '',
    sender_username TEXT DEFAULT '',
    is_self         INTEGER DEFAULT 0,
    type            TEXT DEFAULT 'text',
    content         TEXT DEFAULT '',
    media_path      TEXT DEFAULT '',
    media_full_path TEXT DEFAULT '',
    extra_json      TEXT DEFAULT '',
    source          TEXT DEFAULT '',
    created_at      INTEGER
);

CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
    content,
    sender,
    content='messages',
    content_rowid='id',
    tokenize='trigram'
);

CREATE TRIGGER IF NOT EXISTS messages_ai AFTER INSERT ON messages
WHEN new.type IN ('text', 'quote', 'link', 'system', 'other') AND COALESCE(new.content, '') <> ''
BEGIN
    INSERT INTO messages_fts(rowid, content, sender)
    VALUES (new.id, new.content, new.sender);
END;

CREATE TRIGGER IF NOT EXISTS messages_ad AFTER DELETE ON messages
WHEN old.type IN ('text', 'quote', 'link', 'system', 'other') AND COALESCE(old.content, '') <> ''
BEGIN
    INSERT INTO messages_fts(messages_fts, rowid, content, sender)
    VALUES ('delete', old.id, old.content, old.sender);
END;

CREATE TRIGGER IF NOT EXISTS messages_au AFTER UPDATE ON messages
BEGIN
    INSERT INTO messages_fts(messages_fts, rowid, content, sender)
    SELECT 'delete', old.id, old.content, old.sender
    WHERE old.type IN ('text', 'quote', 'link', 'system', 'other') AND COALESCE(old.content, '') <> '';

    INSERT INTO messages_fts(rowid, content, sender)
    SELECT new.id, new.content, new.sender
    WHERE new.type IN ('text', 'quote', 'link', 'system', 'other') AND COALESCE(new.content, '') <> '';
END;

CREATE TABLE IF NOT EXISTS media_cache (
    account_key TEXT NOT NULL,
    rel_path    TEXT NOT NULL,
    mtime       REAL,
    size        INTEGER,
    plain_size  INTEGER,
    md5         TEXT DEFAULT '',
    out_rel     TEXT DEFAULT '',
    orig_rel    TEXT DEFAULT '',
    is_wxgf     INTEGER DEFAULT 0,
    PRIMARY KEY(account_key, rel_path)
);

CREATE TABLE IF NOT EXISTS sync_state (
    scope      TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at INTEGER
);

CREATE TABLE IF NOT EXISTS raw_archives (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    generation  TEXT NOT NULL,
    rel_path    TEXT UNIQUE NOT NULL,
    orig_name   TEXT NOT NULL,
    sha256      TEXT UNIQUE NOT NULL,
    size        INTEGER NOT NULL,
    mtime       REAL,
    archived_at INTEGER
);

CREATE TABLE IF NOT EXISTS jobs (
    id          TEXT PRIMARY KEY,
    kind        TEXT NOT NULL,
    status      TEXT NOT NULL,
    phase       TEXT DEFAULT '',
    progress    INTEGER DEFAULT 0,
    message     TEXT DEFAULT '',
    result_json TEXT DEFAULT '{}',
    error       TEXT DEFAULT '',
    started_at  INTEGER,
    finished_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_conv_account_end ON conversations(account_id, end_ts DESC);
CREATE INDEX IF NOT EXISTS idx_conv_end ON conversations(end_ts DESC);
CREATE INDEX IF NOT EXISTS idx_msg_conv_order ON messages(conv_id, ts, seq, id);
CREATE INDEX IF NOT EXISTS idx_msg_ts ON messages(ts);
CREATE INDEX IF NOT EXISTS idx_msg_type ON messages(type);
CREATE INDEX IF NOT EXISTS idx_msg_account ON messages(account_id);
CREATE INDEX IF NOT EXISTS idx_msg_conv_type_media ON messages(conv_id, type, media_path);
"""
