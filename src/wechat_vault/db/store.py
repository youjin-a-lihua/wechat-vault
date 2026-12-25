"""SQLite WAL connection manager, online backup, and derived cache control."""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from .schema import (
    FTS_REVISION,
    FTS_TYPES,
    SCHEMA_SQL,
    SCHEMA_VERSION,
    create_fts_triggers,
    drop_fts_triggers,
    rebuild_fts_filtered,
)

log = logging.getLogger(__name__)


class VaultStore:
    """Thread-safe SQLite WAL store for WeChat Vault v2."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path).expanduser().resolve()
        self._write_lock = threading.RLock()
        self._local = threading.local()
        self._cache_lock = threading.RLock()
        self._stats_cache: dict[tuple[Any, ...], dict[str, Any]] = {}
        self._cal_cache: dict[tuple[Any, ...], dict[str, Any]] = {}
        self._avatar_index_cache: dict[str, str] | None = None
        self.init_db()

    def init_db(self) -> None:
        """Create schema and enable WAL mode."""
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self.write_conn() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA busy_timeout=30000")
            conn.executescript(SCHEMA_SQL)
            msg_cols = {
                r[1] for r in conn.execute("PRAGMA table_info(messages)").fetchall()
            }
            if "extra_json" not in msg_cols:
                conn.execute(
                    "ALTER TABLE messages ADD COLUMN extra_json TEXT DEFAULT ''"
                )
            conn.execute(
                "INSERT OR REPLACE INTO meta(k, v) VALUES ('schema_version', ?)",
                (str(SCHEMA_VERSION),),
            )
            row_rev = conn.execute(
                "SELECT v FROM meta WHERE k='fts_revision'"
            ).fetchone()
            cur_rev = str(row_rev[0]) if row_rev else ""
            trig_row = conn.execute(
                "SELECT sql FROM sqlite_master WHERE type='trigger' AND name='messages_ai'"
            ).fetchone()
            trig_sql = (trig_row[0] or "") if trig_row else ""
            missing_types = any(f"'{t}'" not in trig_sql for t in FTS_TYPES)
            if cur_rev != str(FTS_REVISION) or missing_types:
                has_msgs = (
                    conn.execute("SELECT 1 FROM messages LIMIT 1").fetchone() is not None
                )
                drop_fts_triggers(conn)
                create_fts_triggers(conn)
                if cur_rev != str(FTS_REVISION) and has_msgs:
                    log.info(
                        "Upgrading FTS5 triggers & index to revision %s", FTS_REVISION
                    )
                    rebuild_fts_filtered(conn)
                conn.execute(
                    "INSERT OR REPLACE INTO meta(k, v) VALUES ('fts_revision', ?)",
                    (str(FTS_REVISION),),
                )

    @contextmanager
    def read_conn(self) -> Iterator[sqlite3.Connection]:
        """Open a read-only SQLite connection (`mode=ro`)."""
        uri = f"{self.db_path.as_uri()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=30.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA busy_timeout=30000")
            yield conn
        finally:
            conn.close()

    @contextmanager
    def write_conn(self) -> Iterator[sqlite3.Connection]:
        """Open a serialized read-write SQLite connection (reentrant on same thread)."""
        with self._write_lock:
            existing = getattr(self._local, "write_conn", None)
            if existing is not None:
                yield existing
                return
            conn = sqlite3.connect(str(self.db_path), timeout=30.0)
            conn.row_factory = sqlite3.Row
            self._local.write_conn = conn
            try:
                conn.execute("PRAGMA busy_timeout=30000")
                conn.execute("PRAGMA foreign_keys=ON")
                yield conn
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
            finally:
                self._local.write_conn = None
                conn.close()

    def health_check(self) -> tuple[bool, str]:
        """Verify DB readability using a real read-only query."""
        if not self.db_path.is_file():
            return False, "database missing"
        try:
            with self.read_conn() as conn:
                conn.execute("SELECT 1 FROM meta LIMIT 1").fetchone()
            return True, "ok"
        except sqlite3.Error as exc:
            log.warning("Health check DB error: %s", exc)
            return False, "error"

    def online_backup(self, dst_path: str | Path) -> Path:
        """Create a crash-consistent WAL snapshot via sqlite3.Connection.backup()."""
        dst = Path(dst_path).expanduser().resolve()
        src_res = self.db_path.expanduser().resolve()
        if dst == src_res:
            raise ValueError("Backup destination must not be the active database")
        if dst.exists() and self.db_path.exists():
            try:
                if os.path.samefile(dst, self.db_path):
                    raise ValueError("Backup destination must not be the active database")
            except OSError:
                pass
        dst.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(
            dir=str(dst.parent), prefix=f".{dst.name}.", suffix=".tmp"
        )
        os.close(fd)
        tmp_path = Path(tmp)
        try:
            with self.read_conn() as src_conn:
                dst_conn = sqlite3.connect(str(tmp_path))
                try:
                    src_conn.backup(dst_conn)
                    dst_conn.commit()
                finally:
                    dst_conn.close()
            # Ensure file bytes are flushed before atomic replace
            with open(tmp_path, "rb") as f:
                try:
                    os.fsync(f.fileno())
                except OSError:
                    pass
            os.replace(tmp_path, dst)
            for suffix in ("-wal", "-shm"):
                stale = dst.with_name(dst.name + suffix)
                if stale.exists():
                    try:
                        stale.unlink()
                    except OSError:
                        pass
        except BaseException:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        return dst

    def invalidate_caches(self) -> None:
        """Clear derived caches after writes/sync/import/migration."""
        with self._cache_lock:
            self._stats_cache.clear()
            self._cal_cache.clear()
            self._avatar_index_cache = None

    def get_sync_state(self, scope: str, default: Any = None) -> Any:
        try:
            with self.read_conn() as conn:
                row = conn.execute(
                    "SELECT value_json FROM sync_state WHERE scope=?", (scope,)
                ).fetchone()
            if not row:
                return default
            return json.loads(row["value_json"])
        except (sqlite3.Error, ValueError):
            return default

    def set_sync_state(self, scope: str, value: Any) -> None:
        now = int(time.time())
        payload = json.dumps(value, ensure_ascii=False)
        with self.write_conn() as conn:
            conn.execute(
                "INSERT INTO sync_state(scope, value_json, updated_at) VALUES (?,?,?) "
                "ON CONFLICT(scope) DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at",
                (scope, payload, now),
            )

    @staticmethod
    def ensure_account(
        conn: sqlite3.Connection, key: str, wxid: str = "", alias: str = ""
    ) -> int:
        now = int(time.time())
        clean_key = (key or "default").strip() or "default"
        conn.execute(
            "INSERT INTO accounts(key, wxid, alias, created_at, updated_at) VALUES (?,?,?,?,?) "
            "ON CONFLICT(key) DO UPDATE SET "
            "wxid=CASE WHEN excluded.wxid <> '' THEN excluded.wxid ELSE accounts.wxid END, "
            "alias=CASE WHEN excluded.alias <> '' THEN excluded.alias ELSE accounts.alias END, "
            "updated_at=excluded.updated_at",
            (clean_key, wxid, alias or clean_key, now, now),
        )
        row = conn.execute(
            "SELECT id FROM accounts WHERE key=?", (clean_key,)
        ).fetchone()
        return int(row["id"])

    @staticmethod
    def adopt_or_ensure_account(
        conn: sqlite3.Connection,
        wxid: str,
        known_usernames: set[str],
        alias: str = "",
    ) -> int:
        """Reuse an existing legacy unlinked account (`wxid=''`) if it matches this WeChat account."""
        clean_wxid = (wxid or "").strip()
        if clean_wxid:
            existing = conn.execute(
                "SELECT id FROM accounts WHERE wxid=? OR key=? LIMIT 1",
                (clean_wxid, clean_wxid),
            ).fetchone()
            if existing:
                return int(existing["id"])

            # Look for an unlinked legacy account (from v1 migration / inbox import)
            legacy_rows = conn.execute(
                "SELECT id, key, alias FROM accounts WHERE COALESCE(wxid, '') = ''"
            ).fetchall()
            for lr in legacy_rows:
                lid = int(lr["id"])
                convs = [
                    r[0]
                    for r in conn.execute(
                        "SELECT username FROM conversations WHERE account_id=?",
                        (lid,),
                    ).fetchall()
                ]
                overlap = sum(1 for u in convs if u in known_usernames)
                total_accts = int(
                    conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0]
                )
                is_default_acct = (lr["key"] in ("默认账号", "default", "")) or (lr["alias"] in ("默认账号", "default"))
                if overlap >= 3 or (total_accts == 1 and overlap >= 1):
                    now = int(time.time())
                    old_alias = (lr["alias"] or "").strip()
                    new_alias = (
                        alias
                        if old_alias in ("", "默认账号", "default", lr["key"])
                        else old_alias
                    ) or clean_wxid
                    conn.execute(
                        "UPDATE accounts SET key=?, wxid=?, alias=?, updated_at=? WHERE id=?",
                        (clean_wxid, clean_wxid, new_alias, now, lid),
                    )
                    log.info(
                        "Adopted legacy account id=%d (%s) as %s (overlap=%d)",
                        lid,
                        lr["key"],
                        clean_wxid,
                        overlap,
                    )
                    return lid

        return VaultStore.ensure_account(
            conn, clean_wxid or "default", wxid=clean_wxid, alias=alias or clean_wxid
        )

    @staticmethod
    def upsert_conversation(
        conn: sqlite3.Connection,
        account_id: int,
        username: str,
        title: str,
        *,
        is_group: bool = False,
        members: list[str] | None = None,
    ) -> int:
        now = int(time.time())
        uname = (username or title or "unknown").strip()
        clean_title = (title or uname).strip()
        members_json = json.dumps(members or [], ensure_ascii=False)
        conn.execute(
            "INSERT INTO conversations(account_id, username, title, is_group, members_json, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?,?) "
            "ON CONFLICT(account_id, username) DO UPDATE SET "
            "title=CASE WHEN excluded.title <> '' THEN excluded.title ELSE conversations.title END, "
            "is_group=MAX(conversations.is_group, excluded.is_group), "
            "members_json=CASE WHEN excluded.members_json <> '[]' THEN excluded.members_json ELSE conversations.members_json END, "
            "updated_at=excluded.updated_at",
            (account_id, uname, clean_title, int(is_group), members_json, now, now),
        )
        row = conn.execute(
            "SELECT id FROM conversations WHERE account_id=? AND username=?",
            (account_id, uname),
        ).fetchone()
        return int(row["id"])

    @staticmethod
    def recompute_conversation_stats(conn: sqlite3.Connection, conv_id: int) -> None:
        agg = conn.execute(
            "SELECT COUNT(*) AS n, MIN(ts) AS a, MAX(ts) AS b FROM messages WHERE conv_id=?",
            (conv_id,),
        ).fetchone()
        last_row = conn.execute(
            "SELECT type, content FROM messages WHERE conv_id=? "
            "ORDER BY ts DESC, seq DESC, id DESC LIMIT 1",
            (conv_id,),
        ).fetchone()
        preview = ""
        if last_row:
            txt = (last_row["content"] or "").strip().replace("\n", " ")
            if txt:
                preview = txt[:60]
            else:
                preview = f"[{last_row['type'] or 'msg'}]"
        conn.execute(
            "UPDATE conversations SET msg_count=?, start_ts=?, end_ts=?, last_preview=?, updated_at=? "
            "WHERE id=?",
            (
                int(agg["n"] or 0),
                agg["a"],
                agg["b"],
                preview,
                int(time.time()),
                conv_id,
            ),
        )
