"""Read-only queries for conversations, messages, FTS5 search, locate, calendar & stats."""

from __future__ import annotations

import datetime as dt
import json
import re
import sqlite3
from pathlib import Path
from typing import Any

from ..config import Settings
from .schema import FTS_TYPES
from .store import VaultStore

_MAX_QUERY_CACHE = 256
FTS_MIN_CHARS = 3
_MEDIA_OK = re.compile(r"^(?:https?://|/(?!/))", re.I)


def safe_media_url(val: Any) -> str:
    """Allow only http(s) URLs or single-slash site-relative paths without backslashes/control chars."""
    if not isinstance(val, str) or not val:
        return ""
    s = val.strip()
    if "\\" in s or any(ord(c) < 0x20 for c in s):
        return ""
    return s if _MEDIA_OK.match(s) else ""


def _sanitize_msg_dict(d: dict[str, Any]) -> dict[str, Any]:
    d["is_self"] = bool(d.get("is_self"))
    d["media_path"] = safe_media_url(d.get("media_path", ""))
    d["media_full_path"] = safe_media_url(d.get("media_full_path", ""))
    raw_extra = d.pop("extra_json", "")
    extra: dict[str, Any] = {}
    if isinstance(raw_extra, str) and raw_extra.startswith("{"):
        try:
            parsed = json.loads(raw_extra)
            if isinstance(parsed, dict):
                extra = parsed
        except ValueError:
            extra = {}
    d["extra"] = extra
    return d


def _day_bounds(day: str, tz_offset: float) -> tuple[int, int]:
    try:
        parsed = dt.datetime.strptime((day or "").strip(), "%Y-%m-%d")
    except ValueError:
        return 0, 0
    tz = dt.timezone(dt.timedelta(hours=tz_offset))
    lo = int(parsed.replace(tzinfo=tz).timestamp())
    return lo, lo + 86400


def _ts_bounds(date_from: str, date_to: str, tz_offset: float) -> tuple[int, int]:
    lo = _day_bounds(date_from, tz_offset)[0] if date_from else 0
    hi = _day_bounds(date_to, tz_offset)[1] if date_to else 0
    return lo, hi


def _escape_like(s: str) -> str:
    return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _fts_phrase(q: str) -> str:
    return '"' + q.replace('"', '""') + '"'


def get_status(store: VaultStore) -> dict[str, Any]:
    with store.read_conn() as conn:
        acct_n = conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0]
        conv_n = conn.execute("SELECT COUNT(*) FROM conversations").fetchone()[0]
        msg_n = conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
        last_job = conn.execute(
            "SELECT kind, status, finished_at FROM jobs ORDER BY started_at DESC LIMIT 1"
        ).fetchone()
    db_size = store.db_path.stat().st_size if store.db_path.is_file() else 0
    return {
        "version": "2.0.0",
        "account_count": int(acct_n),
        "conv_count": int(conv_n),
        "msg_count": int(msg_n),
        "db_bytes": db_size,
        "last_job": dict(last_job) if last_job else None,
    }


def list_accounts(store: VaultStore) -> dict[str, Any]:
    with store.read_conn() as conn:
        rows = [
            dict(r)
            for r in conn.execute(
                "SELECT a.id, a.key, a.wxid, a.alias, "
                "COUNT(c.id) AS conv_count, "
                "COALESCE(SUM(c.msg_count), 0) AS msg_count, "
                "MIN(c.start_ts) AS first_ts, MAX(c.end_ts) AS last_ts "
                "FROM accounts a LEFT JOIN conversations c ON c.account_id = a.id "
                "GROUP BY a.id ORDER BY msg_count DESC, a.id ASC"
            )
        ]
    total_msgs = sum(r["msg_count"] for r in rows)
    total_convs = sum(r["conv_count"] for r in rows)
    return {"items": rows, "total_msgs": total_msgs, "total_convs": total_convs}


def list_conversations(
    store: VaultStore,
    *,
    q: str = "",
    account_id: int | None = None,
    group_filter: str = "",
    sort: str = "recent",
    limit: int = 500,
    offset: int = 0,
) -> dict[str, Any]:
    where: list[str] = []
    params: list[Any] = []
    if q.strip():
        where.append("(c.title LIKE ? ESCAPE '\\' OR c.username LIKE ? ESCAPE '\\')")
        pat = f"%{_escape_like(q.strip())}%"
        params.extend([pat, pat])
    if account_id is not None:
        where.append("c.account_id = ?")
        params.append(account_id)
    if group_filter == "group":
        where.append("c.is_group = 1")
    elif group_filter == "dm":
        where.append("c.is_group = 0")

    order_clause = {
        "recent": "c.end_ts DESC, c.id DESC",
        "count": "c.msg_count DESC, c.end_ts DESC",
        "name": "c.title COLLATE NOCASE ASC, c.id ASC",
    }.get(sort, "c.end_ts DESC, c.id DESC")

    w_sql = (" WHERE " + " AND ".join(where)) if where else ""
    sql = (
        "SELECT c.id, c.account_id, a.key AS account_key, a.alias AS account_alias, "
        "c.username, c.title, c.is_group, c.members_json, c.msg_count, "
        "c.start_ts, c.end_ts, c.last_preview "
        "FROM conversations c JOIN accounts a ON a.id = c.account_id"
        + w_sql
        + f" ORDER BY {order_clause} LIMIT ? OFFSET ?"
    )
    with store.read_conn() as conn:
        total = conn.execute(
            "SELECT COUNT(*) FROM conversations c" + w_sql, params
        ).fetchone()[0]
        rows = [dict(r) for r in conn.execute(sql, params + [limit, offset])]

    for r in rows:
        try:
            r["members"] = json.loads(r.pop("members_json") or "[]")
        except ValueError:
            r["members"] = []
        r["is_group"] = bool(r["is_group"])
    return {"items": rows, "total": int(total)}


def get_messages(
    store: VaultStore,
    conv_id: int,
    *,
    limit: int = 200,
    offset: int = 0,
    order: str = "desc",
    msg_type: str = "",
) -> dict[str, Any]:
    """Fetch paged messages in a conversation, always returned in chronological ASC order.

    When `order='desc'`, `offset=0` returns the latest `limit` messages.
    `has_older` is True if messages exist before this window;
    `has_newer` is True if messages exist after this window.
    """
    direction = "DESC" if order == "desc" else "ASC"
    clean_type = (msg_type or "").strip().lower()
    where = "conv_id=?"
    params: list[Any] = [conv_id]
    if clean_type:
        where += " AND type=?"
        params.append(clean_type)

    with store.read_conn() as conn:
        total = int(
            conn.execute(
                f"SELECT COUNT(*) FROM messages WHERE {where}", params
            ).fetchone()[0]
        )
        rows = [
            _sanitize_msg_dict(dict(r))
            for r in conn.execute(
                "SELECT id, msg_uid, conv_id, account_id, seq, ts, sender, "
                "sender_username, is_self, type, content, media_path, media_full_path, "
                "extra_json, source "
                f"FROM messages WHERE {where} ORDER BY ts {direction}, seq {direction}, id {direction} "
                "LIMIT ? OFFSET ?",
                params + [limit, offset],
            )
        ]

    if order == "desc":
        rows.reverse()
        has_older = (offset + len(rows)) < total
        has_newer = offset > 0
    else:
        has_older = offset > 0
        has_newer = (offset + len(rows)) < total

    return {
        "conv_id": conv_id,
        "total": total,
        "offset": offset,
        "limit": limit,
        "has_older": has_older,
        "has_newer": has_newer,
        "items": rows,
    }


def locate_message(
    store: VaultStore,
    conv_id: int,
    *,
    date: str = "",
    ts: int = 0,
    msg_id: int = 0,
    tz_offset: float = 8.0,
) -> dict[str, Any]:
    """Find exact 0-based chronological index for a date, timestamp, or message id."""
    with store.read_conn() as conn:
        total = int(
            conn.execute(
                "SELECT COUNT(*) FROM messages WHERE conv_id=?", (conv_id,)
            ).fetchone()[0]
        )
        row = None
        day_count = 0
        day_str = date

        if msg_id:
            row = conn.execute(
                "SELECT id, seq, ts FROM messages WHERE conv_id=? AND id=?",
                (conv_id, msg_id),
            ).fetchone()
            if row and row["ts"]:
                try:
                    tz = dt.timezone(dt.timedelta(hours=tz_offset))
                    day_str = dt.datetime.fromtimestamp(int(row["ts"]), tz).strftime(
                        "%Y-%m-%d"
                    )
                except (OSError, OverflowError, ValueError):
                    day_str = ""
        else:
            if ts:
                try:
                    lo = int(ts)
                    tz = dt.timezone(dt.timedelta(hours=tz_offset))
                    day_str = dt.datetime.fromtimestamp(lo, tz).strftime("%Y-%m-%d")
                except (OSError, OverflowError, ValueError) as exc:
                    raise ValueError("时间戳超出有效范围") from exc
                day_lo, day_hi = _day_bounds(day_str, tz_offset)
            else:
                lo, day_hi = _day_bounds(date, tz_offset)
                day_lo = lo
                if not lo:
                    raise ValueError("date (YYYY-MM-DD), ts, or msg_id is required")
            day_count = int(
                conn.execute(
                    "SELECT COUNT(*) FROM messages WHERE conv_id=? AND ts>=? AND ts<?",
                    (conv_id, day_lo, day_hi),
                ).fetchone()[0]
            )
            row = conn.execute(
                "SELECT id, seq, ts FROM messages WHERE conv_id=? AND ts>=? "
                "ORDER BY ts ASC, seq ASC, id ASC LIMIT 1",
                (conv_id, lo),
            ).fetchone()

        if not row:
            return {
                "date": day_str,
                "found": False,
                "total": total,
                "day_count": day_count,
                "index": 0,
            }

        t_ts = row["ts"]
        t_seq = row["seq"] if row["seq"] is not None else 0
        t_id = row["id"]

        if t_ts is None:
            index = int(
                conn.execute(
                    "SELECT COUNT(*) FROM messages WHERE conv_id=? AND ts IS NULL "
                    "AND (seq < ? OR (seq = ? AND id < ?))",
                    (conv_id, t_seq, t_seq, t_id),
                ).fetchone()[0]
            )
        else:
            index = int(
                conn.execute(
                    "SELECT COUNT(*) FROM messages WHERE conv_id=? AND ("
                    "ts IS NULL OR ts < ? OR (ts = ? AND (seq < ? OR (seq = ? AND id < ?)))"
                    ")",
                    (conv_id, t_ts, t_ts, t_seq, t_seq, t_id),
                ).fetchone()[0]
            )

    return {
        "date": day_str,
        "found": True,
        "total": total,
        "day_count": day_count,
        "index": index,
        "msg_id": int(t_id),
        "seq": int(t_seq),
        "ts": t_ts,
    }


def search_messages(
    store: VaultStore,
    *,
    q: str = "",
    conv_id: int | None = None,
    account_id: int | None = None,
    types: tuple[str, ...] = (),
    sender: str = "",
    date_from: str = "",
    date_to: str = "",
    tz_offset: float = 8.0,
    limit: int = 100,
    offset: int = 0,
) -> dict[str, Any]:
    q = (q or "").strip()
    clean_types = tuple(t.strip() for t in types if t and t.strip())[:25]
    lo, hi = _ts_bounds(date_from, date_to, tz_offset)

    def _conds(alias: str) -> tuple[str, list[Any]]:
        sql = ""
        params: list[Any] = []
        if conv_id is not None:
            sql += f" AND {alias}conv_id=?"
            params.append(conv_id)
        if account_id is not None:
            sql += f" AND {alias}account_id=?"
            params.append(account_id)
        if clean_types:
            sql += f" AND {alias}type IN ({','.join('?' * len(clean_types))})"
            params.extend(clean_types)
        if sender.strip():
            sql += f" AND {alias}sender LIKE ? ESCAPE '\\'"
            params.append(f"%{_escape_like(sender.strip())}%")
        if lo:
            sql += f" AND {alias}ts>=?"
            params.append(lo)
        if hi:
            sql += f" AND {alias}ts<?"
            params.append(hi)
        return sql, params

    hits: list[dict[str, Any]] = []
    total = 0

    with store.read_conn() as conn:
        fts_usable = False
        fts_types_ok = (not clean_types) or all(t in FTS_TYPES for t in clean_types)
        if q and len(q) >= FTS_MIN_CHARS and fts_types_ok:
            where, fparams = _conds("m.")
            phrase = _fts_phrase(q)
            try:
                total = int(
                    conn.execute(
                        "SELECT COUNT(*) FROM messages_fts f "
                        "JOIN messages m ON m.id = f.rowid "
                        "WHERE messages_fts MATCH ?" + where,
                        [phrase] + fparams,
                    ).fetchone()[0]
                )
                fts_usable = True
                hits = [
                    _sanitize_msg_dict(dict(r))
                    for r in conn.execute(
                        "SELECT m.id, m.msg_uid, m.conv_id, m.account_id, m.seq, m.ts, "
                        "m.sender, m.sender_username, m.is_self, m.type, m.content, "
                        "m.media_path, m.media_full_path, m.extra_json, "
                        "c.title AS conv_title, c.username AS conv_username "
                        "FROM messages_fts f "
                        "JOIN messages m ON m.id = f.rowid "
                        "JOIN conversations c ON c.id = m.conv_id "
                        "WHERE messages_fts MATCH ?"
                        + where
                        + " ORDER BY m.ts DESC, m.seq DESC, m.id DESC LIMIT ? OFFSET ?",
                        [phrase] + fparams + [limit, offset],
                    )
                ]
            except sqlite3.OperationalError:
                fts_usable = False

        if not fts_usable:
            where, lparams = _conds("m.")
            if q:
                pat = f"%{_escape_like(q)}%"
                where = (
                    " AND (m.content LIKE ? ESCAPE '\\' OR m.sender LIKE ? ESCAPE '\\')"
                    + where
                )
                lparams = [pat, pat] + lparams
            total = int(
                conn.execute(
                    "SELECT COUNT(*) FROM messages m WHERE 1=1" + where, lparams
                ).fetchone()[0]
            )
            hits = [
                _sanitize_msg_dict(dict(r))
                for r in conn.execute(
                    "SELECT m.id, m.msg_uid, m.conv_id, m.account_id, m.seq, m.ts, "
                    "m.sender, m.sender_username, m.is_self, m.type, m.content, "
                    "m.media_path, m.media_full_path, m.extra_json, "
                    "c.title AS conv_title, c.username AS conv_username "
                    "FROM messages m JOIN conversations c ON c.id = m.conv_id "
                    "WHERE 1=1"
                    + where
                    + " ORDER BY m.ts DESC, m.seq DESC, m.id DESC LIMIT ? OFFSET ?",
                    lparams + [limit, offset],
                )
            ]

    return {
        "query": q,
        "count": len(hits),
        "total": total,
        "offset": offset,
        "limit": limit,
        "has_more": (offset + len(hits)) < total,
        "items": hits,
    }


def get_calendar(
    store: VaultStore,
    *,
    conv_id: int | None = None,
    account_id: int | None = None,
    tz_offset: float = 8.0,
    limit: int = 4000,
) -> dict[str, Any]:
    key = (conv_id, account_id, tz_offset, limit)
    with store._cache_lock:
        if key in store._cal_cache:
            return store._cal_cache[key]

    conds = ["ts IS NOT NULL"]
    params: list[Any] = []
    if conv_id is not None:
        conds.append("conv_id=?")
        params.append(conv_id)
    if account_id is not None:
        conds.append("account_id=?")
        params.append(account_id)
    where = " WHERE " + " AND ".join(conds)
    tz_sql = f"{tz_offset:+g} hours"
    day_expr = f"date(ts, 'unixepoch', '{tz_sql}')"
    tz = dt.timezone(dt.timedelta(hours=tz_offset))

    with store.read_conn() as conn:
        days = [
            dict(r)
            for r in conn.execute(
                f"SELECT {day_expr} AS d, COUNT(*) AS n, "
                "SUM(type='image') AS img, SUM(type='video') AS vid, "
                "SUM(type='file') AS fil, SUM(type='link') AS lnk, "
                "SUM(type='voice') AS voi "
                f"FROM messages{where} GROUP BY d ORDER BY d DESC LIMIT ?",
                params + [limit],
            )
        ]
        rng = conn.execute(
            f"SELECT MIN(ts) AS a, MAX(ts) AS b FROM messages{where}", params
        ).fetchone()

    def _fmt(t: int | None) -> str:
        if not t:
            return ""
        try:
            return dt.datetime.fromtimestamp(t, tz).strftime("%Y-%m-%d")
        except (OSError, OverflowError, ValueError):
            return ""

    res = {"days": days, "first": _fmt(rng["a"]), "last": _fmt(rng["b"])}
    with store._cache_lock:
        if len(store._cal_cache) >= _MAX_QUERY_CACHE:
            store._cal_cache.clear()
        store._cal_cache[key] = res
    return res


def get_stats(
    store: VaultStore,
    *,
    conv_id: int | None = None,
    account_id: int | None = None,
    tz_offset: float = 8.0,
) -> dict[str, Any]:
    key = (conv_id, account_id, tz_offset)
    with store._cache_lock:
        if key in store._stats_cache:
            return store._stats_cache[key]

    conds: list[str] = []
    params: list[Any] = []
    if conv_id is not None:
        conds.append("conv_id=?")
        params.append(conv_id)
    if account_id is not None:
        conds.append("account_id=?")
        params.append(account_id)
    where = (" WHERE " + " AND ".join(conds)) if conds else ""

    tz = dt.timezone(dt.timedelta(hours=tz_offset))
    tz_sql = f"{tz_offset:+g} hours"

    with store.read_conn() as conn:
        agg = conn.execute(
            f"SELECT COUNT(*) AS c, MIN(ts) AS a, MAX(ts) AS b, SUM(is_self) AS s "
            f"FROM messages{where}",
            params,
        ).fetchone()
        total = int(agg["c"] or 0)
        if not total:
            return {"total": 0}
        by_type = [
            dict(r)
            for r in conn.execute(
                f"SELECT type, COUNT(*) AS n FROM messages{where} "
                "GROUP BY type ORDER BY n DESC",
                params,
            )
        ]
        by_sender = [
            dict(r)
            for r in conn.execute(
                f"SELECT sender, COUNT(*) AS n FROM messages{where} "
                "GROUP BY sender ORDER BY n DESC LIMIT 30",
                params,
            )
        ]
        by_account: list[dict[str, Any]] = []
        if account_id is None and conv_id is None:
            by_account = [
                dict(r)
                for r in conn.execute(
                    "SELECT a.alias AS account, COUNT(m.id) AS n "
                    "FROM messages m JOIN accounts a ON a.id = m.account_id "
                    "GROUP BY a.id ORDER BY n DESC"
                )
            ]

        h_conds = ["ts IS NOT NULL"] + conds
        by_hour = [
            dict(r)
            for r in conn.execute(
                f"SELECT CAST(strftime('%H', ts, 'unixepoch', '{tz_sql}') AS INTEGER) AS h, "
                "COUNT(*) AS n FROM messages WHERE "
                + " AND ".join(h_conds)
                + " GROUP BY h ORDER BY h",
                params,
            )
        ]

    def _fmt(t: int | None) -> str:
        return (
            dt.datetime.fromtimestamp(t, tz).strftime("%Y-%m-%d %H:%M:%S")
            if t
            else ""
        )

    self_cnt = int(agg["s"] or 0)
    res = {
        "total": total,
        "self": self_cnt,
        "other": total - self_cnt,
        "start": _fmt(agg["a"]),
        "end": _fmt(agg["b"]),
        "by_type": by_type,
        "by_sender": by_sender,
        "by_account": by_account,
        "by_hour": by_hour,
    }
    with store._cache_lock:
        if len(store._stats_cache) >= _MAX_QUERY_CACHE:
            store._stats_cache.clear()
        store._stats_cache[key] = res
    return res


def get_health_summary(store: VaultStore, settings: Settings) -> dict[str, Any]:
    """Comprehensive system health & media coverage summary for Admin Drawer."""
    with store.read_conn() as conn:
        cov_rows = conn.execute(
            "SELECT type, COUNT(*) AS total, "
            "SUM(CASE WHEN COALESCE(media_path, '') <> '' THEN 1 ELSE 0 END) AS linked, "
            "SUM(CASE WHEN COALESCE(media_full_path, '') <> '' THEN 1 ELSE 0 END) AS full_linked "
            "FROM messages WHERE type IN ('image', 'video', 'voice', 'file', 'emoji') "
            "GROUP BY type"
        ).fetchall()
        coverage = {r["type"]: dict(r) for r in cov_rows}
        jobs = [
            dict(r)
            for r in conn.execute(
                "SELECT id, kind, status, phase, progress, message, error, started_at, finished_at "
                "FROM jobs ORDER BY started_at DESC LIMIT 10"
            )
        ]
        raw_agg = conn.execute(
            "SELECT COUNT(*) AS files, COALESCE(SUM(size), 0) AS bytes, "
            "COUNT(DISTINCT generation) AS generations FROM raw_archives"
        ).fetchone()
        last_sync = conn.execute(
            "SELECT value_json, updated_at FROM sync_state WHERE scope='last_sync_summary'"
        ).fetchone()

    passphrase_ok = (settings.keys_dir / "passphrase.json").is_file()
    all_keys_ok = (settings.keys_dir / "all_keys.json").is_file()
    db_size = store.db_path.stat().st_size if store.db_path.is_file() else 0

    return {
        "db_bytes": db_size,
        "keys": {
            "passphrase": passphrase_ok,
            "all_keys": all_keys_ok,
            "configured": passphrase_ok or all_keys_ok,
        },
        "media_coverage": coverage,
        "raw_archive": {
            "enabled": settings.archive_raw,
            "generations": int(raw_agg["generations"] or 0),
            "files": int(raw_agg["files"] or 0),
            "bytes": int(raw_agg["bytes"] or 0),
        },
        "cold_backup": {
            "enabled": settings.cold_dir is not None and settings.sync_cold,
            "dir": str(settings.cold_dir) if settings.cold_dir else "",
            "backup_hour": settings.backup_hour,
        },
        "last_sync": (
            json.loads(last_sync["value_json"])
            if last_sync
            else None
        ),
        "recent_jobs": jobs,
    }


def list_media_gallery(
    store: VaultStore,
    *,
    conv_id: int | None = None,
    account_id: int | None = None,
    kind: str = "image",
    limit: int = 120,
    offset: int = 0,
) -> dict[str, Any]:
    """Fetch media/file items for the dedicated gallery browser."""
    clean_kind = kind if kind in ("image", "video", "file") else "image"
    conds = ["m.type=?"]
    params: list[Any] = [clean_kind]
    if clean_kind == "image":
        conds.append("(COALESCE(m.media_path,'')<>'' OR COALESCE(m.media_full_path,'')<>'')")
    elif clean_kind == "video":
        conds.append("COALESCE(m.media_path,'')<>''")
    if conv_id is not None:
        conds.append("m.conv_id=?")
        params.append(conv_id)
    if account_id is not None:
        conds.append("m.account_id=?")
        params.append(account_id)
    where = " WHERE " + " AND ".join(conds)

    with store.read_conn() as conn:
        total = int(
            conn.execute(f"SELECT COUNT(*) FROM messages m{where}", params).fetchone()[0]
        )
        rows = [
            _sanitize_msg_dict(dict(r))
            for r in conn.execute(
                "SELECT m.id, m.conv_id, m.ts, m.sender, m.is_self, m.type, "
                "m.content, m.media_path, m.media_full_path, m.extra_json, "
                "c.title AS conv_title, c.username AS conv_username "
                "FROM messages m JOIN conversations c ON c.id = m.conv_id "
                f"{where} ORDER BY m.ts DESC, m.id DESC LIMIT ? OFFSET ?",
                params + [limit, offset],
            )
        ]
    return {
        "kind": clean_kind,
        "total": total,
        "offset": offset,
        "limit": limit,
        "has_more": (offset + len(rows)) < total,
        "items": rows,
    }
