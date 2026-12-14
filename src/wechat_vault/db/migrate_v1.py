"""Idempotent, strictly read-only-source migration from legacy v1 vault.db."""

from __future__ import annotations

import json
import logging
import sqlite3
import time
from pathlib import Path
from typing import Callable

from .schema import create_fts_triggers, drop_fts_triggers, rebuild_fts_filtered
from .store import VaultStore

log = logging.getLogger(__name__)

_BATCH = 5000
_BULK_FTS_THRESHOLD = 10_000


def migrate_v1_db(
    v1_db_path: Path,
    store: VaultStore,
    progress_cb: Callable[[int, str], None] | None = None,
) -> dict:
    """Losslessly import conversations & messages from legacy v1 vault.db.

    Opens `v1_db_path` strictly in `mode=ro`, never modifying the source file.
    Idempotent via `INSERT OR IGNORE` on `messages.msg_uid`.
    For >=10k messages, temporarily drops FTS5 triggers during bulk insert and
    runs a single `rebuild` in `finally:` for high throughput on NAS disks.
    """
    t0 = time.time()
    src_path = Path(v1_db_path).expanduser().resolve()
    if not src_path.is_file():
        raise FileNotFoundError(f"v1 database not found: {src_path}")

    src_uri = f"{src_path.as_uri()}?mode=ro"
    src = sqlite3.connect(src_uri, uri=True, timeout=30.0)
    src.row_factory = sqlite3.Row

    try:
        src_cols_conv = {
            r[1] for r in src.execute("PRAGMA table_info(conv)").fetchall()
        }
        src_cols_msg = {
            r[1] for r in src.execute("PRAGMA table_info(msg)").fetchall()
        }

        has_username = "username" in src_cols_conv
        has_media_full = "media_full" in src_cols_msg
        has_sender_uname = "sender_username" in src_cols_msg
        has_source_file = "source_file" in src_cols_msg

        conv_rows = src.execute(
            "SELECT conv_id, account, title, is_group, members"
            + (", username" if has_username else ", '' AS username")
            + " FROM conv"
        ).fetchall()
        total_msgs = int(src.execute("SELECT COUNT(*) FROM msg").fetchone()[0])

        cid_map: dict[str, tuple[int, int]] = {}
        acct_cache: dict[str, int] = {}
        use_bulk_fts = total_msgs >= _BULK_FTS_THRESHOLD

        with store.write_conn() as dst:
            if use_bulk_fts:
                dst.execute("PRAGMA synchronous=NORMAL")
            for c in conv_rows:
                acct_key = (c["account"] or "default").strip() or "default"
                if acct_key not in acct_cache:
                    acct_cache[acct_key] = store.ensure_account(dst, acct_key)
                acct_id = acct_cache[acct_key]

                raw_cid = str(c["conv_id"])
                uname = (c["username"] or "").strip()
                if not uname:
                    uname = raw_cid.split("::", 1)[-1] if "::" in raw_cid else raw_cid

                try:
                    members = json.loads(c["members"] or "[]")
                    if not isinstance(members, list):
                        members = []
                except ValueError:
                    members = []

                v2_cid = store.upsert_conversation(
                    dst,
                    acct_id,
                    uname,
                    c["title"] or uname,
                    is_group=bool(c["is_group"]),
                    members=members,
                )
                cid_map[raw_cid] = (v2_cid, acct_id)

            select_sql = (
                "SELECT msg_id, conv_id, seq, ts, sender, is_self, type, content, media"
                + (", media_full" if has_media_full else ", '' AS media_full")
                + (", sender_username" if has_sender_uname else ", '' AS sender_username")
                + (", source_file" if has_source_file else ", '' AS source_file")
                + " FROM msg"
            )
            cur = src.execute(select_sql)
            now = int(time.time())
            processed = 0
            before_total = int(dst.execute("SELECT COUNT(*) FROM messages").fetchone()[0])

            if use_bulk_fts:
                drop_fts_triggers(dst)

            try:
                while True:
                    chunk = cur.fetchmany(_BATCH)
                    if not chunk:
                        break
                    batch = []
                    for r in chunk:
                        mapped = cid_map.get(str(r["conv_id"]))
                        if not mapped:
                            # Create fallback conversation if msg references missing conv row
                            raw_c = str(r["conv_id"])
                            acct_key = (
                                raw_c.split("::", 1)[0] if "::" in raw_c else "default"
                            )
                            if acct_key not in acct_cache:
                                acct_cache[acct_key] = store.ensure_account(dst, acct_key)
                            a_id = acct_cache[acct_key]
                            u_name = raw_c.split("::", 1)[-1] if "::" in raw_c else raw_c
                            v2_c = store.upsert_conversation(dst, a_id, u_name, u_name)
                            mapped = (v2_c, a_id)
                            cid_map[raw_c] = mapped

                        v2_cid, acct_id = mapped
                        batch.append(
                            (
                                str(r["msg_id"]),
                                v2_cid,
                                acct_id,
                                int(r["seq"] or 0),
                                r["ts"],
                                r["sender"] or "",
                                r["sender_username"] or "",
                                int(bool(r["is_self"])),
                                r["type"] or "text",
                                r["content"] or "",
                                r["media"] or "",
                                r["media_full"] or "",
                                r["source_file"] or "v1-migrate",
                                now,
                            )
                        )

                    dst.executemany(
                        "INSERT OR IGNORE INTO messages("
                        "msg_uid, conv_id, account_id, seq, ts, sender, sender_username, "
                        "is_self, type, content, media_path, media_full_path, source, created_at"
                        ") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        batch,
                    )
                    processed += len(chunk)
                    if progress_cb and total_msgs > 0:
                        pct = min(85, int(processed * 80 / total_msgs))
                        progress_cb(pct, f"Migrated {processed}/{total_msgs} messages")
            finally:
                if use_bulk_fts:
                    if progress_cb:
                        progress_cb(88, "Rebuilding FTS5 trigram index")
                    create_fts_triggers(dst)
                    rebuild_fts_filtered(dst)

            after_total = int(dst.execute("SELECT COUNT(*) FROM messages").fetchone()[0])
            inserted = max(0, after_total - before_total)

            if progress_cb:
                progress_cb(94, "Recomputing conversation counters")
            for v2_cid, _ in cid_map.values():
                store.recompute_conversation_stats(dst, v2_cid)

        store.invalidate_caches()
        if progress_cb:
            progress_cb(100, f"Completed: {inserted} new messages")

        return {
            "v1_convs": len(conv_rows),
            "v1_msgs": total_msgs,
            "migrated_convs": len(cid_map),
            "migrated_msgs": inserted,
            "skipped_dups": max(0, total_msgs - inserted),
            "elapsed_sec": round(time.time() - t0, 2),
        }
    finally:
        src.close()
