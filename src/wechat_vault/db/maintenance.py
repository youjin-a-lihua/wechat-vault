"""Account merging, message deduplication, XML cleanup, and WeChat DB backfill tools."""

from __future__ import annotations

import hashlib
import json
import logging
import re
import sqlite3
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

from ..pipeline.sync import (
    _decompress_content,
    _read_contacts,
    _read_name2id,
    _read_sessions,
    _strip_sender,
    clean_system_xml,
    parse_wechat_message,
)
from .schema import create_fts_triggers, drop_fts_triggers, rebuild_fts_filtered
from .store import VaultStore

try:
    import zstandard as zstd
except ImportError:  # pragma: no cover
    zstd = None

log = logging.getLogger(__name__)

_RE_MSG_TABLE = re.compile(r"^Msg_[0-9a-f]{32}$")
_TXT_BUCKETS = {
    "text",
    "quote",
    "link",
    "miniprogram",
    "channels",
    "chat_history",
    "transfer",
    "redpacket",
    "file",
}
_MEDIA_BUCKETS = {
    "image": "img",
    "voice": "voi",
    "video": "vid",
    "emoji": "emo",
}
_STRIP_PREFIXES = (
    "[引用消息] ",
    "[链接] ",
    "[文件] ",
    "[聊天记录] ",
    "[小程序] ",
    "[视频号] ",
    "[转账] ",
    "[红包] ",
)


def _norm_dedup_sig(row: sqlite3.Row, is_group: bool = False) -> tuple[Any, ...] | None:
    ts = int(row["ts"] or 0)
    tp = (row["type"] or "text").strip().lower()
    is_self = int(bool(row["is_self"]))
    content = (row["content"] or "").strip()
    snd_key = (
        ((row["sender_username"] or "").strip().lower() or (row["sender"] or "").strip().lower())
        if (is_group and not is_self)
        else ""
    )

    if tp in _MEDIA_BUCKETS:
        mkey = (row["media_full_path"] or row["media_path"] or "").strip()
        if not mkey:
            return None
        return (ts, _MEDIA_BUCKETS[tp], is_self, snd_key, mkey)

    if tp in _TXT_BUCKETS:
        s = content
        for p in _STRIP_PREFIXES:
            if s.startswith(p):
                s = s[len(p) :]
                break
        s = re.sub(r"\s+", " ", s).strip()
        digest = hashlib.sha256(s.encode("utf-8")).hexdigest()
        return (ts, "txt", is_self, snd_key, digest)

    s = re.sub(r"\s+", " ", content).strip()
    digest = hashlib.sha256(s.encode("utf-8")).hexdigest()
    return (ts, tp, is_self, snd_key, digest)


def _is_db_source(source: str) -> bool:
    s = (source or "").strip()
    return s.startswith("message_") and s.endswith(".db")


def _better_sender(a: str, b: str) -> str:
    sa, sb = (a or "").strip(), (b or "").strip()
    if not sa or sa.startswith("wxid_"):
        return sb if (sb and not sb.startswith("wxid_")) else (sb or sa)
    return sa


def _pick_pair_winner(leg: sqlite3.Row, db_row: sqlite3.Row) -> tuple[int, int, tuple[Any, ...]]:
    """Return `(keep_id, drop_id, merged_update_params)` choosing richest metadata."""
    leg_type = (leg["type"] or "text").strip().lower()
    db_type = (db_row["type"] or "text").strip().lower()
    leg_extra = (leg["extra_json"] or "").strip()
    db_extra = (db_row["extra_json"] or "").strip()

    # Prefer DB row unless legacy has non-generic type/extra that DB lacks
    prefer_db = True
    if not db_extra and leg_extra:
        prefer_db = False
    elif db_type in ("link", "other") and leg_type in ("file", "quote", "chat_history", "miniprogram"):
        prefer_db = False

    win = db_row if prefer_db else leg
    lose = leg if prefer_db else db_row

    media_path = (win["media_path"] or "") or (lose["media_path"] or "")
    media_full = (win["media_full_path"] or "") or (lose["media_full_path"] or "")
    extra_json = (win["extra_json"] or "") or (lose["extra_json"] or "")
    sender = _better_sender(win["sender"], lose["sender"])
    sender_uname = (win["sender_username"] or "") or (lose["sender_username"] or "")
    w_type = win["type"] or lose["type"] or "text"
    w_content = (win["content"] or "") or (lose["content"] or "")

    return (
        int(win["id"]),
        int(lose["id"]),
        (w_type, w_content, media_path, media_full, extra_json, sender, sender_uname, int(win["id"])),
    )


def merge_accounts(
    store: VaultStore,
    *,
    source_account_id: int | None = None,
    target_account_id: int | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Merge duplicate legacy unlinked account (`wxid=''`) into real `wxid` account and deduplicate messages."""
    t0 = time.time()
    with store.write_conn() as conn:
        accts = [
            dict(r)
            for r in conn.execute(
                "SELECT a.*, (SELECT COUNT(*) FROM conversations c WHERE c.account_id=a.id) AS conv_cnt, "
                "(SELECT COUNT(*) FROM messages m WHERE m.account_id=a.id) AS msg_cnt "
                "FROM accounts a ORDER BY msg_cnt DESC, a.id ASC"
            ).fetchall()
        ]
        if len(accts) < 2 and (source_account_id is None or target_account_id is None):
            return {"merged": False, "reason": "Fewer than 2 accounts", "accounts": len(accts)}

        src_id = source_account_id
        dst_id = target_account_id
        if dst_id is None:
            with_wxid = [a for a in accts if (a.get("wxid") or "").strip()]
            dst = with_wxid[0] if with_wxid else accts[0]
            dst_id = int(dst["id"])
        if src_id is None:
            no_wxid = [a for a in accts if int(a["id"]) != dst_id and not (a.get("wxid") or "").strip()]
            if not no_wxid:
                return {"merged": False, "reason": "No unlinked legacy account to merge"}
            src_id = int(no_wxid[0]["id"])
        if src_id == dst_id:
            return {"merged": False, "reason": "source_account_id == target_account_id"}

        conn.execute("PRAGMA synchronous=NORMAL")
        if not dry_run:
            drop_fts_triggers(conn)

        convs_reassigned = 0
        convs_merged = 0
        msgs_moved = 0
        dups_deleted = 0
        rebuilt_fts = False

        try:
            dst_convs = conn.execute(
                "SELECT id, username, title, is_group, members_json FROM conversations WHERE account_id=?",
                (dst_id,),
            ).fetchall()
            by_uname = {r["username"]: dict(r) for r in dst_convs if r["username"]}
            by_title = {}
            for r in dst_convs:
                if r["title"] and r["title"] not in by_title:
                    by_title[r["title"]] = dict(r)

            src_convs = conn.execute(
                "SELECT id, username, title, is_group, members_json FROM conversations WHERE account_id=?",
                (src_id,),
            ).fetchall()

            merged_cids: set[int] = set()
            touched_cids: set[int] = set()

            for sc in src_convs:
                sc_id = int(sc["id"])
                sc_u = (sc["username"] or "").strip()
                sc_t = (sc["title"] or "").strip()

                match = by_uname.get(sc_u)
                if not match and sc_t and (not sc_u.startswith("wxid_") and "@" not in sc_u):
                    match = by_title.get(sc_t)

                if not match:
                    conn.execute(
                        "UPDATE conversations SET account_id=? WHERE id=?",
                        (dst_id, sc_id),
                    )
                    cur_m = conn.execute(
                        "UPDATE messages SET account_id=? WHERE conv_id=?",
                        (dst_id, sc_id),
                    )
                    msgs_moved += int(cur_m.rowcount or 0)
                    convs_reassigned += 1
                    touched_cids.add(sc_id)
                else:
                    dc_id = int(match["id"])
                    cur_m = conn.execute(
                        "UPDATE messages SET conv_id=?, account_id=? WHERE conv_id=?",
                        (dc_id, dst_id, sc_id),
                    )
                    msgs_moved += int(cur_m.rowcount or 0)
                    # Preserve richer title/members if target lacked them
                    new_title = match["title"]
                    if (not new_title or new_title == match["username"]) and sc_t:
                        new_title = sc_t
                    new_members = match["members_json"]
                    if (not new_members or new_members == "[]") and (sc["members_json"] and sc["members_json"] != "[]"):
                        new_members = sc["members_json"]
                    conn.execute(
                        "UPDATE conversations SET title=?, is_group=MAX(is_group, ?), members_json=? WHERE id=?",
                        (new_title, int(bool(sc["is_group"])), new_members, dc_id),
                    )
                    conn.execute("DELETE FROM conversations WHERE id=?", (sc_id,))
                    convs_merged += 1
                    merged_cids.add(dc_id)
                    touched_cids.add(dc_id)

            # Pair & deduplicate legacy vs DB messages in merged conversations
            for cid in sorted(merged_cids):
                rows = conn.execute(
                    "SELECT id, ts, type, is_self, content, sender, sender_username, "
                    "media_path, media_full_path, extra_json, source "
                    "FROM messages WHERE conv_id=? ORDER BY id ASC",
                    (cid,),
                ).fetchall()

                is_grp_conv = bool(
                    conn.execute("SELECT is_group FROM conversations WHERE id=?", (cid,)).fetchone()[0]
                )
                legacy_buckets: dict[tuple[Any, ...], list[sqlite3.Row]] = defaultdict(list)
                db_buckets: dict[tuple[Any, ...], list[sqlite3.Row]] = defaultdict(list)
                for r in rows:
                    sig = _norm_dedup_sig(r, is_group=is_grp_conv)
                    if sig is None:
                        continue
                    if _is_db_source(r["source"]):
                        db_buckets[sig].append(r)
                    else:
                        legacy_buckets[sig].append(r)

                updates: list[tuple[Any, ...]] = []
                deletes: list[int] = []

                for sig, l_list in legacy_buckets.items():
                    d_list = db_buckets.get(sig)
                    if not d_list:
                        continue
                    pairs = min(len(l_list), len(d_list))
                    for i in range(pairs):
                        _keep_id, drop_id, upd_params = _pick_pair_winner(l_list[i], d_list[i])
                        updates.append(upd_params)
                        deletes.append(drop_id)

                if updates:
                    conn.executemany(
                        "UPDATE messages SET type=?, content=?, media_path=?, media_full_path=?, "
                        "extra_json=?, sender=?, sender_username=? WHERE id=?",
                        updates,
                    )
                for i in range(0, len(deletes), 900):
                    batch = deletes[i : i + 900]
                    placeholders = ",".join("?" * len(batch))
                    conn.execute(f"DELETE FROM messages WHERE id IN ({placeholders})", batch)
                    dups_deleted += len(batch)

            # Remove source account if empty
            rem = int(
                conn.execute("SELECT COUNT(*) FROM conversations WHERE account_id=?", (src_id,)).fetchone()[0]
            )
            if rem == 0:
                conn.execute("DELETE FROM accounts WHERE id=?", (src_id,))

            for cid in touched_cids:
                VaultStore.recompute_conversation_stats(conn, cid)
            if dry_run:
                conn.rollback()
        finally:
            if not dry_run:
                create_fts_triggers(conn)
                rebuild_fts_filtered(conn)
                rebuilt_fts = True

    if not dry_run:
        store.invalidate_caches()
    return {
        "merged": not dry_run,
        "dry_run": dry_run,
        "source_account_id": src_id,
        "target_account_id": dst_id,
        "convs_reassigned": convs_reassigned,
        "convs_merged": convs_merged,
        "msgs_moved": msgs_moved,
        "dups_deleted": dups_deleted,
        "rebuilt_fts": rebuilt_fts,
        "elapsed_sec": round(time.time() - t0, 2),
    }


def repair_messages(
    store: VaultStore,
    plain_root: Path | None = None,
) -> dict[str, Any]:
    """Repair raw XML in existing rows and backfill quote/file/link/sender metadata from decrypted DBs."""
    t0 = time.time()
    xml_cleaned = 0
    legacy_quotes = 0
    db_backfilled = 0

    with store.write_conn() as conn:
        conn.execute("PRAGMA synchronous=NORMAL")
        drop_fts_triggers(conn)

        try:
            # 1. Clean raw XML in location / card / system / other / image / text rows
            dirty_rows = conn.execute(
                "SELECT id, type, content FROM messages "
                "WHERE (type IN ('location', 'card', 'system', 'other') AND content LIKE '%<%') "
                "OR (type = 'text' AND (content LIKE '<msg>%' OR content LIKE '<?xml%' OR content LIKE '<sysmsg%' OR content LIKE '[引用消息] %'))"
            ).fetchall()

            upd_clean: list[tuple[str, str, str, int]] = []
            for r in dirty_rows:
                mid = int(r["id"])
                tp = (r["type"] or "text").strip().lower()
                c = r["content"] or ""
                if tp == "text" and c.startswith("[引用消息] "):
                    reply_body = c[len("[引用消息] ") :].strip()
                    extra_s = json.dumps({"quote_sender": "", "quote_content": "引用消息"}, ensure_ascii=False)
                    upd_clean.append(("quote", reply_body, extra_s, mid))
                    legacy_quotes += 1
                    continue

                if tp == "other" and "<" in c:
                    if "<appmsg" in c.lower():
                        new_tp, new_c, extra = parse_wechat_message(49, 0, c)
                    else:
                        cleaned = clean_system_xml(c)
                        new_tp, new_c, extra = (tp, cleaned, {}) if cleaned else (tp, c, {})
                else:
                    base_map = {"location": 48, "card": 42, "system": 10000, "link": 49}
                    new_tp, new_c, extra = parse_wechat_message(base_map.get(tp, 1), 0, c)
                extra_s = json.dumps(extra, ensure_ascii=False) if extra else ""
                if new_c != c or new_tp != tp or extra_s:
                    upd_clean.append((new_tp, new_c, extra_s, mid))
                    xml_cleaned += 1

            for i in range(0, len(upd_clean), 5000):
                conn.executemany(
                    "UPDATE messages SET type=?, content=?, extra_json=CASE WHEN ?<>'' THEN ? ELSE extra_json END WHERE id=?",
                    [(t, c, ex, ex, mid) for t, c, ex, mid in upd_clean[i : i + 5000]],
                )

            # 2. Backfill from decrypted WeChat DBs if plain_root exists
            if plain_root and Path(plain_root).is_dir():
                zb = zstd.ZstdDecompressor() if zstd else None
                pr = Path(plain_root)
                acct_dirs: list[Path] = []
                if (pr / "message").is_dir():
                    acct_dirs.append(pr)
                for sub in sorted(pr.iterdir()):
                    if sub.is_dir() and (sub / "message").is_dir():
                        acct_dirs.append(sub)
                for acct_plain in acct_dirs:
                    msg_dir = acct_plain / "message"
                    wxid = acct_plain.name
                    contacts = _read_contacts(acct_plain)
                    sessions = _read_sessions(acct_plain)
                    all_known = sessions | set(contacts.keys())
                    md5_to_user = {hashlib.md5(u.encode("utf-8")).hexdigest(): u for u in all_known}

                    # Build uid -> parsed tuple map from message_*.db for XML / type=49 / missing sender
                    for db_file in sorted(msg_dir.glob("message_[0-9]*.db")):
                        src = sqlite3.connect(f"{db_file.resolve().as_uri()}?mode=ro", uri=True, timeout=30.0)
                        try:
                            n2i = _read_name2id(db_file)
                            known_in_db = set(n2i.values())
                            tabs = [
                                row[0]
                                for row in src.execute(
                                    "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'Msg\\_%' ESCAPE '\\'"
                                )
                                if _RE_MSG_TABLE.match(row[0])
                            ]
                            upd_batch: list[tuple[str, str, str, str, str, str]] = []
                            for t in tabs:
                                uname = md5_to_user.get(t[4:])
                                if not uname:
                                    continue
                                qrows = src.execute(
                                    f'SELECT local_id, local_type, create_time, real_sender_id, message_content '
                                    f'FROM "{t}" WHERE (local_type & 4294967295) IN (42, 48, 49, 10000, 10002)'
                                )
                                for lid, ltype, ctime, sid, content in qrows:
                                    if not ctime:
                                        continue
                                    base_id = int(ltype) & 0xFFFFFFFF
                                    sub_type = int(ltype) >> 32
                                    raw_txt = _decompress_content(content, zb)
                                    prefix, body = _strip_sender(raw_txt, known_in_db)
                                    sender_user = n2i.get(int(sid or 0), "")
                                    who = contacts.get(sender_user, {})
                                    sender_name = (
                                        who.get("remark")
                                        or who.get("nick")
                                        or who.get("alias")
                                        or sender_user
                                        or prefix
                                        or ""
                                    )
                                    new_tp, new_c, extra = parse_wechat_message(base_id, sub_type, body)
                                    extra_s = json.dumps(extra, ensure_ascii=False) if extra else ""
                                    uid_raw = f"{wxid}::{uname}|{lid}|{ctime}"
                                    msg_uid = "db-" + hashlib.sha1(uid_raw.encode("utf-8")).hexdigest()[:12]
                                    upd_batch.append((new_tp, new_c, extra_s, sender_name, sender_user, msg_uid))
                                    if len(upd_batch) >= 5000:
                                        cur = conn.executemany(
                                            "UPDATE messages SET type=?, content=?, extra_json=?, "
                                            "sender=CASE WHEN ?<>'' THEN ? ELSE sender END, "
                                            "sender_username=CASE WHEN ?<>'' THEN ? ELSE sender_username END "
                                            "WHERE msg_uid=?",
                                            [(tp, c, ex, sn, sn, su, su, uid) for tp, c, ex, sn, su, uid in upd_batch],
                                        )
                                        db_backfilled += int(cur.rowcount or 0)
                                        upd_batch.clear()
                            if upd_batch:
                                cur = conn.executemany(
                                    "UPDATE messages SET type=?, content=?, extra_json=?, "
                                    "sender=CASE WHEN ?<>'' THEN ? ELSE sender END, "
                                    "sender_username=CASE WHEN ?<>'' THEN ? ELSE sender_username END "
                                    "WHERE msg_uid=?",
                                    [(tp, c, ex, sn, sn, su, su, uid) for tp, c, ex, sn, su, uid in upd_batch],
                                )
                                db_backfilled += int(cur.rowcount or 0)
                        finally:
                            src.close()

            # Recompute touched stats quickly
            for (cid,) in conn.execute("SELECT id FROM conversations").fetchall():
                VaultStore.recompute_conversation_stats(conn, int(cid))
        finally:
            create_fts_triggers(conn)
            rebuild_fts_filtered(conn)

    store.invalidate_caches()
    return {
        "xml_cleaned": xml_cleaned,
        "legacy_quotes": legacy_quotes,
        "db_backfilled": db_backfilled,
        "elapsed_sec": round(time.time() - t0, 2),
    }
