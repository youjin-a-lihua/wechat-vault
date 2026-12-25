"""Incremental WeChat 4.x live database decryption and synchronization."""

from __future__ import annotations

import datetime as dt
import hashlib
import html
import json
import logging
import re
import sqlite3
import time
from pathlib import Path
from typing import Any, Callable

from ..config import Settings
from ..crypto.sqlcipher import decrypt_db_stream, load_key_material
from ..db.store import VaultStore

try:
    import zstandard as zstd
except ImportError:  # pragma: no cover
    zstd = None

log = logging.getLogger(__name__)

BASE_TYPE = {
    1: "text",
    3: "image",
    34: "voice",
    37: "friend",
    42: "card",
    43: "video",
    47: "emoji",
    48: "location",
    49: "link",
    50: "call",
    10000: "system",
    10002: "revoke",
}

_RE_MSG_TABLE = re.compile(r"^Msg_[0-9a-f]{32}$")


def extract_wxid(account_dir_name: str) -> str:
    """Extract canonical wxid from `<wxid>_<device_suffix>` directory name."""
    m = re.match(r"^(wxid_[0-9A-Za-z]+)_[0-9a-fA-F]{3,10}$", account_dir_name)
    if m:
        return m.group(1)
    if account_dir_name.startswith("wxid_"):
        return account_dir_name
    return re.sub(r"_[0-9a-fA-F]{3,10}$", "", account_dir_name) or account_dir_name


def discover_wechat_accounts(wechat_files: Path) -> list[dict[str, Any]]:
    """Discover all `<wxid>_*/db_storage` account directories."""
    if not wechat_files.is_dir():
        return []
    out: list[dict[str, Any]] = []
    for p in sorted(wechat_files.iterdir()):
        if p.is_dir() and (p / "db_storage").is_dir():
            out.append(
                {
                    "dir": p,
                    "name": p.name,
                    "wxid": extract_wxid(p.name),
                }
            )
    return out


def compute_db_fingerprint(wechat_files: Path) -> str:
    """Compute WAL-aware fingerprint across all message/session/contact DBs."""
    accounts = discover_wechat_accounts(wechat_files)
    parts: list[str] = []
    patterns = (
        "message/message_*.db*",
        "message/media_*.db*",
        "session/session.db*",
        "contact/contact.db*",
        "head_image/*.db*",
    )
    for acct in accounts:
        db_dir = acct["dir"] / "db_storage"
        for pat in patterns:
            for f in sorted(db_dir.glob(pat)):
                try:
                    st = f.stat()
                except OSError:
                    continue
                rel = f.relative_to(db_dir).as_posix()
                parts.append(f"{acct['name']}/{rel}:{st.st_size}:{st.st_mtime_ns}")
    return "|".join(parts)


def decrypt_changed_dbs(
    account_dir: Path,
    plain_out: Path,
    keys: dict[str, dict[str, str]],
    passphrase_hex: str,
    store: VaultStore,
    *,
    force: bool = False,
) -> dict[str, Any]:
    """Incrementally decrypt only modified SQLCipher 4 databases."""
    wxid = extract_wxid(account_dir.name)
    db_dir = account_dir / "db_storage"
    scope = f"decrypt_fp:{wxid}"
    prev_fp: dict[str, list[int]] = {} if force else (store.get_sync_state(scope, {}) or {})
    new_fp: dict[str, list[int]] = dict(prev_fp)

    decrypted = 0
    skipped = 0
    failed = 0
    total = 0
    discovered = 0
    missing_keys = 0
    missing_required: list[str] = []

    for src in sorted(db_dir.rglob("*.db")):
        discovered += 1
        rel = src.relative_to(db_dir).as_posix()
        ent = keys.get(rel)
        if not ent and not passphrase_hex:
            missing_keys += 1
            if rel.startswith(("session/", "contact/", "message/message_")):
                missing_required.append(rel)
            continue
        total += 1
        dst = plain_out / rel
        try:
            st = src.stat()
        except OSError:
            failed += 1
            continue

        wal_path = src.with_name(src.name + "-wal")
        wal_sz, wal_mt = 0, 0
        if wal_path.is_file():
            try:
                wst = wal_path.stat()
                wal_sz, wal_mt = int(wst.st_size), int(wst.st_mtime_ns)
            except OSError:
                pass

        sig = [int(st.st_size), int(st.st_mtime_ns), wal_sz, wal_mt]
        if not force and prev_fp.get(rel) == sig and dst.is_file() and dst.stat().st_size >= 4096:
            skipped += 1
            continue

        enc_key = (ent or {}).get("enc_key", "")
        ok = decrypt_db_stream(
            src,
            dst,
            enc_key_hex=enc_key,
            passphrase_hex=passphrase_hex,
            verify_hmac=True,
        )
        if ok:
            decrypted += 1
            new_fp[rel] = sig
        else:
            failed += 1
            new_fp.pop(rel, None)
            try:
                dst.unlink(missing_ok=True)
            except OSError:
                pass
            if rel.startswith(("session", "contact", "message/message_")):
                log.error(
                    "Failed to decrypt %s; removed stale plaintext copy (key may have rotated)", rel
                )

    store.set_sync_state(scope, new_fp)
    return {
        "discovered": discovered,
        "missing_keys": missing_keys,
        "missing_required": missing_required,
        "total": total,
        "decrypted": decrypted,
        "skipped": skipped,
        "failed": failed,
    }


def _ro(path: Path) -> sqlite3.Connection:
    return sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=30.0)


def _read_contacts(plain_dir: Path) -> dict[str, dict[str, str]]:
    """Map username -> {username, remark, nick, alias}."""
    out: dict[str, dict[str, str]] = {}
    p = plain_dir / "contact" / "contact.db"
    if not p.is_file():
        return out
    conn = _ro(p)
    try:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(contact)")}
        sel = "SELECT username, remark, nick_name" + (", alias" if "alias" in cols else ", ''") + " FROM contact"
        for username, remark, nick, alias in conn.execute(sel):
            if username:
                out[username] = {
                    "username": username,
                    "remark": remark or "",
                    "nick": nick or "",
                    "alias": alias or "",
                }
        if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='stranger'").fetchone():
            scols = {r[1] for r in conn.execute("PRAGMA table_info(stranger)")}
            ssel = "SELECT username, remark, nick_name" + (", alias" if "alias" in scols else ", ''") + " FROM stranger"
            for username, remark, nick, alias in conn.execute(ssel):
                if username and username not in out:
                    out[username] = {
                        "username": username,
                        "remark": remark or "",
                        "nick": nick or "",
                        "alias": alias or "",
                    }
    except sqlite3.Error as exc:
        log.warning("Failed reading contact.db: %s", exc)
    finally:
        conn.close()
    return out


def _read_sessions(plain_dir: Path) -> set[str]:
    out: set[str] = set()
    p = plain_dir / "session" / "session.db"
    if not p.is_file():
        return out
    conn = _ro(p)
    try:
        for (u,) in conn.execute("SELECT username FROM SessionTable"):
            if u:
                out.add(u)
    except sqlite3.Error as exc:
        log.warning("Failed reading session.db: %s", exc)
    finally:
        conn.close()
    return out


def _read_name2id(msg_db: Path) -> dict[int, str]:
    out: dict[int, str] = {}
    try:
        conn = _ro(msg_db)
        try:
            for rowid, uname in conn.execute("SELECT rowid, user_name FROM Name2Id"):
                if uname:
                    out[int(rowid)] = uname
        finally:
            conn.close()
    except sqlite3.Error as exc:
        log.debug("Name2Id unavailable in %s: %s", msg_db.name, exc)
    return out


def _decompress_content(val: Any, zb: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, bytes):
        if zb is not None:
            try:
                return zb.decompress(val).decode("utf-8", "replace")
            except Exception:
                pass
        return val.decode("utf-8", "replace")
    return str(val)


def _strip_sender(text: str, known_users: set[str]) -> tuple[str, str]:
    head, sep, rest = text.partition(":")
    if not sep or not head or len(head) > 64 or "\n" in head:
        return "", text
    if known_users:
        if head not in known_users:
            return "", text
    elif not re.match(r"^[0-9A-Za-z_@.\-]+$", head):
        return "", text
    return head, rest.lstrip("\n").lstrip()


_RE_XML_ATTR = re.compile(r'([a-zA-Z0-9_:-]+)\s*=\s*"([^"]*)"')
_RE_CDATA = re.compile(r"<!\[CDATA\[(.*?)\]\]>", re.DOTALL)
_RE_STRIP_TAGS = re.compile(r"<[^>]+>")


def _strip_cdata(val: str) -> str:
    return _RE_CDATA.sub(r"\1", val or "")


def _xml_field(text: str, tag: str) -> str:
    open_t = f"<{tag}>"
    a = text.find(open_t)
    if a < 0:
        # Handle attributes on opening tag e.g. <title ...>
        m = re.search(rf"<{re.escape(tag)}(?:\s+[^>]*)?>(.*?)</{re.escape(tag)}>", text, re.DOTALL)
        if not m:
            return ""
        return html.unescape(_strip_cdata(m.group(1))).strip()
    a += len(open_t)
    b = text.find(f"</{tag}>", a)
    if b <= a:
        return ""
    return html.unescape(_strip_cdata(text[a:b])).strip()


def _xml_block(text: str, tag: str) -> str:
    m = re.search(rf"<{re.escape(tag)}(?:\s+[^>]*)?>(.*?)</{re.escape(tag)}>", text, re.DOTALL)
    return m.group(1) if m else ""


def _xml_tag_attrs(text: str, tag: str) -> dict[str, str]:
    m = re.search(rf"<{re.escape(tag)}\s+([^>]*?)/?>", text, re.DOTALL)
    if not m:
        return {}
    return {k.lower(): html.unescape(v).strip() for k, v in _RE_XML_ATTR.findall(m.group(1))}


def clean_system_xml(text: str) -> str:
    """Turn WeChat `<sysmsg>` / `<_wc_custom_link_>` / `<revokemsg>` XML into plain readable text."""
    s = (text or "").strip()
    if not s or "<" not in s:
        return s
    rep = _xml_field(s, "replacemsg")
    if rep:
        return rep
    plain = _xml_field(s, "plain")
    if plain and "<" not in plain:
        return plain
    tpl = _xml_field(s, "template")
    body = tpl or s
    # Replace <_wc_custom_link_ ...>Name</_wc_custom_link_> with Name
    body = _strip_cdata(body)
    # Remove xml prolog & non-textual metadata blocks
    body = re.sub(r"<\?xml[^?]*\?>", "", body)
    body = re.sub(r"<(?:sysmsg|revokemsg|session|msgid|newmsgid)[^>]*>", " ", body)
    body = re.sub(r"</(?:sysmsg|revokemsg|session|msgid|newmsgid)>", " ", body)
    body = re.sub(r"\$[A-Za-z0-9_]+\$", "", body)
    cleaned = _RE_STRIP_TAGS.sub("", body)
    cleaned = html.unescape(cleaned)
    return re.sub(r"\s+", " ", cleaned).strip()


def _clean_refer_content(raw_ref: str, ref_type: int) -> str:
    type_map = {3: "[图片]", 34: "[语音]", 43: "[视频]", 47: "[表情]", 48: "[位置]", 50: "[通话]"}
    if ref_type in type_map and (not raw_ref or "<" in raw_ref):
        return type_map[ref_type]
    s = (raw_ref or "").strip()
    if not s:
        return type_map.get(ref_type, "[消息]")
    if "<" in s:
        t = _xml_field(s, "title")
        if t:
            return t
        if ref_type == 48:
            attrs = _xml_tag_attrs(s, "location")
            return f"[位置] {attrs.get('poiname') or attrs.get('label') or ''}".strip()
        stripped = clean_system_xml(s)
        return stripped or type_map.get(ref_type, "[消息]")
    return s


def parse_wechat_message(base_id: int, sub_type: int, body: str) -> tuple[str, str, dict[str, Any]]:
    """Parse WeChat 4.x `local_type` (base + hi32 subtype) and XML body into `(type, content, extra)`."""
    base = BASE_TYPE.get(base_id, "other")
    if base == "image":
        return "image", "[图片]", {}
    if base == "voice":
        return "voice", "[语音]", {}
    if base == "video":
        return "video", "[视频]", {}
    if base == "emoji":
        return "emoji", "[表情]", {}
    if base == "call":
        return "call", "[通话]", {}
    if base == "revoke":
        txt = clean_system_xml(body)
        return "system", txt or "[消息已撤回]", {}
    if base == "system":
        return "system", clean_system_xml(body), {}
    if base == "location":
        attrs = _xml_tag_attrs(body, "location")
        poi = attrs.get("poiname", "")
        lbl = attrs.get("label", "")
        if poi and poi.startswith("["):
            poi = ""
        disp = poi or lbl
        content = f"[位置] {disp}" if disp else "[位置]"
        extra = {k: v for k, v in attrs.items() if k in ("poiname", "label", "x", "y") and v}
        return "location", content, extra
    if base == "card":
        attrs = _xml_tag_attrs(body, "msg")
        nick = attrs.get("nickname", "") or attrs.get("alias", "") or attrs.get("username", "")
        extra = {k: v for k, v in attrs.items() if k in ("nickname", "alias", "username") and v}
        return "card", f"[名片] {nick}" if nick else "[名片]", extra

    if base_id == 49 or (base == "link" and "<appmsg" in body):
        eff_sub = sub_type
        if not eff_sub:
            app_t = _xml_field(body, "type")
            if app_t.isdigit():
                eff_sub = int(app_t)

        title = _xml_field(body, "title")
        des = _xml_field(body, "des")
        url = _xml_field(body, "url")
        src_name = _xml_field(body, "sourcedisplayname")

        if eff_sub == 57:
            ref_xml = _xml_block(body, "refermsg")
            q_sender = _xml_field(ref_xml, "displayname") or _xml_field(ref_xml, "fromusr")
            q_type_s = _xml_field(ref_xml, "type")
            q_type = int(q_type_s) if q_type_s.isdigit() else 1
            q_content = _clean_refer_content(_xml_field(ref_xml, "content"), q_type)
            extra = {
                "quote_sender": q_sender,
                "quote_content": q_content[:400],
                "quote_type": q_type,
            }
            return "quote", title or clean_system_xml(body), extra

        if eff_sub == 6:
            att = _xml_block(body, "appattach")
            tot = _xml_field(att or body, "totallen")
            ext = _xml_field(att or body, "fileext")
            extra: dict[str, Any] = {}
            if title:
                extra["filename"] = title
            if tot.isdigit():
                extra["size"] = int(tot)
            if ext:
                extra["ext"] = ext.lower()
            return "file", f"[文件] {title}" if title else "[文件]", extra

        if eff_sub == 19:
            extra = {k: v for k, v in (("title", title), ("des", des[:300])) if v}
            return "chat_history", f"[聊天记录] {title}" if title else "[聊天记录]", extra

        if eff_sub in (33, 36):
            extra = {k: v for k, v in (("title", title), ("des", des[:200]), ("source", src_name), ("url", url)) if v}
            return "miniprogram", f"[小程序] {title}" if title else "[小程序]", extra

        if eff_sub in (51, 53):
            feed = _xml_block(body, "finderFeed") or _xml_block(body, "finderLive") or body
            fdesc = _xml_field(feed, "desc") or title
            author = _xml_field(feed, "nickname") or _xml_field(feed, "username") or src_name
            extra = {k: v for k, v in (("title", fdesc), ("author", author)) if v}
            return "channels", f"[视频号] {fdesc}" if fdesc else "[视频号]", extra

        if eff_sub == 2000:
            wcp = _xml_block(body, "wcpayinfo") or body
            amt = _xml_field(wcp, "feedesc")
            pay_des = amt or des or title
            extra = {k: v for k, v in (("title", title or "微信转账"), ("amount", amt), ("des", des)) if v}
            return "transfer", f"[转账] {pay_des}" if pay_des else "[转账]", extra

        if eff_sub == 2001:
            wcp = _xml_block(body, "wcpayinfo") or body
            stitle = _xml_field(wcp, "sendertitle") or _xml_field(wcp, "receivertitle") or title
            extra = {k: v for k, v in (("title", stitle or "微信红包"),) if v}
            return "redpacket", f"[红包] {stitle}" if stitle else "[红包]", extra

        extra = {k: v for k, v in (("title", title), ("des", des[:240]), ("url", url), ("source", src_name)) if v}
        return "link", f"[链接] {title}" if title else "[链接]", extra

    if "<sysmsg" in body or "<revokemsg" in body:
        return "system", clean_system_xml(body), {}
    if body.startswith("<?xml") and "<msg" in body:
        cleaned = _xml_field(body, "title") or clean_system_xml(body)
        return base, cleaned, {}
    return base, body, {}


def check_plain_schema(plain_dir: Path) -> tuple[bool, str]:
    msg_dir = plain_dir / "message"
    dbs = sorted(msg_dir.glob("message_[0-9]*.db")) if msg_dir.is_dir() else []
    if not dbs:
        return False, f"No message_*.db under {msg_dir}"
    required_cols = {"local_id", "local_type", "create_time", "real_sender_id", "message_content"}
    total_tabs = 0
    for db_path in dbs:
        conn = _ro(db_path)
        try:
            tabs = [
                r[0]
                for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'Msg\\_%' ESCAPE '\\'"
                )
                if _RE_MSG_TABLE.match(r[0])
            ]
            if not tabs:
                continue
            total_tabs += len(tabs)
            for tab in tabs:
                cols = {r[1] for r in conn.execute(f'PRAGMA table_info("{tab}")')}
                missing = sorted(required_cols - cols)
                if missing:
                    return False, f"{db_path.name}.{tab} missing columns: {', '.join(missing)}"
        finally:
            conn.close()
    if total_tabs == 0:
        return False, f"No Msg_* table found across {len(dbs)} message DB(s)"
    return True, ""


def sync_account(
    account_dir: Path,
    plain_dir: Path,
    store: VaultStore,
    *,
    tz_offset: float = 8.0,
    progress_cb: Callable[[int, str], None] | None = None,
) -> dict[str, Any]:
    """Incrementally sync messages from decrypted WeChat DBs into v2 VaultStore."""
    wxid = extract_wxid(account_dir.name)
    ok_schema, why = check_plain_schema(plain_dir)
    if not ok_schema:
        return {"wxid": wxid, "error": why, "inserted": 0, "tables": 0}

    contacts = _read_contacts(plain_dir)
    sessions = _read_sessions(plain_dir)
    all_known_users = sessions | set(contacts.keys())
    if not all_known_users:
        return {"wxid": wxid, "error": "session.db and contact.db empty", "inserted": 0, "tables": 0}

    md5_to_user = {
        hashlib.md5(u.encode("utf-8")).hexdigest(): u for u in all_known_users
    }
    zb = zstd.ZstdDecompressor() if zstd else None

    msg_dir = plain_dir / "message"
    msg_dbs = sorted(msg_dir.glob("message_[0-9]*.db"))
    watermark_scope = f"msg_watermark:{wxid}"
    watermarks: dict[str, list[int]] = store.get_sync_state(watermark_scope, {}) or {}
    new_watermarks = dict(watermarks)

    inserted = 0
    updated = 0
    tables_synced = 0
    now = int(time.time())
    touched_convs: set[int] = set()

    with store.write_conn() as dst:
        self_info = contacts.get(wxid, {})
        self_alias = self_info.get("remark") or self_info.get("nick") or self_info.get("alias") or wxid
        account_id = store.adopt_or_ensure_account(
            dst, wxid, all_known_users, alias=self_alias
        )

        for idx_db, db_file in enumerate(msg_dbs):
            src = _ro(db_file)
            try:
                n2i = _read_name2id(db_file)
                known_in_db = set(n2i.values())
                tabs = [
                    r[0]
                    for r in src.execute(
                        "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'Msg\\_%' ESCAPE '\\'"
                    )
                    if _RE_MSG_TABLE.match(r[0])
                ]
                for t in tabs:
                    h = t[4:]
                    username = md5_to_user.get(h)
                    if not username:
                        continue
                    tables_synced += 1

                    cinfo = contacts.get(username, {})
                    title = cinfo.get("remark") or cinfo.get("nick") or username
                    is_group = username.endswith("@chatroom")
                    conv_id = store.upsert_conversation(
                        dst, account_id, username, title, is_group=is_group
                    )

                    agg_src = src.execute(
                        f'SELECT COUNT(*), COALESCE(MAX(local_id), 0) FROM "{t}"'
                    ).fetchone()
                    src_cnt = int(agg_src[0] or 0)
                    src_max_id = int(agg_src[1] or 0)
                    wm_key = f"{db_file.name}:{t}"
                    prev_wm = watermarks.get(wm_key)

                    if prev_wm == [src_cnt, src_max_id]:
                        continue

                    last_lid = prev_wm[1] if (isinstance(prev_wm, list) and len(prev_wm) == 2 and src_cnt >= prev_wm[0]) else 0

                    existing = {
                        r[0]: (r[1], r[2], r[3], r[4])
                        for r in dst.execute(
                            "SELECT msg_uid, id, sender, sender_username, is_self "
                            "FROM messages WHERE conv_id=?",
                            (conv_id,),
                        )
                    }

                    rows = src.execute(
                        "SELECT local_id, local_type, create_time, real_sender_id, message_content "
                        f'FROM "{t}" WHERE local_id > ? ORDER BY local_id ASC',
                        (last_lid,),
                    )

                    to_insert = []
                    to_update = []
                    for local_id, ltype, ctime, sender_id, content in rows:
                        try:
                            if not ctime:
                                continue
                            base_id = int(ltype) & 0xFFFFFFFF
                            sub_type = int(ltype) >> 32
                            text = _decompress_content(content, zb)
                            prefix, body = _strip_sender(text, known_in_db)
                            sender_user = n2i.get(int(sender_id or 0), "")
                            is_self = 1 if sender_user == wxid else 0
                            who = contacts.get(sender_user, {})
                            sender_name = (
                                who.get("remark")
                                or who.get("nick")
                                or who.get("alias")
                                or sender_user
                                or prefix
                                or str(sender_id)
                            )
                            msg_type, content_out, extra = parse_wechat_message(
                                base_id, sub_type, body
                            )
                            extra_s = (
                                json.dumps(extra, ensure_ascii=False)
                                if extra
                                else ""
                            )
                            uid_raw = f"{wxid}::{username}|{local_id}|{ctime}"
                            msg_uid = "db-" + hashlib.sha1(uid_raw.encode("utf-8")).hexdigest()[:12]

                            if msg_uid in existing:
                                cur_id, cur_snd, cur_su, cur_self = existing[msg_uid]
                                if (
                                    cur_snd != sender_name
                                    or cur_su != sender_user
                                    or int(cur_self) != is_self
                                ):
                                    to_update.append((sender_name, sender_user, is_self, cur_id))
                            else:
                                to_insert.append(
                                    (
                                        msg_uid,
                                        conv_id,
                                        account_id,
                                        int(local_id),
                                        int(ctime),
                                        sender_name,
                                        sender_user,
                                        is_self,
                                        msg_type,
                                        content_out,
                                        "",
                                        "",
                                        extra_s,
                                        db_file.name,
                                        now,
                                    )
                                )
                        except Exception as exc:
                            log.debug("Skipped malformed row in %s/%s#%s: %s", db_file.name, t, local_id, exc)

                    if to_insert:
                        before_conv = dst.execute(
                            "SELECT COUNT(*) FROM messages WHERE conv_id=?",
                            (conv_id,),
                        ).fetchone()[0]
                        dst.executemany(
                            "INSERT OR IGNORE INTO messages("
                            "msg_uid, conv_id, account_id, seq, ts, sender, sender_username, "
                            "is_self, type, content, media_path, media_full_path, extra_json, source, created_at"
                            ") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                            to_insert,
                        )
                        after_conv = dst.execute(
                            "SELECT COUNT(*) FROM messages WHERE conv_id=?",
                            (conv_id,),
                        ).fetchone()[0]
                        inserted += after_conv - before_conv
                        touched_convs.add(conv_id)
                    if to_update:
                        dst.executemany(
                            "UPDATE messages SET sender=?, sender_username=?, is_self=? WHERE id=?",
                            to_update,
                        )
                        updated += len(to_update)
                        touched_convs.add(conv_id)

                    new_watermarks[wm_key] = [src_cnt, src_max_id]
            finally:
                src.close()

            if progress_cb and msg_dbs:
                progress_cb(
                    min(90, int((idx_db + 1) * 80 / len(msg_dbs))),
                    f"Synced {wxid}: {db_file.name}",
                )

        for cid in touched_convs:
            store.recompute_conversation_stats(dst, cid)

    store.set_sync_state(watermark_scope, new_watermarks)
    store.invalidate_caches()
    return {
        "wxid": wxid,
        "tables": tables_synced,
        "inserted": inserted,
        "updated": updated,
    }


def resolve_plain_dir(settings: Settings, account_dir: Path) -> Path:
    """Resolve per-account plain DB directory (supports legacy single-account fallback)."""
    wxid = extract_wxid(account_dir.name)
    per_acct = settings.plain_dbs_dir / wxid
    if per_acct.is_dir():
        return per_acct
    # Legacy layout if plain_dbs_dir/message directly exists and only 1 account
    if (settings.plain_dbs_dir / "message").is_dir():
        accounts = discover_wechat_accounts(settings.wechat_files_dir)
        if len(accounts) <= 1:
            return settings.plain_dbs_dir
    return per_acct


def sync_all_accounts(
    settings: Settings,
    store: VaultStore,
    *,
    force_decrypt: bool = False,
    progress_cb: Callable[[int, str], None] | None = None,
) -> dict[str, Any]:
    """Decrypt changed DBs and sync messages for all discovered WeChat accounts."""
    accounts = discover_wechat_accounts(settings.wechat_files_dir)
    if not accounts:
        return {"accounts": [], "inserted": 0, "skipped": "no wechat accounts found"}

    results: list[dict[str, Any]] = []
    errors: list[str] = []
    total_inserted = 0

    for acct in accounts:
        wxid = acct["wxid"]
        try:
            keys, passphrase_hex, key_err = load_key_material(settings.keys_dir, wxid=wxid)
            if key_err:
                errors.append(f"{wxid}: {key_err}")
                results.append({"wxid": wxid, "error": key_err})
                continue
            plain_dir = resolve_plain_dir(settings, acct["dir"])
            dec_res = decrypt_changed_dbs(
                acct["dir"],
                plain_dir,
                keys,
                passphrase_hex,
                store,
                force=force_decrypt,
            )
            if dec_res["failed"] > 0 and dec_res["decrypted"] == 0 and dec_res["skipped"] == 0:
                msg = f"All {dec_res['failed']} database decryptions failed"
                errors.append(f"{wxid}: {msg}")
                results.append({"wxid": wxid, "decrypt": dec_res, "error": msg})
                continue
            if dec_res["failed"] > 0:
                errors.append(f"{wxid}: {dec_res['failed']} DB decryption(s) failed")
            if dec_res.get("missing_required"):
                errors.append(
                    f"{wxid}: missing key for {', '.join(dec_res['missing_required'][:4])}"
                )
            sync_res = sync_account(
                acct["dir"],
                plain_dir,
                store,
                tz_offset=settings.tz_offset,
                progress_cb=progress_cb,
            )
            if sync_res.get("error"):
                errors.append(f"{wxid}: {sync_res['error']}")
            total_inserted += int(sync_res.get("inserted", 0))
            results.append({"wxid": wxid, "decrypt": dec_res, "sync": sync_res})
        except Exception as exc:
            log.exception("sync_all_accounts error for %s", wxid)
            errors.append(f"{wxid}: {exc}")
            results.append({"wxid": wxid, "error": str(exc)})

    summary: dict[str, Any] = {
        "accounts": results,
        "inserted": total_inserted,
        "synced_at": int(time.time()),
    }
    if errors:
        summary["error"] = "; ".join(errors)
    store.set_sync_state("last_sync_summary", summary)
    return summary
