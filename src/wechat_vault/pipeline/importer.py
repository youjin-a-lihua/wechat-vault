"""Thread-safe external chat export parser & inbox importer (CSV/JSON/HTML/TXT)."""

from __future__ import annotations

import csv
import datetime as dt
import hashlib
import html as html_lib
import json
import logging
import os
import re
import time
from pathlib import Path
from typing import Any, Iterable

from ..crypto.dat_v2 import decode_legacy_xor_or_plain, is_metadata_dat
from ..db.store import VaultStore
from ..io_utils import atomic_write_bytes

log = logging.getLogger(__name__)

SUPPORTED_EXT = {".csv", ".json", ".html", ".htm", ".txt"}
MEDIA_EXT = {".dat", ".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".mp4", ".amr", ".silk", ".mp3", ".wav"}

TYPE_MAP = {
    "1": "text", "text": "text", "文字": "text", "文本": "text", "txt": "text",
    "3": "image", "image": "image", "img": "image", "图片": "image", "图片消息": "image",
    "34": "voice", "voice": "voice", "audio": "voice", "语音": "voice", "语音消息": "voice",
    "43": "video", "video": "video", "视频": "video", "视频消息": "video",
    "49": "file", "file": "file", "文件": "file", "文件消息": "file",
    "49_link": "link", "link": "link", "链接": "link", "分享": "link",
    "48": "location", "location": "location", "位置": "location",
    "42": "card", "card": "card", "名片": "card",
    "10000": "system", "system": "system", "系统消息": "system", "sys": "system",
    "transfer": "transfer", "转账": "transfer",
    "redpacket": "redpacket", "红包": "redpacket",
    "47": "emoji", "emoji": "emoji", "表情": "emoji", "动画表情": "emoji",
    "other": "other", "其他": "other",
}

TIME_FORMATS = (
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d %H:%M",
    "%Y/%m/%d %H:%M:%S",
    "%Y/%m/%d %H:%M",
    "%Y年%m月%d日 %H:%M:%S",
    "%Y年%m月%d日 %H:%M",
    "%Y-%m-%d",
    "%Y/%m/%d",
    "%m-%d %H:%M",
    "%H:%M:%S",
    "%H:%M",
)

HEADER_ALIASES = {
    "ts": "ts", "time": "ts", "createtime": "ts", "create_time": "ts",
    "unixtime": "ts", "timestamp": "ts", "时间": "ts", "时间戳": "ts",
    "strtime": "time_str", "time_str": "time_str", "datestring": "time_str",
    "日期": "time_str", "时间字符串": "time_str", "formattime": "time_str",
    "sender": "sender", "nickname": "sender", "nick_name": "sender",
    "nick": "sender", "from": "sender", "fromuser": "sender",
    "sender_name": "sender", "发送者": "sender", "昵称": "sender", "发言人": "sender",
    "talkerid": "sender", "talker": "sender",
    "issender": "is_self", "is_sender": "is_self", "isself": "is_self",
    "isme": "is_self", "self": "is_self", "isfromme": "is_self",
    "发送方": "is_self", "是否本人": "is_self",
    "strcontent": "content", "content": "content", "msg": "content",
    "text": "content", "message": "content", "内容": "content", "消息": "content",
    "type": "type", "type_name": "type", "msgtype": "type", "msg_type": "type",
    "kind": "type", "类型": "type", "消息类型": "type",
    "src": "media", "path": "media", "media": "media", "filepath": "media",
    "file": "media", "图片路径": "media", "媒体": "media",
    "mediapath": "media", "media_path": "media", "mediafile": "media",
    "mediafilepath": "media", "media_file": "media", "attachment": "media",
    "attach": "media", "file_path": "media", "附件": "media", "附件路径": "media",
    "localid": "msg_id", "id": "msg_id", "msgid": "msg_id",
}

_CHAT_TS_PAT = re.compile(
    r"(20\d{2}\s*[-/.]\s*\d{1,2}\s*[-/.]\s*\d{1,2}"
    r"|20\d{2}\s*年\s*\d{1,2}\s*月\s*\d{1,2}\s*日"
    r"|(?:上午|下午|凌晨|中午|晚上|早上|傍晚)?\s*\d{1,2}\s*[:：]\s*\d{2})"
)
_CONFIG_FIRST_PAT = re.compile(
    r"^(port|socks-port|redir-port|mixed-port|allow-lan|mode|log-level|"
    r"external-controller|proxies|proxy-groups|rules|dns|profile)\s*:"
)

_T_FULL = r"\d{4}[-/年]\d{1,2}[-/月]\d{1,2}[日]?\s+\d{1,2}:\d{2}(?::\d{2})?"
_T_MDHM = r"\d{1,2}[-/月]\d{1,2}[日]?\s+\d{1,2}:\d{2}(?::\d{2})?"
_T_HM = r"\d{1,2}:\d{2}(?::\d{2})?"

TIME_LINE_PATTERNS = (
    re.compile(r"^\s*[\[\(]?(" + _T_FULL + r")[\]\)]?\s*(.*)$"),
    re.compile(r"^\s*[\[\(]?(" + _T_MDHM + r")[\]\)]?\s*(.*)$"),
    re.compile(r"^\s*[\[\(]?(" + _T_HM + r")[\]\)]?\s*(.*)$"),
)
SENDER_TIME_PATTERNS = (
    re.compile(r"^\s*([^\t:：,，|]{1,24})[\t]+(" + _T_FULL + r"|" + _T_MDHM + r"|" + _T_HM + r")\s*$"),
    re.compile(r"^\s*([^\t:：,，|]{1,24})[,，|]\s*(" + _T_FULL + r"|" + _T_MDHM + r"|" + _T_HM + r")\s*$"),
    re.compile(r"^\s*([^\t:：,，|]{1,24})\s{2,}(" + _T_FULL + r"|" + _T_MDHM + r"|" + _T_HM + r")\s*$"),
)


def _norm_key(k: str) -> str:
    return re.sub(r"[\s_\-]+", "", str(k or "").strip().lower())


def _to_bool(v: Any) -> bool:
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return v == 1
    return str(v or "").strip().lower() in {
        "1", "true", "yes", "y", "self", "me", "是", "本人", "我", "发送"
    }


def _parse_time(value: Any, tz_offset: float) -> tuple[int | None, str | None]:
    if value is None or value == "":
        return None, None
    raw = str(value).strip()
    if re.fullmatch(r"\d{9,13}", raw):
        n = int(raw)
        if n > 10_000_000_000:
            n //= 1000
        return n, raw
    tz = dt.timezone(dt.timedelta(hours=tz_offset))
    for fmt in TIME_FORMATS:
        try:
            parsed = dt.datetime.strptime(raw, fmt)
            if parsed.year < 1970:
                parsed = parsed.replace(year=dt.datetime.now(tz).year)
            return int(parsed.replace(tzinfo=tz).timestamp()), raw
        except ValueError:
            continue
    try:
        parsed = dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=tz)
        return int(parsed.timestamp()), raw
    except Exception:
        return None, raw


def _infer_type(content: str, given_type: Any = None) -> str:
    if given_type:
        mapped = TYPE_MAP.get(str(given_type).strip().lower())
        if mapped:
            return mapped
    c = str(content or "")
    if re.search(r"\[图片\]|\[Photo\]|<img[^>]*>", c, re.I):
        return "image"
    if re.search(r"\[语音\]|\[Voice\]|\[音频\]", c, re.I):
        return "voice"
    if re.search(r"\[视频\]|\[Video\]", c, re.I):
        return "video"
    if re.search(r"\[文件\]|\[File\]|\[文档\]", c, re.I):
        return "file"
    if re.search(r"\[动画表情\]|\[表情\]|\[Emoji\]", c, re.I):
        return "emoji"
    if re.search(r"\[链接\]|\[Link\]|\[分享\]", c, re.I):
        return "link"
    if re.search(r"^\[系统\]|撤回了一条消息|邀请.*加入了群聊", c):
        return "system"
    return "text"


def looks_like_chat_export(p: Path) -> bool:
    """Filter out non-chat config/HTML files before parsing."""
    suffix = p.suffix.lower()
    try:
        with p.open("rb") as fh:
            raw = fh.read(65536)
    except OSError:
        return False
    if not raw or b"\x00" in raw[:1024]:
        return False
    text = raw.decode("utf-8", errors="replace").lstrip("\ufeff \t\r\n")
    if suffix == ".json":
        return any(
            k in text
            for k in ('"sender"', '"time_str"', '"content"', '"talker"', '"is_self"', '"msg_id"')
        )
    if suffix in (".html", ".htm"):
        if any(
            k in text
            for k in ('class="message"', "class='message'", 'class="time"', 'class="sender"', 'class="content"', "bubble")
        ):
            return True
    if suffix == ".csv":
        first = text.split("\n", 1)[0].strip().strip('"')
        cols = {c.strip().strip('"').lower() for c in re.split(r"[,;\t]", first)}
        wx_cols = {"localid", "talkerid", "issender", "createtime", "strtime", "strcontent", "nickname", "remark"}
        generic = {"sender", "time", "time_str", "content", "talker", "from", "timestamp", "text", "消息", "发送者", "时间", "内容"}
        return len(cols & wx_cols) >= 2 or bool(cols & generic)

    if text.startswith("<?xml"):
        return False
    first_ln = text.split("\n", 1)[0].strip()
    if _CONFIG_FIRST_PAT.match(first_ln):
        return False
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if len(lines) < 2:
        return False
    probe = lines[:200]
    ts = sum(1 for ln in probe if _CHAT_TS_PAT.search(ln))
    if ts >= 2:
        return True
    if ts >= 1:
        avg_len = sum(len(ln) for ln in probe) / len(probe)
        return avg_len <= 40
    return False


def _parse_csv(path: Path) -> list[dict[str, Any]]:
    text = None
    for enc in ("utf-8-sig", "utf-8", "gb18030", "gbk", "latin-1"):
        try:
            text = path.read_text(encoding=enc)
            break
        except (UnicodeDecodeError, LookupError):
            continue
    if text is None:
        raise ValueError(f"Cannot decode CSV: {path}")
    import io
    reader = csv.DictReader(io.StringIO(text, newline=""))
    if not reader.fieldnames:
        return []
    prio_map = {
        "sender": {"nickname": 0, "nick_name": 0, "nick": 0, "sender": 0, "昵称": 0, "发送者": 0, "talkerid": 2, "talker": 2},
        "ts": {"createtime": 0, "create_time": 0, "ts": 0, "time": 0, "时间": 1},
    }
    plan = []
    for h in reader.fieldnames:
        m = HEADER_ALIASES.get(_norm_key(h))
        if m:
            plan.append((h, m, prio_map.get(m, {}).get(_norm_key(h), 5)))
    plan.sort(key=lambda x: x[2])
    rows = []
    for raw in reader:
        rec: dict[str, Any] = {}
        for orig, internal, _ in plan:
            if internal not in rec and raw.get(orig) not in (None, ""):
                rec[internal] = raw[orig]
        rows.append(rec)
    return rows


def _parse_json(path: Path) -> list[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        for k in ("messages", "msgs", "data", "list", "records", "chat"):
            if isinstance(data.get(k), list):
                items = data[k]
                break
        else:
            items = [data]
    else:
        return []
    rows = []
    for it in items:
        if not isinstance(it, dict):
            continue
        rec: dict[str, Any] = {}
        for k, v in it.items():
            m = HEADER_ALIASES.get(_norm_key(k))
            if m and v not in (None, ""):
                rec.setdefault(m, v)
        rows.append(rec)
    return rows


def _parse_txt_text(text: str) -> tuple[list[dict[str, Any]], str | None]:
    """Thread-safe TXT parser returning `(rows, title_hint)` without module globals."""
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    rows: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    title_hint: str | None = None

    non_empty = [ln.rstrip() for ln in lines if ln.strip()]
    if non_empty:
        first = non_empty[0]
        first_is_ts = any(p.match(first) for p in TIME_LINE_PATTERNS) or any(
            p.match(first) for p in SENDER_TIME_PATTERNS
        )
        has_ts_later = any(
            any(p.match(ln) for p in TIME_LINE_PATTERNS)
            or any(p.match(ln) for p in SENDER_TIME_PATTERNS)
            for ln in non_empty[1:]
        )
        if has_ts_later and not first_is_ts and len(first.strip()) <= 64:
            title_hint = first.strip()

    def flush() -> None:
        nonlocal cur
        if cur:
            cur["content"] = "\n".join(cur.pop("_buf", [])).strip()
            rows.append(cur)
            cur = None

    for line in lines:
        s = line.rstrip()
        if not s.strip():
            continue
        if title_hint is not None and s.strip() == title_hint and not rows and cur is None:
            continue
        matched = False
        for pat in SENDER_TIME_PATTERNS:
            m = pat.match(s)
            if m:
                who = m.group(1).strip()
                if who and len(who) <= 24 and not re.search(r"[。！？；]", who):
                    flush()
                    cur = {"time_str": m.group(2).strip(), "sender": who, "_buf": []}
                    matched = True
                    break
        if matched:
            continue
        for pat in TIME_LINE_PATTERNS:
            m = pat.match(s)
            if m:
                flush()
                tstr, rest = m.group(1), re.sub(r"^[\]\)】]\s*", "", m.group(2).strip())
                cur = {"time_str": tstr, "_buf": []}
                mm = re.match(r"^([^:：]{1,24})[:：]\s*(.*)$", rest)
                if mm:
                    cur["sender"] = mm.group(1).strip()
                    if mm.group(2):
                        cur["_buf"].append(mm.group(2))
                elif rest:
                    if len(rest) <= 24 and not re.search(r"[。！？，,.!?]", rest):
                        cur["sender"] = rest
                    else:
                        cur["_buf"].append(rest)
                matched = True
                break
        if matched:
            continue
        if cur is not None:
            cur["_buf"].append(s)
        else:
            cur = {"time_str": None, "_buf": [s]}

    flush()
    return rows, title_hint


def _parse_html(path: Path) -> tuple[list[dict[str, Any]], str | None]:
    raw_html = path.read_text(encoding="utf-8-sig", errors="ignore")
    starts = [
        m.start()
        for m in re.finditer(
            r'<div[^>]+class="[^"]*(?:message|msg|chat-item|chat_item|bubble)[^"]*"',
            raw_html,
            re.I,
        )
    ]
    if starts:
        blocks = [
            raw_html[s : starts[i + 1] if i + 1 < len(starts) else len(raw_html)]
            for i, s in enumerate(starts)
        ]
        rows = []
        for b in blocks:
            rec: dict[str, Any] = {}
            mt = re.search(r"(\d{4}[-/年]\d{1,2}[-/月]\d{1,2}[日]?\s*\d{1,2}:\d{2}(?::\d{2})?)", b)
            if mt:
                rec["time_str"] = mt.group(1)
            ms = re.search(
                r'<(?:span|div|p|a)[^>]+class="[^"]*(?:sender|nickname|name|user|from)[^"]*"[^>]*>(.*?)</',
                b,
                re.I | re.S,
            )
            if ms:
                rec["sender"] = html_lib.unescape(re.sub(r"<[^>]+>", "", ms.group(1))).strip()
            if re.search(r'class="[^"]*(?:self|me|right|out)[^"]*"', b, re.I):
                rec["is_self"] = "1"
            mc = re.search(
                r'<(?:div|span|p)[^>]+class="[^"]*(?:content|text|msg|bubble|body)[^"]*"[^>]*>(.*?)</',
                b,
                re.I | re.S,
            )
            body = mc.group(1) if mc else b
            im = re.search(r'<img[^>]+src="([^"]+)"', body, re.I)
            if im:
                rec["media"] = html_lib.unescape(im.group(1))
            txt = re.sub(r"<br\s*/?>", "\n", body, flags=re.I)
            txt = re.sub(r"<[^>]+>", "", txt)
            rec["content"] = html_lib.unescape(txt).strip()
            rows.append(rec)
        if any(r.get("content") or r.get("media") for r in rows):
            return rows, None

    cleaned = re.sub(r"<(script|style)[^>]*>.*?</\1>", "", raw_html, flags=re.I | re.S)
    cleaned = re.sub(r"<br\s*/?>", "\n", cleaned, flags=re.I)
    cleaned = re.sub(r"</(?:div|p|li|tr|h\d)>", "\n", cleaned, flags=re.I)
    cleaned = html_lib.unescape(re.sub(r"<[^>]+>", "", cleaned))
    return _parse_txt_text(cleaned)


def parse_export_file(
    path: Path, *, tz_offset: float = 8.0, acct_key: str = "default"
) -> dict[str, Any]:
    """Parse CSV/JSON/HTML/TXT export into normalized conversation & messages."""
    ext = path.suffix.lower()
    title_hint: str | None = None
    if ext == ".csv":
        fmt, rows = "csv", _parse_csv(path)
    elif ext == ".json":
        fmt, rows = "json", _parse_json(path)
    elif ext in (".html", ".htm"):
        fmt = "html"
        rows, title_hint = _parse_html(path)
    else:
        fmt = "txt"
        text = None
        for enc in ("utf-8-sig", "utf-8", "gb18030", "gbk", "utf-16"):
            try:
                text = path.read_text(encoding=enc)
                break
            except (UnicodeDecodeError, LookupError):
                continue
        if text is None:
            raise ValueError(f"Cannot decode TXT: {path}")
        rows, title_hint = _parse_txt_text(text)

    conv_key = path.stem
    uid_prefix = "" if acct_key in ("", "default") else f"{acct_key}:"
    msgs = []
    for i, r in enumerate(rows):
        content = str(r.get("content") or "").replace("\r\n", "\n").strip()
        ts, _ = _parse_time(r.get("ts") or r.get("time_str"), tz_offset)
        is_self = _to_bool(r.get("is_self"))
        sender = str(r.get("sender") or "").strip() or ("我" if is_self else "对方")
        mtype = _infer_type(content, r.get("type"))
        raw_id = str(r.get("msg_id") or "").strip()
        if raw_id:
            msg_uid = f"{uid_prefix}{fmt}:{conv_key}:{raw_id}"
        else:
            h = hashlib.sha1(
                f"{uid_prefix}{fmt}|{conv_key}|{i}|{ts}|{content[:200]}".encode("utf-8", "ignore")
            ).hexdigest()[:12]
            msg_uid = f"{uid_prefix}{fmt}-{h}"
        msgs.append(
            {
                "msg_uid": msg_uid,
                "seq": i,
                "ts": ts,
                "sender": sender,
                "is_self": is_self,
                "type": mtype,
                "content": content,
                "media": r.get("media") or "",
            }
        )

    senders = sorted({m["sender"] for m in msgs if m["sender"] not in ("我", "对方", "")})
    return {
        "username": conv_key,
        "title": title_hint or conv_key,
        "source": fmt,
        "is_group": len(senders) > 2,
        "members": senders[:200],
        "messages": msgs,
    }


def _resolve_local_media(
    msgs: list[dict[str, Any]], src_dir: Path, media_dir: Path | None
) -> None:
    if not media_dir:
        return
    src_root = src_dir.resolve()
    max_media_bytes = 50 * 1024 * 1024
    for m in msgs:
        rel = (m.get("media") or "").strip()
        if not rel or rel.startswith(("http://", "https://", "/")):
            continue
        if "\x00" in rel:
            m["media"] = ""
            continue
        cand = (src_root / rel).resolve()
        try:
            cand.relative_to(src_root)
        except ValueError:
            m["media"] = ""
            continue
        if not cand.is_file() or cand.suffix.lower() not in MEDIA_EXT:
            m["media"] = ""
            continue
        if cand.suffix.lower() == ".dat" and is_metadata_dat(cand.name):
            m["media"] = ""
            continue
        try:
            if cand.stat().st_size > max_media_bytes:
                m["media"] = ""
                continue
            blob = cand.read_bytes()
        except OSError:
            m["media"] = ""
            continue
        if cand.suffix.lower() == ".dat":
            res = decode_legacy_xor_or_plain(blob)
            if not res:
                m["media"] = ""
                continue
            data, ext = res
        else:
            data, ext = blob, cand.suffix.lstrip(".").lower()
        md5_hex = hashlib.md5(data).hexdigest()
        out_rel = f"imported/{md5_hex[:2]}/{md5_hex}.{ext}"
        dst = media_dir / out_rel
        if not dst.is_file():
            atomic_write_bytes(dst, data)
        m["media"] = f"/media/{out_rel}"


def scan_inbox(
    inbox_dir: Path,
    store: VaultStore,
    *,
    tz_offset: float = 8.0,
    media_dir: Path | None = None,
    exclude_dirs: tuple[str, ...] = ("raw",),
) -> dict[str, Any]:
    """Scan inbox directory for exported chats and incrementally import into v2 VaultStore."""
    if not inbox_dir.is_dir():
        return {"scanned": 0, "added": 0, "skipped": 0}

    excluded = {d.strip() for d in exclude_dirs if d.strip()}
    files: list[Path] = []
    root_res = inbox_dir.resolve()

    for r_str, dirs, fns in os.walk(inbox_dir, followlinks=False):
        try:
            rel = Path(r_str).resolve().relative_to(root_res)
        except ValueError:
            dirs[:] = []
            continue
        if rel.parts and rel.parts[0] in excluded:
            dirs[:] = []
            continue
        for fn in sorted(fns):
            if fn.startswith((".", "~$", "_")):
                continue
            p = Path(r_str) / fn
            try:
                p.resolve().relative_to(root_res)
                if p.stat().st_size > 100 * 1024 * 1024:
                    log.warning("Skipping oversized export file (>100MB): %s", p.name)
                    continue
            except (ValueError, OSError):
                continue
            if p.suffix.lower() in SUPPORTED_EXT and looks_like_chat_export(p):
                files.append(p)

    seen_hashes: dict[str, str] = store.get_sync_state("inbox_files", {}) or {}
    new_hashes = dict(seen_hashes)
    added_msgs = 0
    imported_files = 0
    skipped_files = 0
    failed_files: list[str] = []
    now = int(time.time())

    for p in files:
        h = hashlib.sha256()
        with open(p, "rb") as fh:
            while chunk := fh.read(1 << 16):
                h.update(chunk)
        fhash = h.hexdigest()
        abs_key = str(p.resolve())
        if seen_hashes.get(abs_key) == fhash:
            skipped_files += 1
            continue

        try:
            rel_p = p.resolve().relative_to(root_res)
            acct_key = rel_p.parts[0] if len(rel_p.parts) >= 2 else "default"
        except ValueError:
            acct_key = "default"

        try:
            conv = parse_export_file(p, tz_offset=tz_offset, acct_key=acct_key)
        except Exception as exc:
            log.warning("Failed parsing %s: %s", p.name, exc)
            failed_files.append(f"{p.name}: {exc}")
            continue

        _resolve_local_media(conv["messages"], p.parent, media_dir)

        with store.write_conn() as conn:
            acct_id = store.ensure_account(conn, acct_key)
            existing_conv = conn.execute(
                "SELECT id FROM conversations WHERE account_id=? AND username=? LIMIT 1",
                (acct_id, conv["username"]),
            ).fetchone()
            if existing_conv:
                conv_id = int(existing_conv["id"])
            else:
                conv_id = store.upsert_conversation(
                    conn,
                    acct_id,
                    conv["username"],
                    conv["title"],
                    is_group=conv["is_group"],
                    members=conv["members"],
                )

            batch = [
                (
                    m["msg_uid"],
                    conv_id,
                    acct_id,
                    m["seq"],
                    m["ts"],
                    m["sender"],
                    "",
                    int(m["is_self"]),
                    m["type"],
                    m["content"],
                    m["media"],
                    "",
                    p.name,
                    now,
                )
                for m in conv["messages"]
            ]
            before_count = conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
            conn.executemany(
                "INSERT OR IGNORE INTO messages("
                "msg_uid, conv_id, account_id, seq, ts, sender, sender_username, "
                "is_self, type, content, media_path, media_full_path, source, created_at"
                ") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                batch,
            )
            after_count = conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
            added_msgs += after_count - before_count
            store.recompute_conversation_stats(conn, conv_id)

        new_hashes[abs_key] = fhash
        imported_files += 1

    store.set_sync_state("inbox_files", new_hashes)
    if added_msgs:
        store.invalidate_caches()
    out: dict[str, Any] = {
        "scanned": len(files),
        "imported_files": imported_files,
        "skipped_files": skipped_files,
        "failed_files": len(failed_files),
        "added": added_msgs,
    }
    if failed_files:
        out["errors"] = failed_files
    return out
