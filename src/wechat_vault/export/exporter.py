"""Streaming HTML / CSV / TXT and standalone offline ZIP bundle exporter."""

from __future__ import annotations

import base64
import csv
import datetime as dt
import html
import io
import logging
import posixpath
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Iterable, Iterator

from ..db.queries import safe_media_url
from ..db.store import VaultStore

log = logging.getLogger(__name__)

TYPE_LABEL = {
    "text": "文本",
    "image": "图片",
    "voice": "语音",
    "video": "视频",
    "file": "文件",
    "emoji": "表情",
    "link": "链接",
    "location": "位置",
    "card": "名片",
    "transfer": "转账",
    "redpacket": "红包",
    "system": "系统",
    "other": "其他",
}

_AV_COLORS = (
    "#5b8ff9", "#61ddaa", "#65789b", "#f6bd16", "#7262fd",
    "#78d3f8", "#9661bc", "#f6903d", "#008685", "#f08bb4",
)

_CSS = """
*{margin:0;padding:0;box-sizing:border-box}
body{
  background:#f2f2f2;color:#191919;
  font:14px/1.65 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC",
       "Hiragino Sans GB","Microsoft YaHei",sans-serif;
  padding:26px 16px 60px;
}
.doc{max-width:760px;margin:0 auto 28px;background:#fff;border-radius:12px;
     box-shadow:0 2px 18px rgba(0,0,0,.07);overflow:hidden}
.hd{padding:22px 26px;border-bottom:1px solid #ececec}
.hd h1{font-size:18px;font-weight:600}
.hd .meta{font-size:12.5px;color:#8c8c8c;margin-top:7px;line-height:1.9}
.hd .meta b{color:#5a5a5a;font-weight:500}
.body{padding:20px 26px 34px}
.day{text-align:center;margin:22px 0 16px}
.day span{display:inline-block;font-size:11.5px;color:#8c8c8c;
  background:#f2f2f2;border-radius:9px;padding:2.5px 11px}
.msg{display:flex;gap:10px;margin-bottom:15px;align-items:flex-start}
.msg.mine{flex-direction:row-reverse}
.av{width:34px;height:34px;border-radius:5px;flex-shrink:0;color:#fff;
  font-size:13px;font-weight:600;display:flex;align-items:center;justify-content:center}
.bd{max-width:74%}
.nm{font-size:11.5px;color:#8c8c8c;margin-bottom:4px}
.msg.mine .nm{text-align:right}
.bub{background:#fff;border:1px solid #e6e6e6;border-radius:7px;
  padding:8px 12px;word-break:break-word;white-space:pre-wrap}
.msg.mine .bub{background:#95ec69;border-color:#88e05e}
.bub .tp{color:#8c8c8c;font-size:13px}
.bub img{max-width:100%;border-radius:5px;display:block;margin-top:5px;cursor:zoom-in}
.sys{text-align:center;font-size:11.5px;color:#8c8c8c;margin:13px 0}
.ft{padding:15px 26px;border-top:1px solid #ececec;font-size:11.5px;color:#a0a0a0;text-align:center}
@media print{
  body{background:#fff;padding:0}
  .doc{box-shadow:none;border-radius:0;max-width:none}
  .msg{break-inside:avoid}
}
"""

_JS = """
document.addEventListener('click', e => {
  if (e.target.tagName !== 'IMG') return;
  const o = document.createElement('div');
  o.style.cssText='position:fixed;inset:0;background:rgba(0,0,0,.88);z-index:99;'
    +'display:flex;align-items:center;justify-content:center;cursor:zoom-out';
  const i = document.createElement('img');
  i.src = e.target.src;
  i.style.cssText='max-width:94vw;max-height:94vh';
  o.appendChild(i);
  o.onclick = () => o.remove();
  document.body.appendChild(o);
});
"""


_WIN_RESERVED = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}
_BIDI_CHARS = set("\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")


def safe_filename(name: str, limit: int = 60) -> str:
    bad_chars = set('<>:"/\\|?*')
    cleaned = "".join(
        "_" if (c in bad_chars or c in _BIDI_CHARS or ord(c) < 32) else c
        for c in str(name or "session")
    )
    cleaned = cleaned[:limit].strip().strip(".") or "session"
    stem_up = cleaned.split(".")[0].upper()
    if stem_up in _WIN_RESERVED:
        cleaned = f"_{cleaned}"
    return cleaned


def _csv_cell(val: Any) -> str:
    s = str(val or "")
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def _fmt_time(ts: int | None, tz_offset: float) -> str:
    if not ts:
        return ""
    try:
        tz = dt.timezone(dt.timedelta(hours=tz_offset))
        return dt.datetime.fromtimestamp(int(ts), tz).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return ""


def _fmt_day(ts: int | None, tz_offset: float) -> str:
    if not ts:
        return ""
    try:
        tz = dt.timezone(dt.timedelta(hours=tz_offset))
        return dt.datetime.fromtimestamp(int(ts), tz).strftime("%Y年%m月%d日")
    except Exception:
        return ""


def _fmt_hm(ts: int | None, tz_offset: float) -> str:
    if not ts:
        return ""
    try:
        tz = dt.timezone(dt.timedelta(hours=tz_offset))
        return dt.datetime.fromtimestamp(int(ts), tz).strftime("%H:%M")
    except Exception:
        return ""


def _av_color(name: str) -> str:
    h = 0
    for ch in str(name):
        h = (h * 31 + ord(ch)) & 0xFFFFFFFF
    return _AV_COLORS[h % len(_AV_COLORS)]


def _initial(name: str) -> str:
    s = str(name or "?").strip()
    return s[0].upper() if s else "?"


def _display_msg(m: dict[str, Any]) -> str:
    t = m.get("type") or "text"
    content = (m.get("content") or "").strip()
    if t == "text":
        return content
    label = TYPE_LABEL.get(t, t)
    return f"[{label}]" + (f" {content}" if content else "")


def iter_conversations(
    store: VaultStore,
    *,
    conv_id: int | None = None,
    account_id: int | None = None,
) -> Iterator[dict[str, Any]]:
    """Yield conversations one at a time with chronologically ordered sanitized messages.

    Opens/closes short-lived `read_conn()` per conversation so cross-thread
    StreamingResponse generators never share an open sqlite3 connection across `yield`.
    """
    with store.read_conn() as conn:
        conds = []
        params: list[Any] = []
        if conv_id is not None:
            conds.append("c.id=?")
            params.append(conv_id)
        if account_id is not None:
            conds.append("c.account_id=?")
            params.append(account_id)
        where = (" WHERE " + " AND ".join(conds)) if conds else ""
        heads = [
            dict(r)
            for r in conn.execute(
                "SELECT c.id, c.account_id, a.alias AS account, c.username, c.title, "
                "c.msg_count, c.start_ts, c.end_ts "
                f"FROM conversations c JOIN accounts a ON a.id = c.account_id{where} "
                "ORDER BY c.end_ts DESC, c.id DESC",
                params,
            ).fetchall()
        ]

    for cdict in heads:
        msgs = []
        with store.read_conn() as conn:
            for r in conn.execute(
                "SELECT id, msg_uid, seq, ts, sender, sender_username, is_self, type, "
                "content, media_path, media_full_path "
                "FROM messages WHERE conv_id=? "
                "ORDER BY ts ASC, seq ASC, id ASC",
                (cdict["id"],),
            ):
                md = dict(r)
                md["is_self"] = bool(md["is_self"])
                md["media_path"] = safe_media_url(md.get("media_path", ""))
                md["media_full_path"] = safe_media_url(md.get("media_full_path", ""))
                msgs.append(md)
        cdict["messages"] = msgs
        yield cdict


def stream_csv(
    convs: Iterable[dict[str, Any]],
    *,
    multi: bool = False,
    tz_offset: float = 8.0,
) -> Iterator[bytes]:
    """Stream UTF-8 BOM CSV without buffering the full export in memory."""
    yield b"\xef\xbb\xbf"
    buf = io.StringIO(newline="")
    writer = csv.writer(buf)
    if multi:
        writer.writerow(["账号", "会话", "时间", "发送者", "是否我发出", "类型", "内容", "媒体路径"])
    else:
        writer.writerow(["时间", "发送者", "是否我发出", "类型", "内容", "媒体路径"])
    yield buf.getvalue().encode("utf-8")

    for c in convs:
        acct = c.get("account") or ""
        title = c.get("title") or c.get("username") or ""
        buf = io.StringIO(newline="")
        writer = csv.writer(buf)
        for m in c.get("messages", []):
            raw_tp = str(m.get("type") or "text").strip().lower()
            tp_label = TYPE_LABEL.get(raw_tp) or _csv_cell(raw_tp)
            row = [
                _fmt_time(m.get("ts"), tz_offset),
                _csv_cell(m.get("sender") or ""),
                "是" if m.get("is_self") else "否",
                _csv_cell(tp_label),
                _csv_cell(m.get("content") or ""),
                _csv_cell(m.get("media_path") or ""),
            ]
            if multi:
                writer.writerow([_csv_cell(acct), _csv_cell(title), *row])
            else:
                writer.writerow(row)
        chunk = buf.getvalue()
        if chunk:
            yield chunk.encode("utf-8")


def stream_txt(
    convs: Iterable[dict[str, Any]], *, tz_offset: float = 8.0
) -> Iterator[bytes]:
    """Stream plain-text transcript across one or more conversations."""
    now_str = dt.datetime.now(dt.timezone(dt.timedelta(hours=tz_offset))).strftime(
        "%Y-%m-%d %H:%M:%S"
    )
    first_conv = True
    for c in convs:
        if not first_conv:
            yield ("\n" + "=" * 60 + "\n\n").encode("utf-8")
        first_conv = False
        title = c.get("title") or c.get("username") or "会话"
        acct = c.get("account") or "default"
        msgs = c.get("messages", [])
        lines = [
            f"会话：{title}",
            f"账号：{acct}",
            f"消息数：{c.get('msg_count', len(msgs))}",
            f"导出时间：{now_str}",
            "=" * 46,
            "",
        ]
        last_day = None
        for m in msgs:
            d = _fmt_day(m.get("ts"), tz_offset)
            if d and d != last_day:
                lines.append(f"——— {d} ———")
                last_day = d
            sender = "我" if m.get("is_self") else (m.get("sender") or "对方")
            hm = _fmt_hm(m.get("ts"), tz_offset)
            lines.append(f"[{hm}] {sender}: {_display_msg(m)}")
        yield ("\n".join(lines) + "\n").encode("utf-8")


def _resolve_media_file(rel_url: str, media_dir: Path | None) -> Path | None:
    """Map `/media/<rel>` safely to `<media_dir>/<rel>` without double `/media/media/` prefix."""
    if not media_dir or not rel_url:
        return None
    clean = rel_url.strip()
    if clean.startswith("/media/"):
        clean = clean[len("/media/") :]
    clean = clean.lstrip("/")
    if not clean:
        return None
    root = media_dir.resolve()
    target = (root / clean).resolve()
    try:
        target.relative_to(root)
    except ValueError:
        return None
    return target if target.is_file() else None


def _media_html(
    m: dict[str, Any],
    *,
    inline_media: bool,
    media_dir: Path | None,
    rel_prefix: str = "",
    offline_only: bool = False,
    missing_counter: list[int] | None = None,
) -> str:
    rel = safe_media_url(m.get("media_path") or "")
    if not rel:
        return ""
    if offline_only and rel.startswith(("http://", "https://")):
        if missing_counter is not None:
            missing_counter[0] += 1
        return '<span class="media-missing">[外部媒体未离线打包]</span>'
    t = m.get("type")
    src = rel
    if rel_prefix and rel.startswith("/media/"):
        norm_rel = posixpath.normpath(rel[len("/media/") :])
        if norm_rel.startswith("..") or norm_rel.startswith("/"):
            return ""
        if offline_only and _resolve_media_file(rel, media_dir) is None:
            if missing_counter is not None:
                missing_counter[0] += 1
            return '<span class="media-missing">[本地媒体缺失]</span>'
        src = rel_prefix + norm_rel
    elif rel.startswith("/media/"):
        norm_rel = posixpath.normpath(rel[len("/media/") :])
        if norm_rel.startswith("..") or norm_rel.startswith("/"):
            return ""
        src = "/media/" + norm_rel

    if inline_media and media_dir and t == "image":
        fp = _resolve_media_file(rel, media_dir)
        if fp:
            mime = {
                ".jpg": "image/jpeg",
                ".jpeg": "image/jpeg",
                ".png": "image/png",
                ".gif": "image/gif",
                ".webp": "image/webp",
            }.get(fp.suffix.lower())
            if mime:
                try:
                    if fp.stat().st_size <= 10 * 1024 * 1024:
                        b64 = base64.b64encode(fp.read_bytes()).decode("ascii")
                        src = f"data:{mime};base64,{b64}"
                except OSError as exc:
                    log.debug("Inline image failed (%s): %s", fp, exc)

    esc_src = html.escape(src)
    if t == "image":
        return f'<img src="{esc_src}" loading="lazy" alt="图片">'
    if t == "voice":
        return f'<audio controls preload="none" src="{esc_src}"></audio>'
    if t == "video":
        if rel.lower().endswith((".jpg", ".jpeg", ".png", ".webp")):
            return f'<img src="{esc_src}" loading="lazy" alt="视频封面">'
        return f'<video controls preload="none" src="{esc_src}"></video>'
    return f'<a href="{esc_src}" target="_blank" rel="noopener">下载附件</a>'


def _render_conv_doc(
    c: dict[str, Any],
    *,
    inline_media: bool,
    media_dir: Path | None,
    tz_offset: float,
    rel_prefix: str = "",
    back_link: str = "",
    offline_only: bool = False,
    missing_counter: list[int] | None = None,
) -> str:
    title = c.get("title") or c.get("username") or "会话"
    acct = c.get("account") or "default"
    msgs = c.get("messages", [])
    n = c.get("msg_count", len(msgs))
    first = _fmt_time(c.get("start_ts") or (msgs[0].get("ts") if msgs else None), tz_offset)
    last = _fmt_time(c.get("end_ts") or (msgs[-1].get("ts") if msgs else None), tz_offset)
    now_str = dt.datetime.now(dt.timezone(dt.timedelta(hours=tz_offset))).strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    parts = [
        '<div class="doc">',
        '<div class="hd">',
        (f'<div style="margin-bottom:8px"><a href="{html.escape(back_link)}">← 返回总览</a></div>' if back_link else ""),
        f"<h1>{html.escape(title)}</h1>",
        '<div class="meta">'
        f"<b>账号</b> {html.escape(acct)} &nbsp;·&nbsp; "
        f"<b>消息</b> {n} 条<br>"
        f"<b>时间跨度</b> {html.escape(first)} → {html.escape(last)}"
        "</div>",
        "</div>",
        '<div class="body">',
    ]
    last_day = None
    for m in msgs:
        d = _fmt_day(m.get("ts"), tz_offset)
        if d and d != last_day:
            parts.append(f'<div class="day"><span>{html.escape(d)}</span></div>')
            last_day = d
        t = m.get("type")
        if t == "system":
            parts.append(f'<div class="sys">{html.escape(_display_msg(m))}</div>')
            continue
        mine = bool(m.get("is_self"))
        sender = "我" if mine else (m.get("sender") or "对方")
        media_tag = _media_html(
            m,
            inline_media=inline_media,
            media_dir=media_dir,
            rel_prefix=rel_prefix,
            offline_only=offline_only,
            missing_counter=missing_counter,
        )
        content = (m.get("content") or "").strip()
        if t == "text" or not media_tag:
            body = html.escape(content)
        else:
            label = TYPE_LABEL.get(t or "other", t or "other")
            body = (
                f'<span class="tp">[{html.escape(label)}]'
                + (f" {html.escape(content)}" if content else "")
                + "</span>"
            )
        parts.append(
            f'<div class="msg{" mine" if mine else ""}">'
            f'<div class="av" style="background:{_av_color(sender)}">'
            f"{html.escape(_initial(sender))}</div>"
            f'<div class="bd"><div class="nm">{html.escape(sender)}</div>'
            f'<div class="bub">{body}{media_tag}</div></div></div>'
        )
    parts += [
        "</div>",
        f'<div class="ft">由 WeChat Vault v2 导出 · {html.escape(now_str)}</div>',
        "</div>",
    ]
    return "".join(parts)


def stream_html(
    convs: Iterable[dict[str, Any]],
    *,
    title: str = "微信聊天记录",
    inline_media: bool = False,
    media_dir: Path | None = None,
    tz_offset: float = 8.0,
) -> Iterator[bytes]:
    """Stream single-file HTML across one or many conversations with escaped title and single <script>."""
    yield (
        "<!DOCTYPE html>\n"
        '<html lang="zh-CN"><head><meta charset="UTF-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>{html.escape(title)}</title>"
        f"<style>{_CSS}</style></head><body>"
    ).encode("utf-8")

    for c in convs:
        yield _render_conv_doc(
            c, inline_media=inline_media, media_dir=media_dir, tz_offset=tz_offset
        ).encode("utf-8")

    yield f"<script>{_JS}</script></body></html>".encode("utf-8")


def build_offline_zip(
    convs: Iterable[dict[str, Any]],
    media_dir: Path | None,
    *,
    tz_offset: float = 8.0,
) -> Path:
    """Build a self-contained offline ZIP bundle (index.html + chats/*.html + media/*)."""
    fd, tmp_zip = tempfile.mkstemp(prefix="wv_export_", suffix=".zip")
    import os

    os.close(fd)
    zip_path = Path(tmp_zip)
    copied_media: set[str] = set()
    index_rows: list[str] = []
    used_names: set[str] = set()
    missing_counter = [0]

    media_root = media_dir.resolve() if media_dir else None
    try:
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for c in convs:
                acct = c.get("account") or "default"
                title = c.get("title") or c.get("username") or "会话"
                base = safe_filename(f"{acct}_{title}", 50)
                fname = f"{base}.html"
                cnt = 2
                while fname.lower() in used_names:
                    fname = f"{base}_{cnt}.html"
                    cnt += 1
                used_names.add(fname.lower())
                rel_chat = f"chats/{fname}"

                doc_html = (
                    "<!DOCTYPE html>\n"
                    '<html lang="zh-CN"><head><meta charset="UTF-8">'
                    '<meta name="viewport" content="width=device-width,initial-scale=1">'
                    f"<title>{html.escape(title)} · 微信聊天记录</title>"
                    f"<style>{_CSS}</style></head><body>"
                    + _render_conv_doc(
                        c,
                        inline_media=False,
                        media_dir=media_dir,
                        tz_offset=tz_offset,
                        rel_prefix="../media/",
                        back_link="../index.html",
                        offline_only=True,
                        missing_counter=missing_counter,
                    )
                    + f"<script>{_JS}</script></body></html>"
                )
                zf.writestr(rel_chat, doc_html.encode("utf-8"))

                for m in c.get("messages", []):
                    murl = safe_media_url(m.get("media_path") or "")
                    if murl.startswith("/media/") and media_root is not None:
                        fp = _resolve_media_file(murl, media_dir)
                        if fp:
                            sub = fp.resolve().relative_to(media_root).as_posix()
                            if sub not in copied_media:
                                zf.write(fp, arcname=f"media/{sub}")
                                copied_media.add(sub)

                index_rows.append(
                    "<tr>"
                    f"<td>{html.escape(acct)}</td>"
                    f'<td><a href="{html.escape(rel_chat)}">{html.escape(title)}</a></td>'
                    f"<td>{c.get('msg_count', len(c.get('messages', [])))}</td>"
                    f"<td>{html.escape(_fmt_time(c.get('end_ts'), tz_offset))}</td>"
                    "</tr>"
                )

            idx_html = f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>微信聊天记录离线归档包</title>
<style>
body{{background:#f2f2f2;color:#191919;padding:26px 16px;
 font:14px/1.65 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif}}
.doc{{max-width:860px;margin:0 auto;background:#fff;border-radius:12px;
 box-shadow:0 2px 18px rgba(0,0,0,.07);overflow:hidden}}
h1{{font-size:18px;padding:22px 26px;border-bottom:1px solid #ececec;font-weight:600}}
table{{width:100%;border-collapse:collapse}}
th,td{{text-align:left;padding:10px 26px;font-size:13.5px;border-bottom:1px solid #f2f2f2}}
th{{color:#8c8c8c;font-weight:500;font-size:12.5px;background:#fafafa}}
a{{color:#07c160;text-decoration:none;font-weight:500}}
a:hover{{text-decoration:underline}}
.ft{{padding:15px 26px;font-size:11.5px;color:#a0a0a0}}
</style></head><body>
<div class="doc">
<h1>微信聊天记录离线归档包</h1>
<table><thead><tr><th>账号</th><th>会话</th><th>消息数</th><th>最后消息</th></tr></thead>
<tbody>{''.join(index_rows)}</tbody></table>
<div class="ft">共 {len(index_rows)} 个会话 · 包含 {len(copied_media)} 个本地媒体文件{f' · 未打包/缺失媒体 {missing_counter[0]} 处' if missing_counter[0] else ''}</div>
</div></body></html>"""
            zf.writestr("index.html", idx_html.encode("utf-8"))
    except BaseException:
        zip_path.unlink(missing_ok=True)
        raise

    return zip_path
