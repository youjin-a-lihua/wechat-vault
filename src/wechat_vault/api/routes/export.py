"""Streaming HTML/CSV/TXT, offline ZIP bundle, and manifest export routes."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from urllib.parse import quote

from fastapi import APIRouter, BackgroundTasks, HTTPException, Query, Request
from fastapi.responses import FileResponse, Response, StreamingResponse

from ...export import exporter as X

router = APIRouter()


def _disp_headers(filename: str, inline: bool = False) -> dict[str, str]:
    disp = "inline" if inline else "attachment"
    return {
        "Content-Disposition": f"{disp}; filename*=UTF-8''{quote(filename)}",
        "X-Content-Type-Options": "nosniff",
    }


def _export_response(
    convs_list_or_iter,
    *,
    fmt: str,
    title: str,
    base_name: str,
    inline_media: bool,
    multi: bool,
    media_dir: Path,
    tz_offset: float,
):
    fmt = (fmt or "html").lower()
    if fmt == "csv":
        return StreamingResponse(
            X.stream_csv(convs_list_or_iter, multi=multi, tz_offset=tz_offset),
            media_type="text/csv; charset=utf-8",
            headers=_disp_headers(f"{base_name}.csv", inline=False),
        )
    if fmt == "txt":
        return StreamingResponse(
            X.stream_txt(convs_list_or_iter, tz_offset=tz_offset),
            media_type="text/plain; charset=utf-8",
            headers=_disp_headers(f"{base_name}.txt", inline=False),
        )
    return StreamingResponse(
        X.stream_html(
            convs_list_or_iter,
            title=title,
            inline_media=inline_media,
            media_dir=media_dir,
            tz_offset=tz_offset,
        ),
        media_type="text/html; charset=utf-8",
        headers=_disp_headers(f"{base_name}.html", inline=True),
    )


@router.get("/api/export/conv")
def export_conv(
    req: Request,
    conv_id: int = Query(...),
    fmt: str = Query("html"),
    inline_media: bool = Query(False),
    inline: bool = Query(False),
):
    store = req.app.state.store
    settings = req.app.state.settings
    use_inline = inline_media or inline
    it = X.iter_conversations(store, conv_id=conv_id)
    try:
        first = next(it, None)
    finally:
        it.close()
    if first is None:
        raise HTTPException(404, "会话不存在")
    name = X.safe_filename(
        f"{first.get('account') or ''}_{first.get('title') or first.get('username')}"
    )
    return _export_response(
        [first],
        fmt=fmt,
        title=f"{first.get('title') or '会话'} · 微信聊天记录",
        base_name=name,
        inline_media=use_inline,
        multi=False,
        media_dir=settings.media_dir,
        tz_offset=settings.tz_offset,
    )


@router.get("/api/export/all")
def export_all(
    req: Request,
    account_id: int | None = Query(None),
    fmt: str = Query("html"),
    inline_media: bool = Query(False),
    inline: bool = Query(False),
):
    store = req.app.state.store
    settings = req.app.state.settings
    use_inline = inline_media or inline

    it = X.iter_conversations(store, account_id=account_id)
    first = next(it, None)
    if first is None:
        raise HTTPException(404, "没有可导出的会话")

    def _chained():
        yield first
        yield from it

    tag = first.get("account") if account_id is not None else "全部账号"
    day_str = dt.datetime.now(settings.tz()).strftime("%Y%m%d")
    name = X.safe_filename(f"微信聊天记录_{tag}_{day_str}")
    return _export_response(
        _chained(),
        fmt=fmt,
        title=f"微信聊天记录 · {tag}",
        base_name=name,
        inline_media=use_inline,
        multi=True,
        media_dir=settings.media_dir,
        tz_offset=settings.tz_offset,
    )


@router.get("/api/export/zip")
def export_zip(
    req: Request,
    background: BackgroundTasks,
    conv_id: int | None = Query(None),
    account_id: int | None = Query(None),
):
    store = req.app.state.store
    settings = req.app.state.settings
    it = X.iter_conversations(store, conv_id=conv_id, account_id=account_id)
    first = next(it, None)
    if first is None:
        raise HTTPException(404, "没有可导出的会话")

    def _chained():
        yield first
        yield from it

    zip_path = X.build_offline_zip(
        _chained(), settings.media_dir, tz_offset=settings.tz_offset
    )
    background.add_task(lambda p: p.unlink(missing_ok=True), zip_path)
    day_str = dt.datetime.now(settings.tz()).strftime("%Y%m%d")
    tag = (
        first.get("title")
        if conv_id is not None
        else (first.get("account") if account_id is not None else "全部账号")
    )
    fname = X.safe_filename(f"微信聊天记录离线包_{tag}_{day_str}") + ".zip"
    return FileResponse(
        zip_path,
        media_type="application/zip",
        headers=_disp_headers(fname, inline=False),
    )


@router.get("/api/export/manifest")
def export_manifest(req: Request):
    store = req.app.state.store
    settings = req.app.state.settings
    with store.read_conn() as conn:
        rows = [
            dict(r)
            for r in conn.execute(
                "SELECT c.id, a.alias AS account, c.username, c.title, "
                "c.msg_count, c.start_ts, c.end_ts "
                "FROM conversations c JOIN accounts a ON a.id = c.account_id "
                "ORDER BY c.end_ts DESC, c.id DESC"
            )
        ]
    now_str = dt.datetime.now(settings.tz()).strftime("%Y-%m-%d %H:%M:%S")
    payload = {
        "exported_at": now_str,
        "total_convs": len(rows),
        "total_msgs": sum(r["msg_count"] or 0 for r in rows),
        "accounts": sorted({r["account"] for r in rows}),
        "items": rows,
    }
    body = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
    day_str = dt.datetime.now(settings.tz()).strftime("%Y%m%d")
    return Response(
        content=body,
        media_type="application/json; charset=utf-8",
        headers=_disp_headers(f"会话清单_{day_str}.json", inline=False),
    )
