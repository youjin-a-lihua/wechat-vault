"""Media serving, attachment hardening, and avatar index routes."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import quote

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import FileResponse

router = APIRouter()

_MEDIA_TYPES = {
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".png": "image/png",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".bmp": "image/bmp",
    ".mp4": "video/mp4",
    ".webm": "video/webm",
    ".mp3": "audio/mpeg",
    ".wav": "audio/wav",
    ".m4a": "audio/mp4",
    ".amr": "audio/amr",
    ".silk": "audio/silk",
}


def _load_avatar_index(req: Request) -> dict[str, str]:
    store = req.app.state.store
    settings = req.app.state.settings
    with store._cache_lock:
        if store._avatar_index_cache is not None:
            return store._avatar_index_cache
        idx_file = settings.media_dir / "avatar_index.json"
        data: dict[str, str] = {}
        if idx_file.is_file():
            try:
                raw = json.loads(idx_file.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    data = {str(k): str(v) for k, v in raw.items()}
            except (OSError, ValueError):
                data = {}
        store._avatar_index_cache = data
        return data


@router.get("/api/avatars/index")
def api_avatars_index(req: Request):
    idx = _load_avatar_index(req)
    return {"keys": list(idx.keys())}


@router.get("/api/avatar")
def api_avatar(req: Request, username: str = Query(""), name: str = Query("")):
    if "\x00" in username or "\x00" in name:
        raise HTTPException(400, "非法参数")
    settings = req.app.state.settings
    idx = _load_avatar_index(req)
    fn = (idx.get(username) if username else "") or (idx.get(name) if name else "")
    if not fn or "\x00" in fn:
        raise HTTPException(404, "无头像")
    avatars_root = (settings.media_dir / "avatars").resolve()
    try:
        target = (avatars_root / fn).resolve()
        target.relative_to(avatars_root)
    except ValueError:
        raise HTTPException(403, "非法路径")
    if not target.is_file():
        raise HTTPException(404, "无头像")
    mime = _MEDIA_TYPES.get(target.suffix.lower(), "image/jpeg")
    return FileResponse(
        target,
        media_type=mime,
        headers={
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "private, max-age=86400",
        },
    )


@router.get("/media/{rel:path}")
def media_file(req: Request, rel: str):
    if "\x00" in rel:
        raise HTTPException(400, "非法路径")
    settings = req.app.state.settings
    root = settings.media_dir.resolve()
    try:
        target = (root / rel).resolve()
        resolved_rel = target.relative_to(root).as_posix()
    except ValueError:
        raise HTTPException(403, "非法路径")
    if not target.is_file():
        raise HTTPException(404, "媒体不存在")

    is_attachment = resolved_rel.startswith("file/")
    mime = (
        "application/octet-stream"
        if is_attachment
        else _MEDIA_TYPES.get(target.suffix.lower(), "application/octet-stream")
    )
    headers = {
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "private, max-age=31536000, immutable",
    }
    if is_attachment:
        headers["Content-Disposition"] = (
            f"attachment; filename*=UTF-8''{quote(target.name)}"
        )
    return FileResponse(target, media_type=mime, headers=headers)
