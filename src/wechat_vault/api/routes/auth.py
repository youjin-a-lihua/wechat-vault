"""Authentication, setup wizard, login, and session revocation routes."""

from __future__ import annotations

import asyncio
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse

from .. import auth as auth_mod

router = APIRouter()

WEB_DIR = Path(__file__).resolve().parent.parent.parent / "web"


@router.get("/login", response_class=HTMLResponse)
def login_page():
    f = WEB_DIR / "login.html"
    if not f.is_file():
        raise HTTPException(500, "Login page missing")
    return HTMLResponse(f.read_text(encoding="utf-8"), headers={"Cache-Control": "no-cache"})


@router.get("/api/auth")
def api_auth(req: Request):
    import ipaddress
    from ..app import client_ip

    mgr: auth_mod.AuthManager = req.app.state.auth
    settings = req.app.state.settings
    cip = client_ip(req, settings)
    is_loopback = False
    try:
        is_loopback = ipaddress.ip_address((cip or "").strip().split("%")[0]).is_loopback
    except ValueError:
        is_loopback = False
    can_skip = bool(mgr.uninitialized and (is_loopback or settings.allow_skip_setup))
    return {"enabled": mgr.enabled, "setup": mgr.uninitialized, "can_skip": can_skip}


@router.post("/api/setup")
async def api_setup(req: Request):
    from ..app import set_session_cookie

    mgr: auth_mod.AuthManager = req.app.state.auth
    if not mgr.uninitialized:
        return JSONResponse({"detail": "已设置过密码"}, status_code=409)
    try:
        body = await req.json()
    except Exception:
        body = {}
    if not isinstance(body, dict):
        body = {}
    pw = str(body.get("password") or "")
    if len(pw) < 8:
        return JSONResponse({"detail": "密码至少 8 位"}, status_code=400)
    if len(pw) > 512:
        return JSONResponse({"detail": "密码长度不能超过 512 位"}, status_code=400)
    try:
        token = await asyncio.to_thread(mgr.setup_password, pw)
    except RuntimeError:
        return JSONResponse({"detail": "已设置过密码"}, status_code=409)
    except OSError as exc:
        return JSONResponse(
            {"detail": f"无法写入配置文件：{exc}"}, status_code=500
        )
    resp = JSONResponse({"ok": True})
    set_session_cookie(resp, req, token, req.app.state.settings)
    return resp


@router.post("/api/setup/skip")
async def api_setup_skip(req: Request):
    import ipaddress
    from ..app import client_ip

    mgr: auth_mod.AuthManager = req.app.state.auth
    settings = req.app.state.settings
    cip = client_ip(req, settings)
    is_loopback = False
    try:
        is_loopback = ipaddress.ip_address((cip or "").strip().split("%")[0]).is_loopback
    except ValueError:
        is_loopback = False
    if not is_loopback and not settings.allow_skip_setup:
        return JSONResponse(
            {"detail": "仅允许本机回环地址跳过初始化，或显式设置 WV_ALLOW_SKIP_SETUP=1"},
            status_code=403,
        )
    if not mgr.uninitialized:
        return JSONResponse({"detail": "已初始化"}, status_code=409)
    try:
        await asyncio.to_thread(mgr.skip_setup)
    except RuntimeError:
        return JSONResponse({"detail": "已初始化"}, status_code=409)
    except OSError as exc:
        return JSONResponse(
            {"detail": f"无法写入配置文件：{exc}"}, status_code=500
        )
    return {"ok": True}


@router.post("/api/login")
async def api_login(req: Request):
    from ..app import client_ip, set_session_cookie

    mgr: auth_mod.AuthManager = req.app.state.auth
    settings = req.app.state.settings
    if not mgr.enabled:
        return {"ok": True, "auth_enabled": False}

    ip = client_ip(req, settings)
    locked, left = mgr.throttle.is_locked(ip)
    if locked:
        return JSONResponse(
            {"detail": f"尝试次数过多，请 {left} 秒后再试"}, status_code=429
        )

    try:
        body = await req.json()
    except Exception:
        body = {}
    if not isinstance(body, dict):
        body = {}
    pw = str(body.get("password") or "")
    if len(pw) > 512:
        return JSONResponse({"detail": "密码过长"}, status_code=400)

    ok_pw = await asyncio.to_thread(auth_mod.verify_password, pw, mgr.password_hash)
    if not ok_pw:
        remaining = mgr.throttle.record_fail(ip)
        return JSONResponse(
            {"detail": "密码错误", "left": remaining}, status_code=401
        )

    mgr.throttle.reset(ip)
    token = mgr.issue_token()
    resp = JSONResponse({"ok": True})
    set_session_cookie(resp, req, token, settings)
    return resp


@router.post("/api/logout")
async def api_logout(req: Request):
    mgr: auth_mod.AuthManager = req.app.state.auth
    try:
        body = await req.json()
    except Exception:
        body = {}
    kick_all = isinstance(body, dict) and bool(body.get("all"))
    token = req.cookies.get(auth_mod.COOKIE_NAME, "")
    mgr.revoke_token(token, kick_all=kick_all)
    resp = JSONResponse({"ok": True, "kick_all": kick_all})
    resp.delete_cookie(auth_mod.COOKIE_NAME, path="/")
    return resp
