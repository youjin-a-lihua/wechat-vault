"""FastAPI application factory, security middleware, and static web asset mounting."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from ..config import Settings
from ..db.store import VaultStore
from ..pipeline.engine import VaultEngine
from . import auth as auth_mod
from .routes import admin, auth as auth_routes, chat, events, export, media, search

log = logging.getLogger(__name__)

WEB_DIR = Path(__file__).resolve().parent.parent / "web"

PUBLIC_PATHS = {
    "/login",
    "/css/login.css",
    "/css/tokens.css",
    "/api/login",
    "/api/auth",
    "/api/setup",
    "/api/setup/skip",
    "/healthz",
    "/favicon.ico",
    "/icon.svg",
    "/manifest.webmanifest",
    "/sw.js",
}


def client_ip(req: Request, settings: Settings) -> str:
    peer = (req.client.host if req.client else "") or ""
    if not settings.trust_proxy:
        return peer
    xff = req.headers.get("x-forwarded-for", "")
    if xff:
        hops = [p.strip() for p in xff.split(",") if p.strip()]
        if hops:
            return hops[-1]
    real = req.headers.get("x-real-ip", "").strip()
    return real or peer


def cookie_secure(req: Request, settings: Settings) -> bool:
    if settings.cookie_secure:
        return True
    if req.url.scheme == "https":
        return True
    if settings.trust_proxy:
        xfp = req.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
        if xfp == "https":
            return True
    return False


def set_session_cookie(resp, req: Request, token: str, settings: Settings) -> None:
    resp.set_cookie(
        auth_mod.COOKIE_NAME,
        token,
        max_age=settings.token_ttl_seconds(),
        httponly=True,
        samesite="lax",
        path="/",
        secure=cookie_secure(req, settings),
    )


def check_csrf_origin(req: Request) -> bool:
    """Strict Origin/Referer netloc comparison on state-changing requests."""
    origin = req.headers.get("origin") or req.headers.get("referer")
    if not origin:
        return True
    host = (req.headers.get("host") or "").strip().lower()
    if not host:
        return False
    try:
        parsed = urlparse(origin)
    except ValueError:
        return False
    if parsed.scheme not in ("http", "https"):
        return False
    return (parsed.netloc or "").strip().lower() == host


def create_app(
    settings: Settings,
    *,
    store: VaultStore | None = None,
    engine: VaultEngine | None = None,
) -> FastAPI:
    """Build and configure FastAPI app with store, auth manager, engine & routes."""
    settings.ensure_dirs()
    vault_store = store or VaultStore(settings.db_path)
    vault_engine = engine or VaultEngine(settings, vault_store)
    auth_mgr = auth_mod.AuthManager(settings)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        await vault_engine.start()
        try:
            yield
        finally:
            await vault_engine.stop()

    app = FastAPI(
        title="WeChat Vault v2",
        version="2.0.0",
        docs_url=None,
        redoc_url=None,
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.store = vault_store
    app.state.engine = vault_engine
    app.state.auth = auth_mgr

    @app.middleware("http")
    async def security_and_auth_middleware(req: Request, call_next):
        path = req.url.path

        if path == "/healthz":
            ok, detail = vault_store.health_check()
            code = 200 if ok else 503
            resp = JSONResponse(
                {"ok": ok, "db": detail, "version": "2.0.0"}, status_code=code
            )
            resp.headers["X-Content-Type-Options"] = "nosniff"
            return resp

        # Strict CSRF check on all state-changing HTTP methods
        if req.method in ("POST", "PUT", "DELETE", "PATCH"):
            if not check_csrf_origin(req):
                return JSONResponse(
                    {"detail": "请求来源不允许（CSRF 校验失败）"}, status_code=403
                )

        uninit = auth_mgr.uninitialized
        cip = client_ip(req, settings)

        if settings.allow_cidrs and not auth_mod.ip_in_any(cip, settings.allow_cidrs):
            return JSONResponse(
                {"detail": "当前网络不在允许范围内"}, status_code=403
            )

        if uninit:
            if path in PUBLIC_PATHS:
                resp = await call_next(req)
                resp.headers.setdefault("X-Content-Type-Options", "nosniff")
                resp.headers.setdefault("Referrer-Policy", "same-origin")
                return resp
            if path.startswith("/api/"):
                return JSONResponse(
                    {"detail": "需要先设置访问密码", "setup": True}, status_code=401
                )
            return RedirectResponse("/login", status_code=302)

        if not auth_mgr.enabled or path in PUBLIC_PATHS:
            resp = await call_next(req)
            resp.headers.setdefault("X-Content-Type-Options", "nosniff")
            resp.headers.setdefault("Referrer-Policy", "same-origin")
            return resp

        token = req.cookies.get(auth_mod.COOKIE_NAME, "")
        if auth_mgr.verify_session(token):
            resp = await call_next(req)
            if path != "/api/logout" and auth_mgr.should_renew(token):
                set_session_cookie(resp, req, auth_mgr.issue_token(), settings)
            resp.headers.setdefault("X-Content-Type-Options", "nosniff")
            resp.headers.setdefault("Referrer-Policy", "same-origin")
            return resp

        if path.startswith("/api/"):
            return JSONResponse({"detail": "未登录", "auth": True}, status_code=401)
        return RedirectResponse("/login", status_code=302)

    app.include_router(auth_routes.router)
    app.include_router(chat.router)
    app.include_router(search.router)
    app.include_router(export.router)
    app.include_router(media.router)
    app.include_router(admin.router)
    app.include_router(events.router)

    @app.get("/", response_class=HTMLResponse)
    def index_page():
        f = WEB_DIR / "index.html"
        if not f.is_file():
            raise HTTPException(500, "Frontend index missing")
        return HTMLResponse(
            f.read_text(encoding="utf-8"), headers={"Cache-Control": "no-cache"}
        )

    @app.get("/sw.js")
    def sw_js():
        f = WEB_DIR / "sw.js"
        if not f.is_file():
            raise HTTPException(404, "not found")
        return FileResponse(
            f,
            media_type="application/javascript",
            headers={"Cache-Control": "no-cache, no-store, must-revalidate"},
        )

    @app.get("/manifest.webmanifest")
    def manifest_file():
        f = WEB_DIR / "manifest.webmanifest"
        if not f.is_file():
            raise HTTPException(404, "not found")
        return FileResponse(f, media_type="application/manifest+json")

    @app.get("/icon.svg")
    @app.get("/favicon.ico")
    def icon_file():
        f = WEB_DIR / "icon.svg"
        if not f.is_file():
            raise HTTPException(404, "not found")
        return FileResponse(f, media_type="image/svg+xml")

    if (WEB_DIR / "css").is_dir():
        app.mount("/css", StaticFiles(directory=str(WEB_DIR / "css")), name="css")
    if (WEB_DIR / "js").is_dir():
        app.mount("/js", StaticFiles(directory=str(WEB_DIR / "js")), name="js")

    return app
