"""Chat browsing, accounts, conversations, messages, locate, calendar, and stats routes."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, Request

from ...db import queries as Q

router = APIRouter()


@router.get("/api/status")
def api_status(req: Request):
    store = req.app.state.store
    engine = req.app.state.engine
    st = Q.get_status(store)
    st["busy"] = engine.is_busy()
    st["active_job_id"] = engine.active_job_id()
    return st


@router.get("/api/accounts")
def api_accounts(req: Request):
    return Q.list_accounts(req.app.state.store)


@router.get("/api/conversations")
def api_conversations(
    req: Request,
    q: str = Query(""),
    account_id: int | None = Query(None),
    group_filter: str = Query(""),
    sort: str = Query("recent"),
    limit: int = Query(500, ge=1, le=5000),
    offset: int = Query(0, ge=0),
):
    return Q.list_conversations(
        req.app.state.store,
        q=q,
        account_id=account_id,
        group_filter=group_filter,
        sort=sort,
        limit=limit,
        offset=offset,
    )


@router.get("/api/messages")
def api_messages(
    req: Request,
    conv_id: int = Query(...),
    offset: int = Query(0, ge=0),
    limit: int = Query(200, ge=1, le=2000),
    order: str = Query("desc"),
    type: str = Query(""),
):
    return Q.get_messages(
        req.app.state.store, conv_id, limit=limit, offset=offset, order=order, msg_type=type
    )


@router.get("/api/media/gallery")
def api_media_gallery(
    req: Request,
    conv_id: int | None = Query(None),
    account_id: int | None = Query(None),
    kind: str = Query("image"),
    limit: int = Query(120, ge=1, le=500),
    offset: int = Query(0, ge=0),
):
    return Q.list_media_gallery(
        req.app.state.store,
        conv_id=conv_id,
        account_id=account_id,
        kind=kind,
        limit=limit,
        offset=offset,
    )


@router.get("/api/locate")
def api_locate(
    req: Request,
    conv_id: int = Query(...),
    date: str = Query(""),
    ts: int = Query(0),
    msg_id: int = Query(0),
):
    settings = req.app.state.settings
    try:
        return Q.locate_message(
            req.app.state.store,
            conv_id,
            date=date,
            ts=ts,
            msg_id=msg_id,
            tz_offset=settings.tz_offset,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.get("/api/calendar")
def api_calendar(
    req: Request,
    conv_id: int | None = Query(None),
    account_id: int | None = Query(None),
    limit: int = Query(4000, ge=1, le=20000),
):
    settings = req.app.state.settings
    return Q.get_calendar(
        req.app.state.store,
        conv_id=conv_id,
        account_id=account_id,
        tz_offset=settings.tz_offset,
        limit=limit,
    )


@router.get("/api/stats")
def api_stats(
    req: Request,
    conv_id: int | None = Query(None),
    account_id: int | None = Query(None),
):
    settings = req.app.state.settings
    return Q.get_stats(
        req.app.state.store,
        conv_id=conv_id,
        account_id=account_id,
        tz_offset=settings.tz_offset,
    )
