"""Full-text & filter search routes."""

from __future__ import annotations

from fastapi import APIRouter, Query, Request

from ...db import queries as Q

router = APIRouter()


@router.get("/api/search")
def api_search(
    req: Request,
    q: str = Query(""),
    conv_id: int | None = Query(None),
    account_id: int | None = Query(None),
    types: str = Query(""),
    sender: str = Query(""),
    date_from: str = Query(""),
    date_to: str = Query(""),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
):
    settings = req.app.state.settings
    type_list = tuple(t.strip() for t in (types or "").split(",") if t.strip())
    return Q.search_messages(
        req.app.state.store,
        q=q,
        conv_id=conv_id,
        account_id=account_id,
        types=type_list,
        sender=sender,
        date_from=date_from,
        date_to=date_to,
        tz_offset=settings.tz_offset,
        limit=limit,
        offset=offset,
    )
