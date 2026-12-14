"""Server-Sent Events (SSE) real-time notification endpoint."""

from __future__ import annotations

import asyncio
import json

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import StreamingResponse

router = APIRouter()
_MAX_SSE_SUBSCRIBERS = 64


@router.get("/api/events")
async def api_events(req: Request):
    engine = req.app.state.engine
    if len(engine.bus._subs) >= _MAX_SSE_SUBSCRIBERS:
        raise HTTPException(503, "SSE 连接数已达上限")

    async def event_stream():
        queue = engine.bus.subscribe()
        try:
            yield f"event: hello\ndata: {json.dumps({'ok': True})}\n\n"
            while True:
                if await req.is_disconnected():
                    break
                try:
                    msg = await asyncio.wait_for(queue.get(), timeout=20.0)
                    ev = msg["event"]
                    payload = json.dumps(msg["data"], ensure_ascii=False)
                    yield f"event: {ev}\ndata: {payload}\n\n"
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            engine.bus.unsubscribe(queue)

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
