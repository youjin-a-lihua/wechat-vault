"""Unified in-process asyncio task engine, file watchers, scheduler, and SSE event bus."""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import logging
import os
import time
import uuid
from pathlib import Path
from typing import Any, Callable

from ..config import Settings
from ..db.migrate_v1 import migrate_v1_db
from ..db.store import VaultStore
from .importer import scan_inbox
from .media import sync_all_media
from .raw_archive import backup_cold, ingest_raw
from .sync import compute_db_fingerprint, sync_all_accounts

log = logging.getLogger(__name__)


class EventBus:
    """In-process fan-out SSE broadcaster."""

    def __init__(self) -> None:
        self._subs: set[asyncio.Queue[dict[str, Any]]] = set()
        self._loop: asyncio.AbstractEventLoop | None = None

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=64)
        self._subs.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue[dict[str, Any]]) -> None:
        self._subs.discard(q)

    def publish(self, event: str, data: dict[str, Any]) -> None:
        msg = {"event": event, "data": data}
        if self._loop and self._loop.is_running():
            self._loop.call_soon_threadsafe(self._dispatch, msg)
        else:
            self._dispatch(msg)

    def _dispatch(self, msg: dict[str, Any]) -> None:
        for q in list(self._subs):
            try:
                if q.full():
                    q.get_nowait()
                q.put_nowait(msg)
            except asyncio.QueueFull:
                pass


class VaultEngine:
    """Single-process coordinator for sync, import, backup, migration & SSE notifications."""

    def __init__(self, settings: Settings, store: VaultStore) -> None:
        self.settings = settings
        self.store = store
        self.bus = EventBus()
        self._job_lock = asyncio.Lock()
        self._tasks: list[asyncio.Task] = []
        self._job_tasks: set[asyncio.Task] = set()
        self._job_events: dict[str, asyncio.Event] = {}
        self._stop_event = asyncio.Event()
        self._active_job_id: str | None = None

    async def start(self) -> None:
        self.bus.bind_loop(asyncio.get_running_loop())
        self._stop_event.clear()
        now = int(time.time())
        with self.store.write_conn() as conn:
            conn.execute(
                "UPDATE jobs SET status='failed', phase='interrupted', "
                "message='因服务重启而中断', error='interrupted_by_restart', finished_at=? "
                "WHERE status='running'",
                (now,),
            )
        if self.settings.autosync_enabled:
            self._tasks.append(asyncio.create_task(self._wechat_watcher_loop()))
            self._tasks.append(asyncio.create_task(self._inbox_watcher_loop()))
        if self.settings.backup_hour is not None:
            self._tasks.append(asyncio.create_task(self._daily_backup_loop()))
        log.info(
            "VaultEngine started (autosync=%s, backup_hour=%s)",
            self.settings.autosync_enabled,
            self.settings.backup_hour,
        )

    async def stop(self) -> None:
        self._stop_event.set()
        for t in self._tasks:
            t.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()
        running_jobs = list(self._job_tasks)
        for jt in running_jobs:
            jt.cancel()
        if running_jobs:
            await asyncio.gather(*running_jobs, return_exceptions=True)
        self._job_tasks.clear()
        log.info("VaultEngine stopped")

    def is_busy(self) -> bool:
        return self._job_lock.locked()

    def active_job_id(self) -> str | None:
        return self._active_job_id

    def _upsert_job(
        self,
        job_id: str,
        kind: str,
        status: str,
        *,
        phase: str = "",
        progress: int = 0,
        message: str = "",
        result: dict[str, Any] | None = None,
        error: str = "",
        started_at: int | None = None,
        finished_at: int | None = None,
    ) -> None:
        with self.store.write_conn() as conn:
            conn.execute(
                "INSERT INTO jobs(id, kind, status, phase, progress, message, result_json, error, started_at, finished_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET "
                "status=excluded.status, phase=excluded.phase, progress=excluded.progress, "
                "message=excluded.message, result_json=excluded.result_json, error=excluded.error, "
                "finished_at=excluded.finished_at",
                (
                    job_id,
                    kind,
                    status,
                    phase,
                    progress,
                    message,
                    json.dumps(result or {}, ensure_ascii=False),
                    error,
                    started_at or int(time.time()),
                    finished_at,
                ),
            )
        self.bus.publish(
            "job_update",
            {
                "id": job_id,
                "kind": kind,
                "status": status,
                "phase": phase,
                "progress": progress,
                "message": message,
                "error": error,
            },
        )

    async def submit_job(
        self, kind: str, fn: Callable[[Callable[[int, str], None]], dict[str, Any]]
    ) -> str:
        """Queue or start an exclusive background job; raises RuntimeError if busy."""
        if self._job_lock.locked():
            raise RuntimeError("Another sync/backup/import job is already running")

        job_id = uuid.uuid4().hex[:12]
        started = int(time.time())
        done_evt = asyncio.Event()
        self._job_events[job_id] = done_evt
        self._upsert_job(
            job_id, kind, "running", phase="starting", progress=0, message="Starting", started_at=started
        )

        async def _runner() -> None:
            try:
                async with self._job_lock:
                    self._active_job_id = job_id

                    def _cb(pct: int, msg: str) -> None:
                        self._upsert_job(
                            job_id,
                            kind,
                            "running",
                            phase=kind,
                            progress=pct,
                            message=msg,
                            started_at=started,
                        )

                    try:
                        res = await asyncio.to_thread(fn, _cb)
                        status = "done"
                        phase = "done"
                        msg = "Completed"
                        err_txt = ""
                        if isinstance(res, dict):
                            if res.get("skipped") and not res.get("db_snapshot") and not res.get("sync"):
                                status = "skipped"
                                phase = "skipped"
                                msg = str(res["skipped"])
                            else:
                                errs: list[str] = []
                                if res.get("error"):
                                    errs.append(str(res["error"]))
                                if isinstance(res.get("sync"), dict) and res["sync"].get("error"):
                                    errs.append(str(res["sync"]["error"]))
                                if isinstance(res.get("media"), dict) and res["media"].get("error"):
                                    errs.append(str(res["media"]["error"]))
                                if isinstance(res.get("raw"), dict) and res["raw"].get("errors"):
                                    errs.append(f"raw archive errors: {len(res['raw']['errors'])}")
                                if isinstance(res.get("inbox"), dict) and res["inbox"].get("errors"):
                                    errs.append(f"inbox errors: {len(res['inbox']['errors'])}")
                                mirror_err = int((res.get("mirror") or {}).get("errors", 0) or 0)
                                if res.get("partial") or mirror_err > 0:
                                    if not errs and mirror_err > 0:
                                        errs.append(f"冷备镜像有 {mirror_err} 个文件失败")
                                if errs:
                                    status = "partial"
                                    phase = "partial"
                                    err_txt = "; ".join(errs)
                                    msg = err_txt[:240]
                        self._upsert_job(
                            job_id,
                            kind,
                            status,
                            phase=phase,
                            progress=100,
                            message=msg,
                            result=res,
                            error=err_txt,
                            started_at=started,
                            finished_at=int(time.time()),
                        )
                        if status in ("done", "partial"):
                            self.bus.publish("data_updated", {"kind": kind, "job_id": job_id})
                    except asyncio.CancelledError:
                        self._upsert_job(
                            job_id,
                            kind,
                            "failed",
                            phase="interrupted",
                            progress=100,
                            message="因服务停止而中断",
                            error="interrupted_by_shutdown",
                            started_at=started,
                            finished_at=int(time.time()),
                        )
                        raise
                    except Exception as exc:
                        log.exception("Job %s (%s) failed", job_id, kind)
                        self._upsert_job(
                            job_id,
                            kind,
                            "failed",
                            phase="error",
                            progress=100,
                            message=str(exc),
                            error=str(exc),
                            started_at=started,
                            finished_at=int(time.time()),
                        )
                    finally:
                        self._active_job_id = None
            finally:
                done_evt.set()
                self._job_events.pop(job_id, None)

        task = asyncio.create_task(_runner())
        self._job_tasks.add(task)
        task.add_done_callback(self._job_tasks.discard)
        return job_id

    async def wait_job(self, job_id: str) -> None:
        """Wait until the given background job finishes."""
        evt = self._job_events.get(job_id)
        if evt is not None:
            await evt.wait()

    def run_full_sync_blocking(
        self, progress_cb: Callable[[int, str], None] | None = None, *, force: bool = False
    ) -> dict[str, Any]:
        if progress_cb:
            progress_cb(5, "Syncing WeChat databases")
        sync_res = sync_all_accounts(
            self.settings, self.store, force_decrypt=force, progress_cb=progress_cb
        )
        msgs_inserted = int(sync_res.get("inserted", 0) or 0)
        try:
            last_media_ts = int(self.store.get_sync_state("last_media_sync_ts", "0") or 0)
        except ValueError:
            last_media_ts = 0
        now_ts = int(time.time())
        if force or msgs_inserted > 0 or (now_ts - last_media_ts >= 1800):
            if progress_cb:
                progress_cb(60, "Syncing media & attachments")
            media_res = sync_all_media(
                self.settings, self.store, force=force, progress_cb=progress_cb
            )
            self.store.set_sync_state("last_media_sync_ts", str(now_ts))
        else:
            media_res = {"skipped": True, "reason": "no_new_messages_within_30m"}
        if progress_cb:
            progress_cb(94, "Scanning inbox")
        inbox_res = scan_inbox(
            self.settings.inbox_dir,
            self.store,
            tz_offset=self.settings.tz_offset,
            media_dir=self.settings.media_dir,
        )
        raw_res: dict[str, Any] = {}
        if self.settings.archive_raw:
            raw_res = ingest_raw(
                self.settings.raw_inbox_dir,
                self.settings.raw_snapshots_dir,
                self.store,
                tz_offset=self.settings.tz_offset,
            )
        return {
            "sync": sync_res,
            "media": media_res,
            "inbox": inbox_res,
            "raw": raw_res,
        }

    def run_import_blocking(
        self, progress_cb: Callable[[int, str], None] | None = None
    ) -> dict[str, Any]:
        if progress_cb:
            progress_cb(20, "Scanning inbox exports")
        inbox_res = scan_inbox(
            self.settings.inbox_dir,
            self.store,
            tz_offset=self.settings.tz_offset,
            media_dir=self.settings.media_dir,
        )
        raw_res = {}
        if self.settings.archive_raw:
            if progress_cb:
                progress_cb(70, "Archiving raw backups")
            raw_res = ingest_raw(
                self.settings.raw_inbox_dir,
                self.settings.raw_snapshots_dir,
                self.store,
                tz_offset=self.settings.tz_offset,
            )
        return {"inbox": inbox_res, "raw": raw_res}

    def run_backup_blocking(
        self, progress_cb: Callable[[int, str], None] | None = None
    ) -> dict[str, Any]:
        if progress_cb:
            progress_cb(30, "Creating SQLite Online Backup snapshot")
        return backup_cold(self.store, self.settings)

    def run_migrate_v1_blocking(
        self, v1_db_path: Path, progress_cb: Callable[[int, str], None] | None = None
    ) -> dict[str, Any]:
        return migrate_v1_db(v1_db_path, self.store, progress_cb=progress_cb)

    def _wechat_and_keys_fingerprint(self) -> str:
        db_fp = compute_db_fingerprint(self.settings.wechat_files_dir)
        if not db_fp:
            return ""
        key_parts: list[str] = [db_fp]
        for fname in ("all_keys.json", "passphrase.json"):
            kp = self.settings.keys_dir / fname
            try:
                st = kp.stat()
                key_parts.append(f"{fname}:{st.st_size}:{st.st_mtime_ns}")
            except OSError:
                key_parts.append(f"{fname}:missing")
        return "|".join(key_parts)

    async def _wechat_watcher_loop(self) -> None:
        last_fp = self.store.get_sync_state("wechat_fp", "") or ""
        last_err_fp = ""
        backoff_sec = 0.0
        next_retry_ts = 0.0
        while not self._stop_event.is_set():
            try:
                await asyncio.sleep(self.settings.autosync_poll_sec)
                if self._stop_event.is_set():
                    break
                cur = await asyncio.to_thread(self._wechat_and_keys_fingerprint)
                if not cur or cur == last_fp:
                    continue
                if cur == last_err_fp and time.monotonic() < next_retry_ts:
                    continue
                if self.settings.autosync_stable_sec > 0:
                    await asyncio.sleep(self.settings.autosync_stable_sec)
                    cur2 = await asyncio.to_thread(self._wechat_and_keys_fingerprint)
                    if cur2 != cur:
                        continue
                if self._job_lock.locked():
                    continue
                jid = await self.submit_job("sync", self.run_full_sync_blocking)
                await self.wait_job(jid)
                if self._stop_event.is_set():
                    break
                with self.store.read_conn() as conn:
                    row = conn.execute(
                        "SELECT status, result_json FROM jobs WHERE id=?", (jid,)
                    ).fetchone()
                if row and row["status"] == "done":
                    res = json.loads(row["result_json"] or "{}")
                    if not res.get("sync", {}).get("error"):
                        last_fp = cur
                        last_err_fp = ""
                        backoff_sec = 0.0
                        next_retry_ts = 0.0
                        self.store.set_sync_state("wechat_fp", last_fp)
                    else:
                        last_err_fp = cur
                        backoff_sec = 60.0 if backoff_sec <= 0 else min(300.0, backoff_sec * 2)
                        next_retry_ts = time.monotonic() + backoff_sec
                else:
                    last_err_fp = cur
                    backoff_sec = 60.0 if backoff_sec <= 0 else min(300.0, backoff_sec * 2)
                    next_retry_ts = time.monotonic() + backoff_sec
            except asyncio.CancelledError:
                break
            except Exception as exc:
                log.warning("WeChat watcher iteration error: %s", exc)

    def _inbox_fingerprint(self) -> str:
        parts: list[str] = []
        if not self.settings.inbox_dir.is_dir():
            return ""
        for root, _dirs, fns in os.walk(self.settings.inbox_dir, followlinks=False):
            for fn in sorted(fns):
                if fn.startswith((".", "~$", "_")):
                    continue
                p = Path(root) / fn
                try:
                    st = p.stat()
                except OSError:
                    continue
                parts.append(f"{p}:{st.st_size}:{st.st_mtime_ns}")
        return "|".join(parts)

    async def _inbox_watcher_loop(self) -> None:
        last_fp = self.store.get_sync_state("inbox_fp", "") or ""
        while not self._stop_event.is_set():
            try:
                await asyncio.sleep(self.settings.inbox_poll_sec)
                if self._stop_event.is_set():
                    break
                cur = await asyncio.to_thread(self._inbox_fingerprint)
                if not cur or cur == last_fp:
                    continue
                if self.settings.autosync_stable_sec > 0:
                    await asyncio.sleep(self.settings.autosync_stable_sec)
                    cur2 = await asyncio.to_thread(self._inbox_fingerprint)
                    if cur2 != cur:
                        continue
                if self._job_lock.locked():
                    continue
                jid = await self.submit_job("import", self.run_import_blocking)
                await self.wait_job(jid)
                if self._stop_event.is_set():
                    break
                with self.store.read_conn() as conn:
                    row = conn.execute("SELECT status FROM jobs WHERE id=?", (jid,)).fetchone()
                if row and row["status"] == "done":
                    last_fp = cur
                    self.store.set_sync_state("inbox_fp", last_fp)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                log.warning("Inbox watcher iteration error: %s", exc)

    async def _daily_backup_loop(self) -> None:
        last_day = self.store.get_sync_state("last_backup_day", "") or ""
        while not self._stop_event.is_set():
            try:
                await asyncio.sleep(60)
                if self._stop_event.is_set():
                    break
                target_hour = self.settings.backup_hour
                if target_hour is None or not self.settings.sync_cold or not self.settings.cold_dir:
                    continue
                now = dt.datetime.now(self.settings.tz())
                day_str = now.strftime("%Y-%m-%d")
                if now.hour >= int(target_hour) and last_day != day_str and not self._job_lock.locked():
                    jid = await self.submit_job("backup", self.run_backup_blocking)
                    await self.wait_job(jid)
                    if self._stop_event.is_set():
                        break
                    with self.store.read_conn() as conn:
                        row = conn.execute("SELECT status FROM jobs WHERE id=?", (jid,)).fetchone()
                    if row and row["status"] == "done":
                        last_day = day_str
                        self.store.set_sync_state("last_backup_day", last_day)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                log.warning("Daily backup scheduler error: %s", exc)
