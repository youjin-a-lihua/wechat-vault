"""Admin, key management (with live Decrypt Judge), jobs, health, and WeChat runtime routes."""

from __future__ import annotations

import asyncio
import json
import math
import os
import re
import subprocess
import tempfile
import threading
from pathlib import Path
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import RedirectResponse

from ...crypto.key_daemon import STATUS_FILE as KEY_DAEMON_STATUS_FILE
from ...crypto.sqlcipher import (
    ALL_KEYS_FILE,
    PASSPHRASE_FILE,
    load_key_material,
    normalize_key_payload,
    probe_db_dir,
    save_key_material,
)
from ...db import queries as Q
from ...io_utils import mask_secret
from ...pipeline.sync import discover_wechat_accounts

router = APIRouter()
_INSTALL_LOCK = threading.Lock()
_MAX_KEY_UPLOAD_BYTES = 4 * 1024 * 1024
_MAX_SYNC_UPLOAD_BYTES = 2 * 1024 * 1024 * 1024


def _parse_json_or_text(val: Any) -> Any:
    if isinstance(val, dict):
        return val
    txt = str(val or "").strip()
    if txt.startswith("{"):
        try:
            return json.loads(txt)
        except ValueError as exc:
            raise HTTPException(400, f"JSON 格式错误：{exc}") from exc
    return txt


@router.get("/api/health/summary")
def api_health_summary(req: Request):
    return Q.get_health_summary(req.app.state.store, req.app.state.settings)


@router.get("/api/keys/status")
def api_keys_status(req: Request):
    settings = req.app.state.settings
    keys, passphrase_hex, err = load_key_material(settings.keys_dir)
    accounts = discover_wechat_accounts(settings.wechat_files_dir)
    pp_meta: dict[str, Any] = {}
    pp_file = settings.keys_dir / PASSPHRASE_FILE
    if pp_file.is_file():
        try:
            raw = json.loads(pp_file.read_text(encoding="utf-8"))
            pp_meta = {
                "wxid": raw.get("wxid", ""),
                "captured_at": raw.get("captured_at", ""),
                "source": raw.get("source", ""),
                "wechat_version": raw.get("wechat_version", ""),
            }
        except Exception:
            pass
    kd_status: dict[str, Any] = {}
    kd_file = settings.keys_dir / KEY_DAEMON_STATUS_FILE
    if kd_file.is_file():
        try:
            kd_status = json.loads(kd_file.read_text(encoding="utf-8"))
        except Exception:
            kd_status = {}
    return {
        "configured": not bool(err),
        "has_passphrase": bool(passphrase_hex),
        "passphrase_masked": mask_secret(passphrase_hex) if passphrase_hex else "",
        "passphrase_meta": pp_meta,
        "all_keys_count": len(keys),
        "has_all_keys": (settings.keys_dir / ALL_KEYS_FILE).is_file(),
        "key_daemon": kd_status,
        "discovered_accounts": [
            {"name": a["name"], "wxid": a["wxid"]} for a in accounts
        ],
    }


@router.post("/api/keys/upload")
async def api_keys_upload(req: Request):
    """Accept JSON `{input/passphrase}` or multipart file, run live Decrypt Judge, save 0600."""
    settings = req.app.state.settings
    ctype = (req.headers.get("content-type") or "").lower()
    raw_input: Any = None
    source_tag = "web"

    if "multipart/form-data" in ctype:
        form = await req.form()
        up = form.get("file")
        if isinstance(up, UploadFile) or hasattr(up, "read"):
            chunks: list[bytes] = []
            total_b = 0
            while True:
                chunk = await up.read(65536)
                if not chunk:
                    break
                total_b += len(chunk)
                if total_b > _MAX_KEY_UPLOAD_BYTES:
                    raise HTTPException(413, "密钥文件过大（上限 4 MB）")
                chunks.append(chunk)
            raw_bytes = b"".join(chunks)
            try:
                raw_input = json.loads(raw_bytes.decode("utf-8"))
            except ValueError:
                raw_input = raw_bytes.decode("utf-8", "replace").strip()
        elif form.get("input"):
            raw_input = _parse_json_or_text(form.get("input"))
    else:
        try:
            body = await req.json()
        except Exception:
            body = {}
        if isinstance(body, dict):
            source_tag = str(body.get("source") or "web")
            if "keys" in body:
                raw_input = body
            elif body.get("input"):
                raw_input = _parse_json_or_text(body["input"])
            elif body.get("passphrase"):
                raw_input = _parse_json_or_text(body["passphrase"])
            else:
                raw_input = body

    if not raw_input:
        raise HTTPException(400, "未提供密钥内容（64 位 hex passphrase 或 JSON）")

    try:
        bundle = normalize_key_payload(raw_input)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc

    passphrase = bundle["passphrase"]
    keys = bundle["keys"]
    universal = bundle["universal"]
    if not passphrase and not keys and not universal:
        raise HTTPException(400, "未在输入中识别到有效密钥")

    # Run Decrypt Judge against any discovered WeChat db_storage directories
    accounts = discover_wechat_accounts(settings.wechat_files_dir)
    judge_results: list[dict[str, Any]] = []
    verified_by_acct: dict[str, dict[str, dict[str, str]]] = {}
    any_dbs = False

    for acct in accounts:
        db_dir = acct["dir"] / "db_storage"
        dbs = list(db_dir.rglob("*.db"))
        if not dbs:
            continue
        any_dbs = True
        extras = [universal] if universal else []
        res = await asyncio.to_thread(
            probe_db_dir,
            db_dir,
            passphrase_hex=passphrase,
            keys=keys,
            extras=extras,
        )
        vkeys = res.get("verified_keys", {})
        if vkeys:
            verified_by_acct[acct["wxid"]] = vkeys
        judge_results.append(
            {
                "wxid": acct["wxid"],
                "ok": len(res["ok"]),
                "failed": len(res["failed"]),
                "skipped": len(res["skipped"]),
                "failed_files": res["failed"][:10],
            }
        )

    if any_dbs and not any(j["ok"] > 0 for j in judge_results):
        raise HTTPException(
            400,
            "解密裁判未通过：提供的密钥无法解开当前微信目录中的任何数据库",
        )

    meta = bundle.get("meta") or {}
    written: dict[str, str] = {}
    total_saved_keys = 0
    if any_dbs:
        if passphrase:
            written.update(
                save_key_material(
                    settings.keys_dir,
                    passphrase_hex=passphrase,
                    wxid=meta.get("wxid") or (accounts[0]["wxid"] if accounts else ""),
                    source=meta.get("source") or source_tag,
                    db_dir=meta.get("db_dir", ""),
                    wechat_version=meta.get("wechat_version", ""),
                    merge_keys=True,
                )
            )
        for acct_wxid, vkeys in verified_by_acct.items():
            w = save_key_material(
                settings.keys_dir,
                keys=vkeys,
                wxid=acct_wxid,
                source=meta.get("source") or source_tag,
                db_dir=meta.get("db_dir", ""),
                wechat_version=meta.get("wechat_version", ""),
                merge_keys=True,
            )
            written.update(w)
            total_saved_keys += len(vkeys)
    else:
        written = save_key_material(
            settings.keys_dir,
            passphrase_hex=passphrase,
            keys=keys if keys else None,
            wxid=meta.get("wxid") or "",
            source=meta.get("source") or source_tag,
            db_dir=meta.get("db_dir", ""),
            wechat_version=meta.get("wechat_version", ""),
            merge_keys=True,
        )
        total_saved_keys = len(keys)
    return {
        "ok": True,
        "verified": any_dbs,
        "written": list(written.keys()),
        "passphrase_masked": mask_secret(passphrase) if passphrase else "",
        "keys_count": total_saved_keys,
        "judge": judge_results,
    }


@router.get("/api/jobs")
def api_list_jobs(req: Request):
    with req.app.state.store.read_conn() as conn:
        rows = [
            dict(r)
            for r in conn.execute(
                "SELECT id, kind, status, phase, progress, message, result_json, error, started_at, finished_at "
                "FROM jobs ORDER BY started_at DESC LIMIT 30"
            )
        ]
    for r in rows:
        try:
            r["result"] = json.loads(r.pop("result_json") or "{}")
        except ValueError:
            r["result"] = {}
    return {"items": rows}


@router.get("/api/jobs/{job_id}")
def api_get_job(req: Request, job_id: str):
    with req.app.state.store.read_conn() as conn:
        row = conn.execute(
            "SELECT id, kind, status, phase, progress, message, result_json, error, started_at, finished_at "
            "FROM jobs WHERE id=?",
            (job_id,),
        ).fetchone()
    if not row:
        raise HTTPException(404, "Job not found")
    d = dict(row)
    try:
        d["result"] = json.loads(d.pop("result_json") or "{}")
    except ValueError:
        d["result"] = {}
    return d


@router.post("/api/jobs/sync")
async def api_trigger_sync(req: Request):
    engine = req.app.state.engine
    force = req.query_params.get("force") in ("1", "true")
    try:
        jid = await engine.submit_job(
            "sync", lambda cb: engine.run_full_sync_blocking(cb, force=force)
        )
    except RuntimeError as exc:
        raise HTTPException(409, str(exc)) from exc
    return {"ok": True, "job_id": jid}


@router.post("/api/jobs/import")
async def api_trigger_import(req: Request):
    engine = req.app.state.engine
    try:
        jid = await engine.submit_job("import", engine.run_import_blocking)
    except RuntimeError as exc:
        raise HTTPException(409, str(exc)) from exc
    return {"ok": True, "job_id": jid}


@router.post("/api/jobs/backup")
async def api_trigger_backup(req: Request):
    engine = req.app.state.engine
    try:
        jid = await engine.submit_job("backup", engine.run_backup_blocking)
    except RuntimeError as exc:
        raise HTTPException(409, str(exc)) from exc
    return {"ok": True, "job_id": jid}


@router.post("/api/jobs/migrate-v1")
async def api_trigger_migrate_v1(req: Request):
    engine = req.app.state.engine
    settings = req.app.state.settings
    try:
        body = await req.json()
    except Exception:
        body = {}
    if not isinstance(body, dict):
        body = {}
    raw_v1 = str(body.get("v1_db") or "").strip()
    data_root = settings.data_dir.resolve()
    v1_path = (data_root / raw_v1).resolve() if raw_v1 and not Path(raw_v1).is_absolute() else (
        Path(raw_v1).expanduser().resolve() if raw_v1 else (data_root / "vault.db").resolve()
    )
    try:
        v1_path.relative_to(data_root)
    except ValueError as exc:
        raise HTTPException(403, "仅允许迁移数据目录内的 v1 数据库") from exc
    if not v1_path.is_file():
        raise HTTPException(404, "v1 vault.db not found")
    try:
        jid = await engine.submit_job(
            "migrate-v1", lambda cb: engine.run_migrate_v1_blocking(v1_path, cb)
        )
    except RuntimeError as exc:
        raise HTTPException(409, str(exc)) from exc
    return {"ok": True, "job_id": jid}


@router.get("/api/raw-archives")
def api_raw_archives(req: Request):
    settings = req.app.state.settings
    with req.app.state.store.read_conn() as conn:
        gens = [
            dict(r)
            for r in conn.execute(
                "SELECT generation AS day, COUNT(*) AS n_files, COALESCE(SUM(size), 0) AS bytes "
                "FROM raw_archives GROUP BY generation ORDER BY generation DESC"
            )
        ]
    return {
        "enabled": settings.archive_raw,
        "root": str(settings.raw_snapshots_dir),
        "generations": gens,
    }


@router.get("/api/wechat/status")
def api_wechat_status(req: Request):
    settings = req.app.state.settings
    st_file = settings.wechat_status_file
    can_install = settings.wechat_ctl_script.is_file()
    if st_file.is_file():
        try:
            d = json.loads(st_file.read_text(encoding="utf-8"))
            if isinstance(d, dict):
                d.setdefault("can_install_local", can_install)
                d.setdefault("desktop_configured", bool(settings.wechat_desktop_port))
                return d
        except Exception:
            pass
    installed = (settings.data_dir / "wechat" / "opt" / "wechat" / "wechat").is_file()
    return {
        "phase": "idle",
        "percent": 0,
        "installed": installed,
        "can_install_local": can_install,
        "desktop_configured": bool(settings.wechat_desktop_port),
        "version": "",
        "message": (
            "桌面侧车文件已就绪（请确认侧车容器运行中）"
            if installed
            else "轻量核心模式：可选启用 Compose wechat 侧车容器"
        ),
    }


@router.post("/api/wechat/install")
def api_wechat_install(req: Request, background: BackgroundTasks):
    settings = req.app.state.settings
    ctl = settings.wechat_ctl_script
    if not ctl.is_file():
        raise HTTPException(400, "当前为轻量 Core 部署或运行时脚本未挂载")
    if not _INSTALL_LOCK.acquire(blocking=False):
        raise HTTPException(409, "微信安装任务正在进行中")

    def _run():
        try:
            subprocess.run(
                ["/bin/bash", str(ctl), "install"],
                timeout=3600,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except Exception:
            pass
        finally:
            _INSTALL_LOCK.release()

    background.add_task(_run)
    return {"ok": True, "msg": "已开始下载安装微信"}


@router.get("/wechat-desktop")
def wechat_desktop(req: Request):
    settings = req.app.state.settings
    host = req.url.hostname or "127.0.0.1"
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    scheme = "https" if (req.url.scheme == "https" or settings.cookie_secure) else "http"
    port = settings.wechat_desktop_https_port if scheme == "https" and hasattr(settings, "wechat_desktop_https_port") else settings.wechat_desktop_port
    return RedirectResponse(f"{scheme}://{host}:{port}/")


_RE_WXID_SAFE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")


def _validate_wxid_root(settings: Any, wxid: str) -> Path:
    clean = (wxid or "").strip()
    if not _RE_WXID_SAFE.match(clean) or clean in (".", "..") or ".." in clean:
        raise HTTPException(400, "非法的 wxid 目录名")
    base = settings.wechat_files_dir.resolve()
    target = (base / clean).resolve()
    try:
        target.relative_to(base)
    except ValueError as exc:
        raise HTTPException(400, "非法目录越界") from exc
    return target


def _validate_sync_rel_path(rel_path: str) -> str:
    if "\x00" in (rel_path or ""):
        raise HTTPException(400, "非法的相对路径")
    norm = (rel_path or "").replace("\\", "/").lstrip("/")
    parts = [p for p in norm.split("/") if p]
    if len(parts) < 2 or any(p in (".", "..") or ":" in p for p in parts):
        raise HTTPException(400, "非法的相对路径")
    if parts[0] not in ("db_storage", "msg"):
        raise HTTPException(400, "仅允许同步 db_storage/ 或 msg/ 下的文件")
    return "/".join(parts)


@router.get("/api/sync/remote-manifest")
def api_sync_remote_manifest(req: Request, wxid: str = Query(..., min_length=1)):
    """Return existing `{rel_path: {size, mtime}}` under `wechat_files/<wxid>/(db_storage|msg)`."""
    acct_dir = _validate_wxid_root(req.app.state.settings, wxid)
    files: dict[str, dict[str, int]] = {}
    for sub_name in ("db_storage", "msg"):
        sub_dir = acct_dir / sub_name
        if not sub_dir.is_dir():
            continue
        for p in sub_dir.rglob("*"):
            if not p.is_file():
                continue
            if sub_name == "db_storage" and not p.name.lower().endswith((".db", ".db-wal", ".db-shm")):
                continue
            try:
                st = p.stat()
            except OSError:
                continue
            rel = p.relative_to(acct_dir).as_posix()
            files[rel] = {"size": int(st.st_size), "mtime": int(st.st_mtime)}
    return {"wxid": wxid, "files": files}


@router.post("/api/sync/upload-file")
async def api_sync_upload_file(
    req: Request,
    wxid: str = Form(...),
    rel_path: str = Form(...),
    mtime: float | None = Form(None),
    file: UploadFile = ...,
):
    """Atomically receive an incremental `db_storage` or `msg` file from Windows `wv keymate`."""
    acct_dir = _validate_wxid_root(req.app.state.settings, wxid)
    clean_rel = _validate_sync_rel_path(rel_path)
    try:
        dst = (acct_dir / clean_rel).resolve()
        dst.relative_to(acct_dir)
    except ValueError as exc:
        raise HTTPException(400, "目标路径越界") from exc

    def _write_sync_tmp() -> int:
        # Written via sync chunks after reading in async loop
        return 0

    dst.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(dst.parent), prefix=f".{dst.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    total = 0
    try:
        with os.fdopen(fd, "wb") as out:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > _MAX_SYNC_UPLOAD_BYTES:
                    raise HTTPException(413, "单文件上传超过上限")
                await asyncio.to_thread(out.write, chunk)
        if dst.is_dir():
            raise HTTPException(400, "目标路径不能是目录")
        os.replace(tmp_path, dst)
        if mtime is not None and math.isfinite(float(mtime)) and 0 < float(mtime) < 4102444800:
            try:
                os.utime(dst, (float(mtime), float(mtime)))
            except (OSError, OverflowError, ValueError):
                pass
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise

    return {"ok": True, "rel_path": clean_rel, "size": total}
