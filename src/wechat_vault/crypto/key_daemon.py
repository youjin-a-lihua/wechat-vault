"""Background auto key-capture daemon for WeChat Desktop sidecar & local hosts."""

from __future__ import annotations

import logging
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..config import Settings
from ..io_utils import atomic_write_json
from .key_scanner import (
    extract_keys_from_process,
    find_wechat_pids,
    index_db_storage,
    verify_enc_key_page0,
    verify_passphrase_page0,
)
from .sqlcipher import (
    ALL_KEYS_FILE,
    PASSPHRASE_FILE,
    load_key_material,
    save_key_material,
)

log = logging.getLogger(__name__)

STATUS_FILE = "key_daemon_status.json"


def _chown_if_root(path: Path) -> None:
    """When running as root (for CAP_SYS_PTRACE), align file ownership to PUID/PGID."""
    geteuid = getattr(os, "geteuid", None)
    chown = getattr(os, "chown", None)
    if geteuid is None or chown is None or geteuid() != 0:
        return
    try:
        uid = int(os.environ.get("PUID", "1000") or "1000")
        gid = int(os.environ.get("PGID", "1001") or "1001")
    except ValueError:
        return
    try:
        if path.exists():
            chown(path, uid, gid)
    except OSError:
        pass


def _write_status(
    keys_dir: Path,
    *,
    phase: str,
    wxid: str = "",
    matched_dbs: int = 0,
    total_dbs: int = 0,
    pids: list[int] | None = None,
    message: str = "",
) -> None:
    keys_dir.mkdir(parents=True, exist_ok=True)
    _chown_if_root(keys_dir)
    doc = {
        "phase": phase,
        "wxid": wxid,
        "matched_dbs": int(matched_dbs),
        "total_dbs": int(total_dbs),
        "pids": [int(p) for p in (pids or [])],
        "updated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "message": message,
    }
    st_file = keys_dir / STATUS_FILE
    atomic_write_json(st_file, doc, mode=0o644)
    _chown_if_root(st_file)


def _discover_db_dirs(wechat_files_dir: Path) -> list[tuple[str, Path]]:
    if not wechat_files_dir.is_dir():
        return []
    found: list[tuple[str, Path]] = []
    for entry in sorted(wechat_files_dir.iterdir()):
        db_dir = entry / "db_storage"
        if entry.is_dir() and db_dir.is_dir():
            found.append((entry.name, db_dir))
    return found


def run_key_daemon_once(settings: Settings) -> dict[str, Any]:
    """Perform one probe/scan cycle and update status file (never logs plaintext keys)."""
    accounts = _discover_db_dirs(settings.wechat_files_dir)
    if not accounts:
        _write_status(
            settings.keys_dir,
            phase="waiting_login",
            message="等待微信登录生成 db_storage 目录",
        )
        return {"phase": "waiting_login", "matched_dbs": 0, "total_dbs": 0}

    existing_keys, passphrase_hex, _ = load_key_material(settings.keys_dir)
    pids = find_wechat_pids()

    all_targets = []
    acct_names: list[str] = []
    for acct_name, db_dir in accounts:
        tlist = index_db_storage(db_dir)
        if tlist:
            acct_names.append(acct_name)
            all_targets.append((acct_name, db_dir, tlist))

    total_dbs = sum(len(tlist) for _, _, tlist in all_targets)
    if total_dbs == 0:
        _write_status(
            settings.keys_dir,
            phase="waiting_login",
            pids=pids,
            message="已发现账号目录，等待加密数据库生成",
        )
        return {"phase": "waiting_login", "matched_dbs": 0, "total_dbs": 0}

    # Check how many DBs are already unlocked by stored keys (with Decrypt Judge verification)
    already_ok = 0
    missing_acct = []
    for acct_name, db_dir, tlist in all_targets:
        acct_missing = False
        for t in tlist:
            prev = existing_keys.get(t.rel_path)
            ok_key = False
            if isinstance(prev, dict) and prev.get("salt") == t.salt_hex:
                ek = str(prev.get("enc_key") or "").strip().lower()
                if ek and verify_enc_key_page0(t.page0, ek):
                    ok_key = True
            if not ok_key and passphrase_hex:
                if verify_passphrase_page0(t.page0, passphrase_hex):
                    ok_key = True
            if ok_key:
                already_ok += 1
            else:
                acct_missing = True
        if acct_missing:
            missing_acct.append((acct_name, db_dir, tlist))

    wxid_label = acct_names[0] if acct_names else ""
    if not missing_acct and already_ok >= total_dbs:
        _write_status(
            settings.keys_dir,
            phase="ready",
            wxid=wxid_label,
            matched_dbs=already_ok,
            total_dbs=total_dbs,
            pids=pids,
            message=f"密钥已就绪 ({already_ok}/{total_dbs})",
        )
        return {"phase": "ready", "matched_dbs": already_ok, "total_dbs": total_dbs}

    if not pids:
        _write_status(
            settings.keys_dir,
            phase="waiting_process",
            wxid=wxid_label,
            matched_dbs=already_ok,
            total_dbs=total_dbs,
            pids=[],
            message="未检测到运行中的微信进程，等待扫码登录后自动提取密钥",
        )
        return {"phase": "waiting_process", "matched_dbs": already_ok, "total_dbs": total_dbs}

    merged_keys: dict[str, dict[str, str]] = {
        k: dict(v) for k, v in existing_keys.items() if isinstance(v, dict)
    }
    _write_status(
        settings.keys_dir,
        phase="scanning",
        wxid=wxid_label,
        matched_dbs=already_ok,
        total_dbs=total_dbs,
        pids=pids,
        message=f"正在从微信进程内存扫描并验真密钥 ({already_ok}/{total_dbs})…",
    )

    last_db_dir = ""
    for acct_name, db_dir, _tlist in missing_acct:
        last_db_dir = str(db_dir)
        res = extract_keys_from_process(
            db_dir, pids=pids, existing_keys=merged_keys
        )
        if res.get("keys"):
            for rel, ent in res["keys"].items():
                merged_keys[rel] = {
                    "enc_key": str(ent["enc_key"]),
                    "salt": str(ent["salt"]),
                    "size_mb": str(ent.get("size_mb", "")),
                }

    new_matched = sum(
        1
        for _acct, _db, tlist in all_targets
        for t in tlist
        if isinstance(merged_keys.get(t.rel_path), dict)
        and merged_keys[t.rel_path].get("salt") == t.salt_hex
    )
    if merged_keys and new_matched > already_ok:
        written = save_key_material(
            settings.keys_dir,
            keys=merged_keys,
            wxid=wxid_label,
            source="auto-sidecar",
            db_dir=last_db_dir,
            merge_keys=True,
        )
        for p_str in written.values():
            _chown_if_root(Path(p_str))
        log.info("Auto-captured verified keys: %d/%d DBs", new_matched, total_dbs)

    phase = "ready" if new_matched > 0 else "waiting_unlock"
    msg = (
        f"自动提取并验真 {new_matched}/{total_dbs} 个数据库密钥"
        if new_matched > 0
        else "已扫描微信进程但暂未匹配到密钥（请确认已完成扫码登录并进入主界面）"
    )
    _write_status(
        settings.keys_dir,
        phase=phase,
        wxid=wxid_label,
        matched_dbs=new_matched,
        total_dbs=total_dbs,
        pids=pids,
        message=msg,
    )
    return {
        "phase": phase,
        "wxid": wxid_label,
        "matched_dbs": new_matched,
        "total_dbs": total_dbs,
        "keys_file": str(settings.keys_dir / ALL_KEYS_FILE),
        "has_passphrase": (settings.keys_dir / PASSPHRASE_FILE).is_file(),
    }


def run_key_daemon(
    settings: Settings,
    *,
    interval: float = 10.0,
    once: bool = False,
) -> int:
    """Poll WeChat process & db_storage cleanly until stopped (or once=True)."""
    settings.keys_dir.mkdir(parents=True, exist_ok=True)
    _chown_if_root(settings.keys_dir)
    while True:
        try:
            run_key_daemon_once(settings)
        except KeyboardInterrupt:
            return 0
        except Exception as exc:
            log.warning("key-daemon iteration failed: %s", exc)
            try:
                _write_status(
                    settings.keys_dir,
                    phase="error",
                    message=f"自动抓密钥异常: {str(exc)[:120]}",
                )
            except OSError:
                pass
        if once:
            return 0
        time.sleep(max(2.0, float(interval)))
