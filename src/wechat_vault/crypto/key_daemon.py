"""Background auto key-capture daemon for WeChat Desktop sidecar & local hosts."""

from __future__ import annotations

import logging
import os
import re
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
_RE_WXID = re.compile(r"^(wxid_[0-9A-Za-z]+)")


def _acct_wxid(dir_name: str) -> str:
    m = _RE_WXID.match(dir_name or "")
    return m.group(1) if m else (dir_name or "")


def _chown_if_root(path: Path, root_dir: Path | None = None) -> None:
    """When running as root (for CAP_SYS_PTRACE), align non-symlink ownership strictly to explicit PUID/PGID."""
    geteuid = getattr(os, "geteuid", None)
    chown = getattr(os, "chown", None)
    if geteuid is None or chown is None or geteuid() != 0:
        return
    puid_s = os.environ.get("PUID", "").strip()
    pgid_s = os.environ.get("PGID", "").strip()
    if not puid_s or not pgid_s:
        log.warning("Skipping chown on %s: PUID/PGID not explicitly set", path)
        return
    try:
        uid = int(puid_s)
        gid = int(pgid_s)
    except ValueError:
        log.warning("Skipping chown on %s: invalid PUID/PGID", path)
        return
    try:
        if path.is_symlink():
            log.warning("Refusing to chown symlink: %s", path)
            return
        if root_dir is not None:
            path.resolve().relative_to(root_dir.resolve())
        if path.exists():
            lchown = getattr(os, "lchown", None)
            if lchown is not None:
                lchown(path, uid, gid)
            else:
                chown(path, uid, gid, follow_symlinks=False)
    except (OSError, ValueError):
        pass


def _ensure_keys_dir(keys_dir: Path) -> None:
    keys_dir.mkdir(parents=True, exist_ok=True)
    try:
        if not keys_dir.is_symlink():
            os.chmod(keys_dir, 0o700)
    except OSError:
        pass
    _chown_if_root(keys_dir, keys_dir)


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
    _ensure_keys_dir(keys_dir)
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
    atomic_write_json(st_file, doc, mode=0o600)
    _chown_if_root(st_file, keys_dir)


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

    # Check how many DBs are already unlocked by stored per-account keys (real Decrypt Judge)
    already_ok = 0
    missing_acct = []
    acct_existing_keys: dict[str, dict[str, dict[str, str]]] = {}
    acct_passphrases: dict[str, str] = {}
    for acct_name, db_dir, tlist in all_targets:
        wkey = _acct_wxid(acct_name)
        ekeys, pp_hex, _ = load_key_material(settings.keys_dir, wxid=wkey)
        acct_existing_keys[acct_name] = ekeys
        acct_passphrases[acct_name] = pp_hex
        acct_missing = False
        for t in tlist:
            prev = ekeys.get(t.rel_path)
            ok_key = False
            if isinstance(prev, dict) and prev.get("salt") == t.salt_hex:
                ek = str(prev.get("enc_key") or "").strip().lower()
                if ek and verify_enc_key_page0(t.page0, ek):
                    ok_key = True
            if not ok_key and pp_hex:
                if verify_passphrase_page0(t.page0, pp_hex):
                    ok_key = True
            if ok_key:
                already_ok += 1
            else:
                acct_missing = True
        if acct_missing:
            missing_acct.append((acct_name, db_dir, tlist))

    wxid_label = _acct_wxid(acct_names[0]) if acct_names else ""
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

    _write_status(
        settings.keys_dir,
        phase="scanning",
        wxid=wxid_label,
        matched_dbs=already_ok,
        total_dbs=total_dbs,
        pids=pids,
        message=f"正在从微信进程内存扫描并验真密钥 ({already_ok}/{total_dbs})…",
    )

    new_matched = 0
    for acct_name, db_dir, tlist in all_targets:
        wkey = _acct_wxid(acct_name)
        merged_acct: dict[str, dict[str, str]] = {
            k: dict(v) for k, v in acct_existing_keys.get(acct_name, {}).items() if isinstance(v, dict)
        }
        pp_hex = acct_passphrases.get(acct_name, "")
        acct_verified_new: dict[str, dict[str, str]] = {}

        if any(a_n == acct_name for a_n, _, _ in missing_acct):
            res = extract_keys_from_process(
                db_dir, pids=pids, existing_keys=merged_acct
            )
            if res.get("keys"):
                for rel, ent in res["keys"].items():
                    ek_cand = str(ent.get("enc_key") or "").strip().lower()
                    t_match = next((t for t in tlist if t.rel_path == rel), None)
                    if t_match and ek_cand and verify_enc_key_page0(t_match.page0, ek_cand):
                        clean_ent = {
                            "enc_key": ek_cand,
                            "salt": t_match.salt_hex,
                            "size_mb": str(t_match.size_mb),
                        }
                        merged_acct[rel] = clean_ent
                        acct_verified_new[rel] = clean_ent

        acct_ok_cnt = 0
        for t in tlist:
            prev = merged_acct.get(t.rel_path)
            if isinstance(prev, dict) and prev.get("salt") == t.salt_hex:
                ek = str(prev.get("enc_key") or "").strip().lower()
                if ek and verify_enc_key_page0(t.page0, ek):
                    acct_ok_cnt += 1
                    continue
            if pp_hex and verify_passphrase_page0(t.page0, pp_hex):
                acct_ok_cnt += 1
        new_matched += acct_ok_cnt

        if acct_verified_new:
            written = save_key_material(
                settings.keys_dir,
                keys=acct_verified_new,
                wxid=wkey,
                source="auto-sidecar",
                db_dir=str(db_dir),
                merge_keys=True,
            )
            for p_str in written.values():
                _chown_if_root(Path(p_str), settings.keys_dir)

    if new_matched > already_ok:
        log.info("Auto-captured verified keys: %d/%d DBs", new_matched, total_dbs)

    if new_matched >= total_dbs and total_dbs > 0:
        phase = "ready"
        msg = f"全部数据库密钥已就绪并验真 ({new_matched}/{total_dbs})"
    elif new_matched > 0:
        phase = "partial"
        msg = f"已验真 {new_matched}/{total_dbs} 个数据库密钥（部分懒加载分库待在微信打开后自动补全）"
    else:
        phase = "waiting_unlock"
        msg = "已扫描微信进程但暂未匹配到密钥（请确认已完成扫码登录并进入主界面）"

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
    """Poll WeChat process & db_storage cleanly with backoff when idle/unmatched."""
    _ensure_keys_dir(settings.keys_dir)
    base_sleep = max(2.0, float(interval))
    cur_sleep = base_sleep
    last_matched = -1
    while True:
        try:
            res = run_key_daemon_once(settings)
            m = int(res.get("matched_dbs", 0) or 0)
            phase = res.get("phase", "")
            if m != last_matched or phase == "ready":
                cur_sleep = base_sleep
                last_matched = m
            elif phase in ("partial", "waiting_unlock", "error"):
                cur_sleep = min(60.0, cur_sleep * 1.5)
            else:
                cur_sleep = base_sleep
        except KeyboardInterrupt:
            return 0
        except Exception as exc:
            log.warning("key-daemon iteration failed: %s", exc)
            cur_sleep = min(60.0, cur_sleep * 1.5)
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
        time.sleep(cur_sleep)
