"""Raw backup archive ingestion and crash-consistent cold mirror."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import logging
import os
import shutil
import time
from pathlib import Path
from typing import Any

from ..config import Settings
from ..db.store import VaultStore
from ..io_utils import atomic_write_json

log = logging.getLogger(__name__)

RAW_EXTS = {".bak", ".db", ".zip", ".tar", ".gz", ".7z", ".rar", ".dat", ".bin"}
RAW_FILENAMES = {"backup.db", "bak_0_text", "bak_0_media"}


def _is_raw_candidate(p: Path) -> bool:
    if not p.is_file():
        return False
    name = p.name
    if name.startswith((".", "~$", "_")):
        return False
    low = name.lower()
    if low in RAW_FILENAMES or low.startswith("bak_"):
        return True
    return p.suffix.lower() in RAW_EXTS


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def ingest_raw(
    source: Path, dest: Path, store: VaultStore, *, tz_offset: float = 8.0
) -> dict[str, Any]:
    """Archive raw WeChat backup packages into dated snapshot generations with crash recovery."""
    dest.mkdir(parents=True, exist_ok=True)
    tz = dt.timezone(dt.timedelta(hours=tz_offset))
    day = dt.datetime.now(tz).strftime("%Y-%m-%d")
    gen_dir = dest / day

    with store.read_conn() as conn:
        known_sha = {r[0] for r in conn.execute("SELECT sha256 FROM raw_archives")}
        known_rel = {r[0] for r in conn.execute("SELECT rel_path FROM raw_archives")}

    moved = 0
    skip_dup = 0
    reconciled = 0
    total_bytes = 0
    errors: list[str] = []
    index_dirty = False
    now = int(time.time())

    def _insert_row(row: tuple[Any, ...]) -> None:
        with store.write_conn() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO raw_archives("
                "generation, rel_path, orig_name, sha256, size, mtime, archived_at"
                ") VALUES (?,?,?,?,?,?,?)",
                row,
            )

    dest_res = dest.resolve()
    if source.is_dir():
        for root, dirs, fns in os.walk(source, followlinks=False):
            root_res = Path(root).resolve()
            if root_res == dest_res or dest_res in root_res.parents:
                dirs[:] = []
                continue
            for fn in sorted(fns):
                p = Path(root) / fn
                if not _is_raw_candidate(p):
                    continue
                try:
                    st = p.stat()
                    orig_size = int(st.st_size)
                    orig_mtime = float(st.st_mtime)  # Capture BEFORE moving
                    fhash = _sha256_file(p)
                except OSError as exc:
                    errors.append(f"{p.name}: {exc}")
                    log.warning("Raw archive stat/hash failed for %s: %s", p.name, exc)
                    continue

                if fhash in known_sha:
                    skip_dup += 1
                    continue

                try:
                    gen_dir.mkdir(parents=True, exist_ok=True)
                    target = gen_dir / p.name
                    if target.exists():
                        target = gen_dir / f"{p.stem}_{fhash[:8]}{p.suffix}"
                    shutil.move(str(p), str(target))
                    rel = target.relative_to(dest).as_posix()
                    _insert_row((day, rel, p.name, fhash, orig_size, orig_mtime, now))
                    known_sha.add(fhash)
                    known_rel.add(rel)
                    moved += 1
                    total_bytes += orig_size
                    index_dirty = True
                except Exception as exc:
                    errors.append(f"{p.name}: {exc}")
                    log.warning("Raw archive move/index failed for %s: %s", p.name, exc)

    # Reconcile any published files already inside dest that are missing from DB
    for root, _dirs, fns in os.walk(dest, followlinks=False):
        root_res = Path(root).resolve()
        for fn in sorted(fns):
            if fn == "archive-index.json" or fn.startswith((".", "~$")) or fn.endswith(".tmp"):
                continue
            dp = Path(root) / fn
            if not dp.is_file() or dp.is_symlink():
                continue
            rel = dp.relative_to(dest).as_posix()
            if rel in known_rel:
                continue
            try:
                st = dp.stat()
                fhash = _sha256_file(dp)
                if fhash in known_sha:
                    continue
                gen = dp.parent.name if root_res != dest_res else day
                _insert_row((gen, rel, dp.name, fhash, int(st.st_size), float(st.st_mtime), now))
                known_sha.add(fhash)
                known_rel.add(rel)
                reconciled += 1
                index_dirty = True
            except Exception as exc:
                errors.append(f"reconcile:{rel}: {exc}")
                log.warning("Raw archive reconcile failed for %s: %s", rel, exc)

    idx_path = dest / "archive-index.json"
    if index_dirty or (known_rel and not idx_path.is_file()):
        with store.read_conn() as conn:
            all_files = [
                dict(r)
                for r in conn.execute(
                    "SELECT generation, rel_path, orig_name, sha256, size, mtime, archived_at "
                    "FROM raw_archives ORDER BY id ASC"
                )
            ]
        atomic_write_json(
            idx_path,
            {
                "version": "2.0",
                "updated_at": dt.datetime.now(tz).isoformat(),
                "files": all_files,
            },
        )

    out: dict[str, Any] = {
        "moved": moved,
        "skip_dup": skip_dup,
        "reconciled": reconciled,
        "bytes": total_bytes,
        "generation": day,
    }
    if errors:
        out["errors"] = errors
    return out


COLD_MARKER = ".wv-cold-backup.json"


def _assert_disjoint_dirs(src: Path, dst: Path) -> None:
    src_res = src.expanduser().resolve()
    dst_res = dst.expanduser().resolve()
    if dst_res == src_res:
        raise ValueError("WV_COLD_DIR must not equal WV_DATA_DIR")
    if dst_res.is_relative_to(src_res):
        raise ValueError("WV_COLD_DIR must not be inside WV_DATA_DIR")
    if src_res.is_relative_to(dst_res):
        raise ValueError("WV_COLD_DIR must not be a parent directory of WV_DATA_DIR")
    if src_res.exists() and dst_res.exists():
        try:
            if os.path.samefile(src_res, dst_res):
                raise ValueError("WV_COLD_DIR must not refer to the same directory as WV_DATA_DIR")
        except OSError:
            pass


def _mirror_tree(src: Path, dst: Path, *, db_name: str = "vault_v2.db") -> dict[str, int]:
    stats = {"copied": 0, "skipped": 0, "deleted": 0, "errors": 0, "bytes": 0}
    if not src.is_dir():
        return stats
    _assert_disjoint_dirs(src, dst)
    dst.mkdir(parents=True, exist_ok=True)

    marker_path = dst / COLD_MARKER
    prev_managed: set[str] = set()
    if marker_path.is_file():
        try:
            raw_m = json.loads(marker_path.read_text(encoding="utf-8"))
            if isinstance(raw_m, dict) and isinstance(raw_m.get("managed_files"), list):
                prev_managed = {str(x) for x in raw_m["managed_files"] if isinstance(x, str)}
        except (OSError, ValueError):
            prev_managed = set()

    skip_names = {"logs"}
    skip_suffixes = (".db-wal", ".db-shm", ".tmp")
    src_rels: set[str] = set()

    for root, dirs, fns in os.walk(src, followlinks=False):
        rel_root = Path(root).relative_to(src)
        if rel_root.parts and rel_root.parts[0] in skip_names:
            dirs[:] = []
            continue
        for fn in fns:
            if fn.endswith(skip_suffixes) or fn.startswith(f".{db_name}") or fn == COLD_MARKER:
                continue
            # Primary SQLite DB is backed up via Online Backup API, never shutil.copy2
            if rel_root == Path(".") and fn.startswith(db_name):
                continue
            sp = Path(root) / fn
            if sp.is_symlink():
                continue
            rel = (rel_root / fn).as_posix()
            src_rels.add(rel)
            dp = dst / rel
            try:
                st = sp.stat()
                if dp.exists():
                    dt_st = dp.stat()
                    if dt_st.st_size == st.st_size and abs(dt_st.st_mtime - st.st_mtime) < 1.0:
                        stats["skipped"] += 1
                        continue
                dp.parent.mkdir(parents=True, exist_ok=True)
                tmp_dp = dp.with_name(f".{dp.name}.tmp")
                shutil.copy2(sp, tmp_dp)
                if tmp_dp.stat().st_size != st.st_size:
                    tmp_dp.unlink(missing_ok=True)
                    raise OSError(f"Size mismatch after copy: {rel}")
                os.replace(tmp_dp, dp)
                stats["copied"] += 1
                stats["bytes"] += st.st_size
            except OSError as exc:
                stats["errors"] += 1
                log.warning("Cold mirror error for %s: %s", rel, exc)

    # Delete ONLY files that were previously managed by this cold backup mirror
    for rel in sorted(prev_managed - src_rels):
        if rel == db_name or rel == COLD_MARKER or rel.startswith("logs/"):
            continue
        target = (dst / rel).resolve()
        try:
            target.relative_to(dst.resolve())
        except ValueError:
            continue
        if target.is_file() or target.is_symlink():
            try:
                target.unlink()
                stats["deleted"] += 1
            except OSError:
                stats["errors"] += 1

    atomic_write_json(
        marker_path,
        {"version": 1, "db_name": db_name, "managed_files": sorted(src_rels)},
    )
    return stats


def backup_cold(store: VaultStore, settings: Settings) -> dict[str, Any]:
    """Perform crash-consistent SQLite Online Backup + incremental asset mirror."""
    if not settings.cold_dir:
        return {"skipped": "WV_COLD_DIR not configured"}
    _assert_disjoint_dirs(settings.data_dir, settings.cold_dir)

    if settings.cold_dir.is_dir():
        existing = list(settings.cold_dir.iterdir())
        has_marker = (settings.cold_dir / COLD_MARKER).is_file()
        has_db = (settings.cold_dir / settings.db_path.name).is_file()
        if existing and not has_marker and not has_db:
            raise ValueError(
                "WV_COLD_DIR points to a non-empty directory without a WeChat Vault cold backup marker"
            )

    settings.cold_dir.mkdir(parents=True, exist_ok=True)
    db_dst = settings.cold_dir / settings.db_path.name
    store.online_backup(db_dst)
    mirror_stats = _mirror_tree(settings.data_dir, settings.cold_dir, db_name=settings.db_path.name)
    out: dict[str, Any] = {
        "db_snapshot": str(db_dst),
        "db_bytes": db_dst.stat().st_size if db_dst.is_file() else 0,
        "mirror": mirror_stats,
        "errors": int(mirror_stats.get("errors", 0) or 0),
    }
    if out["errors"] > 0:
        out["partial"] = True
        out["error"] = f"冷备镜像有 {out['errors']} 个文件复制/删除失败"
    return out
