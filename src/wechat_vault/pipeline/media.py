"""Unified incremental media decryption, WxAM, video (type=43), multi-shard voice, file, SSRF-safe emoji & avatar pipeline."""

from __future__ import annotations

import collections
import datetime as dt
import glob
import hashlib
import ipaddress
import logging
import os
import re
import shutil
import socket
import sqlite3
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import wave
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable

from ..config import Settings
from ..crypto.dat_v2 import (
    calibrate_v2_keys,
    decode_legacy_xor_or_plain,
    decode_v2,
    v2_strip,
    wxid_candidates,
)
from ..crypto.wxam import WXGF_MAGIC, decode_wxgf
from ..db.store import VaultStore
from ..io_utils import atomic_write_bytes, atomic_write_json
from .sync import discover_wechat_accounts, extract_wxid, resolve_plain_dir

try:
    import zstandard as zstd
except ImportError:  # pragma: no cover
    zstd = None

log = logging.getLogger(__name__)

_RE_MSG_TABLE = re.compile(r"^Msg_[0-9a-f]{32}$")
_RE_MD5_32 = re.compile(r"^[0-9a-fA-F]{32}$")
_RE_ATTR = re.compile(rb'([a-zA-Z0-9_]+)\s*=\s*"([^"]*)"')
_RE_IMG_TAG = re.compile(rb"<img\s+([^>]*)>")
_RE_VID_TAG = re.compile(rb"<videomsg\s+([^>]*)>")
_RE_EMOJI_TAG = re.compile(rb"<emoji\s+([^>]*)>")

MAX_EMOJI_BYTES = 5 * 1024 * 1024  # 5 MiB cap against memory bombs


def _ro(path: Path) -> sqlite3.Connection:
    return sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=30.0)


def _month_of(ts: int, tz_offset: float) -> str:
    tz = dt.timezone(dt.timedelta(hours=tz_offset))
    return dt.datetime.fromtimestamp(ts, tz).strftime("%Y-%m")


def scan_plain_media_meta(plain_dir: Path) -> dict[str, dict]:
    """Single pass over decrypted message_*.db extracting image, video(43), and emoji(47) metadata."""
    img_sizes: dict[tuple[str, int], list[int]] = {}
    img_orig_sizes: dict[tuple[str, int], list[int]] = {}
    img_thumbs: dict[tuple[str, int], list[int]] = {}
    vid_thumbs: dict[tuple[str, int], list[int]] = {}
    emoji_meta: dict[tuple[str, int], list[tuple[str, str]]] = {}

    if zstd is None:
        return {
            "img_sizes": img_sizes,
            "img_orig_sizes": img_orig_sizes,
            "img_thumbs": img_thumbs,
            "vid_thumbs": vid_thumbs,
            "emoji_meta": emoji_meta,
        }

    zb = zstd.ZstdDecompressor()
    msg_dir = plain_dir / "message"
    for db in sorted(msg_dir.glob("message_[0-9]*.db")) if msg_dir.is_dir() else []:
        conn = _ro(db)
        try:
            tabs = [
                r[0]
                for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'Msg\\_%' ESCAPE '\\'"
                )
                if _RE_MSG_TABLE.match(r[0])
            ]
            for t in tabs:
                h = t[4:]
                rows = conn.execute(
                    f'SELECT local_type, create_time, message_content FROM "{t}" '
                    "WHERE (local_type & 4294967295) IN (3, 43, 47)"
                )
                for ltype, ct, mc in rows:
                    if not ct or not mc:
                        continue
                    base_id = int(ltype) & 0xFFFFFFFF
                    if isinstance(mc, bytes):
                        try:
                            raw_xml = zb.decompress(mc)
                        except Exception:
                            raw_xml = mc
                    else:
                        raw_xml = str(mc).encode("utf-8", "replace")

                    if base_id == 3:
                        m = _RE_IMG_TAG.search(raw_xml)
                        if not m:
                            continue
                        attrs = dict(_RE_ATTR.findall(m.group(1)))
                        sizes = [
                            int(attrs[k])
                            for k in (b"cdnthumblength", b"length", b"hdlength")
                            if attrs.get(k) and attrs[k].isdigit() and int(attrs[k]) > 0
                        ]
                        if sizes:
                            img_sizes.setdefault((h, int(ct)), []).extend(sizes)
                        osizes = [
                            int(attrs[k])
                            for k in (b"hdlength", b"length")
                            if attrs.get(k) and attrs[k].isdigit() and int(attrs[k]) > 0
                        ]
                        if osizes:
                            img_orig_sizes.setdefault((h, int(ct)), []).extend(osizes)
                        tv = attrs.get(b"cdnthumblength")
                        if tv and tv.isdigit() and int(tv) > 0:
                            img_thumbs.setdefault((h, int(ct)), []).append(int(tv))

                    elif base_id == 43:
                        m = _RE_VID_TAG.search(raw_xml)
                        if not m:
                            continue
                        attrs = dict(_RE_ATTR.findall(m.group(1)))
                        tv = attrs.get(b"cdnthumblength")
                        if tv and tv.isdigit() and int(tv) > 0:
                            vid_thumbs.setdefault((h, int(ct)), []).append(int(tv))

                    elif base_id == 47:
                        m = _RE_EMOJI_TAG.search(raw_xml)
                        if not m:
                            continue
                        attrs = dict(_RE_ATTR.findall(m.group(1)))
                        md5_val = attrs.get(b"md5", b"").decode("utf-8", "ignore").strip().lower()
                        if not _RE_MD5_32.match(md5_val):
                            continue
                        cdn = (
                            attrs.get(b"cdnurl", b"")
                            .decode("utf-8", "ignore")
                            .replace("&amp;", "&")
                            .strip()
                        )
                        emoji_meta.setdefault((h, int(ct)), []).append((md5_val, cdn))
        except sqlite3.Error as exc:
            log.warning("Failed scanning media meta in %s: %s", db.name, exc)
        finally:
            conn.close()

    return {
        "img_sizes": img_sizes,
        "img_orig_sizes": img_orig_sizes,
        "img_thumbs": img_thumbs,
        "vid_thumbs": vid_thumbs,
        "emoji_meta": emoji_meta,
    }


def _get_or_calibrate_dat_keys(
    attach_dir: Path, account_dir_name: str, wxid: str, store: VaultStore
) -> dict[str, Any] | None:
    scope = f"v2_dat_key:{wxid}"
    cached = store.get_sync_state(scope)
    if cached and cached.get("aes_key") and cached.get("xor_key") is not None:
        return cached
    if not attach_dir.is_dir():
        return None
    cands = [wxid] + [c for c in wxid_candidates(account_dir_name) if c != wxid]
    try:
        res = calibrate_v2_keys(attach_dir, cands)
        store.set_sync_state(scope, res)
        return res
    except RuntimeError as exc:
        log.warning("V2 .dat calibration skipped for %s: %s", wxid, exc)
        return None


def sync_images_and_wxam(
    account_dir: Path,
    store: VaultStore,
    account_id: int,
    wxid: str,
    media_dir: Path,
    meta: dict[str, dict],
    *,
    tz_offset: float = 8.0,
    ffmpeg_bin: str = "ffmpeg",
    ffmpeg_timeout: int = 90,
    force: bool = False,
) -> dict[str, Any]:
    """Incrementally decode V2/XOR .dat + WxAM originals and link to image messages via conv.username."""
    attach_dir = account_dir / "msg" / "attach"
    if not attach_dir.is_dir():
        return {"images": 0, "linked": 0, "linked_full": 0}

    dat_keys = _get_or_calibrate_dat_keys(attach_dir, account_dir.name, wxid, store)
    aes_key = dat_keys["aes_key"].encode("ascii") if dat_keys else None
    xor_key = int(dat_keys["xor_key"]) if dat_keys else None

    files = sorted(glob.glob(str(attach_dir / "*" / "*" / "Img" / "*.dat")))
    sizemap: dict[tuple[str, str, int], str] = {}
    stem_by_size: dict[tuple[str, str, int], str] = {}
    thumb_stem: dict[tuple[str, str, int], str] = {}
    stem_variants: dict[str, dict[str, str]] = {}
    wxrel: dict[str, str] = {}

    with store.read_conn() as conn:
        cached_rows = (
            {}
            if force
            else {
                r["rel_path"]: dict(r)
                for r in conn.execute(
                    "SELECT rel_path, mtime, size, plain_size, md5, out_rel, orig_rel, is_wxgf "
                    "FROM media_cache WHERE account_key=?",
                    (wxid,),
                )
            }
        )

    cache_updates: list[tuple] = []
    decoded_now = 0
    wxgf_decoded = 0
    pending_wxgf: list[tuple[str, str, str, float, int, bytes, str, str, int]] = []

    for fp_str in files:
        p = Path(fp_str)
        rel_p = p.relative_to(attach_dir).as_posix()
        parts = rel_p.split("/")
        if len(parts) < 3:
            continue
        chat_hash, month_str = parts[0], parts[1]
        base_stem = p.stem
        kind = "orig"
        for suf in ("_h", "_t_W", "_t"):
            if base_stem.endswith(suf):
                base_stem = base_stem[: -len(suf)]
                kind = "t" if suf in ("_t", "_t_W") else "h"
                break

        try:
            st = p.stat()
        except OSError:
            continue

        ent = cached_rows.get(rel_p)
        if (
            ent
            and abs(float(ent["mtime"] or -1) - st.st_mtime) < 1e-6
            and int(ent["size"] or -1) == st.st_size
        ):
            plain_size = int(ent["plain_size"] or 0)
            out_rel = ent["out_rel"] or ""
            orig_rel = ent["orig_rel"] or ""
        else:
            try:
                blob = p.read_bytes()
            except OSError:
                continue
            plain_bytes: bytes | None = None
            ext: str | None = None
            if aes_key is not None and xor_key is not None:
                res_v2 = decode_v2(blob, aes_key, xor_key)
                if res_v2:
                    plain_bytes, ext = res_v2
            if plain_bytes is None:
                res_xor = decode_legacy_xor_or_plain(blob)
                if res_xor:
                    plain_bytes, ext = res_xor
            if not plain_bytes or not ext:
                continue

            plain_size = len(plain_bytes)
            md5_hex = hashlib.md5(plain_bytes).hexdigest()
            out_rel = ""
            orig_rel = ""
            is_wxgf = 1 if (ext == "wxgf" or plain_bytes.startswith(WXGF_MAGIC)) else 0

            if is_wxgf:
                for try_ext in ("jpg", "png", "gif"):
                    cand_rel = f"orig/{md5_hex[:2]}/{md5_hex}.{try_ext}"
                    if (media_dir / cand_rel).is_file():
                        orig_rel = cand_rel
                        break
                if not orig_rel:
                    if len(pending_wxgf) < 200 or force:
                        pending_wxgf.append(
                            (
                                rel_p,
                                chat_hash,
                                month_str,
                                st.st_mtime,
                                st.st_size,
                                plain_bytes,
                                md5_hex,
                                base_stem,
                                plain_size,
                            )
                        )
                    continue
            else:
                out_rel = f"{md5_hex[:2]}/{md5_hex}.{ext}"
                dst = media_dir / out_rel
                if not dst.is_file():
                    atomic_write_bytes(dst, plain_bytes)
                decoded_now += 1

            cache_updates.append(
                (
                    wxid,
                    rel_p,
                    st.st_mtime,
                    st.st_size,
                    plain_size,
                    md5_hex,
                    out_rel,
                    orig_rel,
                    is_wxgf,
                )
            )

        if plain_size > 0:
            if out_rel:
                sizemap[(chat_hash, month_str, plain_size)] = out_rel
                stem_by_size[(chat_hash, month_str, plain_size)] = base_stem
                stem_variants.setdefault(base_stem, {})[kind] = out_rel
            if kind == "t":
                thumb_stem[(chat_hash, month_str, plain_size)] = base_stem
            if orig_rel:
                wxrel[base_stem] = orig_rel
                stem_variants.setdefault(base_stem, {})["wxam"] = orig_rel

    # Decode newly encountered WxAM originals concurrently with bounded batch
    if pending_wxgf:
        def _run_wxgf(item):
            rel_p, ch, mo, mt, sz, pbytes, md5_hex, bstem, psz = item
            wres = decode_wxgf(pbytes, ffmpeg_bin=ffmpeg_bin, timeout=ffmpeg_timeout)
            return rel_p, ch, mo, mt, sz, md5_hex, bstem, psz, wres

        with ThreadPoolExecutor(max_workers=4) as pool:
            for rel_p, ch, mo, mt, sz, md5_hex, bstem, psz, wres in pool.map(_run_wxgf, pending_wxgf):
                if not wres["ok"]:
                    continue
                orig_rel = f"orig/{md5_hex[:2]}/{md5_hex}.{wres['fmt']}"
                dst_orig = media_dir / orig_rel
                if not dst_orig.is_file():
                    atomic_write_bytes(dst_orig, wres["data"])
                wxgf_decoded += 1
                wxrel[bstem] = orig_rel
                stem_variants.setdefault(bstem, {})["wxam"] = orig_rel
                cache_updates.append((wxid, rel_p, mt, sz, psz, md5_hex, "", orig_rel, 1))

    if cache_updates:
        with store.write_conn() as conn:
            conn.executemany(
                "INSERT INTO media_cache("
                "account_key, rel_path, mtime, size, plain_size, md5, out_rel, orig_rel, is_wxgf"
                ") VALUES (?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(account_key, rel_path) DO UPDATE SET "
                "mtime=excluded.mtime, size=excluded.size, plain_size=excluded.plain_size, "
                "md5=excluded.md5, out_rel=excluded.out_rel, orig_rel=excluded.orig_rel, "
                "is_wxgf=excluded.is_wxgf",
                cache_updates,
            )

    img_sizes = meta["img_sizes"]
    img_orig_sizes = meta.get("img_orig_sizes", {})
    img_thumbs = meta["img_thumbs"]
    linked = 0
    linked_full = 0

    with store.write_conn() as conn:
        cond = "" if force else "AND (m.media_path = '' OR m.media_full_path = '')"
        rows = conn.execute(
            "SELECT m.id, c.username, m.ts, m.media_path, m.media_full_path "
            "FROM messages m JOIN conversations c ON c.id = m.conv_id "
            f"WHERE m.account_id=? AND m.type='image' {cond}",
            (account_id,),
        ).fetchall()

        upd: list[tuple[str, str, int]] = []
        for mid, uname, ts, cur_m, cur_full in rows:
            if not ts or not uname:
                continue
            chash = hashlib.md5(uname.encode("utf-8")).hexdigest()
            mo = _month_of(int(ts), tz_offset)

            new_m = cur_m or ""
            new_full = cur_full or ""
            matched_stem = ""

            if not new_m or force:
                for sz in img_sizes.get((chash, int(ts)), []):
                    rel = sizemap.get((chash, mo, sz))
                    if rel:
                        new_m = f"/media/{rel}"
                        matched_stem = stem_by_size.get((chash, mo, sz), "")
                        break

            if not new_full or force:
                # 1. Check original sizes (hdlength / length) directly in sizemap
                for osz in img_orig_sizes.get((chash, int(ts)), []):
                    orel = sizemap.get((chash, mo, osz))
                    if orel and f"/media/{orel}" != new_m:
                        new_full = f"/media/{orel}"
                        break
                # 2. Check stem variants (WxAM orig / _h HD / orig .dat) via thumb or matched stem
                if not new_full:
                    c_stems = []
                    for tlen in img_thumbs.get((chash, int(ts)), []):
                        st_name = thumb_stem.get((chash, mo, tlen))
                        if st_name:
                            c_stems.append(st_name)
                    if matched_stem and matched_stem not in c_stems:
                        c_stems.append(matched_stem)
                    for st_name in c_stems:
                        if st_name in wxrel:
                            new_full = f"/media/{wxrel[st_name]}"
                            break
                        vars_d = stem_variants.get(st_name, {})
                        best = vars_d.get("wxam") or vars_d.get("h") or vars_d.get("orig") or ""
                        if best and f"/media/{best}" != new_m:
                            new_full = f"/media/{best}"
                            break

            if not new_m and new_full:
                new_m = new_full

            if new_m != (cur_m or "") or new_full != (cur_full or ""):
                if new_m != (cur_m or ""):
                    linked += 1
                if new_full != (cur_full or ""):
                    linked_full += 1
                upd.append((new_m, new_full, int(mid)))

        if upd:
            conn.executemany(
                "UPDATE messages SET media_path=?, media_full_path=? WHERE id=?", upd
            )

    return {
        "files_scanned": len(files),
        "decoded_now": decoded_now,
        "wxgf_decoded": wxgf_decoded,
        "linked": linked,
        "linked_full": linked_full,
    }


def sync_videos(
    account_dir: Path,
    store: VaultStore,
    account_id: int,
    media_dir: Path,
    meta: dict[str, dict],
    *,
    tz_offset: float = 8.0,
    force: bool = False,
) -> dict[str, Any]:
    """Link videos using local_type=43 (<videomsg cdnthumblength>) & conv.username."""
    vroot = account_dir / "msg" / "video"
    if not vroot.is_dir():
        return {"videos": 0, "linked": 0}

    thumbs: dict[tuple[str, int], Path] = {}
    for p_str in glob.glob(str(vroot / "*" / "*_thumb.jpg")):
        p = Path(p_str)
        thumbs[(p.parent.name, p.stat().st_size)] = p

    vid_thumbs = meta["vid_thumbs"]
    vdir = media_dir / "video"
    vdir.mkdir(parents=True, exist_ok=True)

    linked = 0
    playable = 0
    cover_only = 0

    with store.write_conn() as conn:
        cond = "" if force else "AND m.media_path = ''"
        rows = conn.execute(
            "SELECT m.id, c.username, m.ts "
            "FROM messages m JOIN conversations c ON c.id = m.conv_id "
            f"WHERE m.account_id=? AND m.type='video' {cond}",
            (account_id,),
        ).fetchall()

        upd: list[tuple[str, int]] = []
        for mid, uname, ts in rows:
            if not ts or not uname:
                continue
            chash = hashlib.md5(uname.encode("utf-8")).hexdigest()
            mo = _month_of(int(ts), tz_offset)
            src_thumb: Path | None = None
            for tl in vid_thumbs.get((chash, int(ts)), []):
                src_thumb = thumbs.get((mo, tl))
                if src_thumb:
                    break
            if not src_thumb:
                continue

            stem = src_thumb.name[: -len("_thumb.jpg")]
            mp4_path = src_thumb.with_name(f"{stem}.mp4")
            use_src = mp4_path if mp4_path.is_file() else src_thumb
            dst = vdir / use_src.name
            if not dst.is_file():
                shutil.copy2(use_src, dst)
            upd.append((f"/media/video/{use_src.name}", int(mid)))
            if mp4_path.is_file():
                playable += 1
            else:
                cover_only += 1

        if upd:
            conn.executemany("UPDATE messages SET media_path=? WHERE id=?", upd)
            linked = len(upd)

    return {
        "thumbs": len(thumbs),
        "linked": linked,
        "playable": playable,
        "cover_only": cover_only,
    }


def sync_voices(
    plain_dir: Path,
    store: VaultStore,
    account_id: int,
    media_dir: Path,
    *,
    force: bool = False,
) -> dict[str, Any]:
    """Decode SILK_V3 voices across all media_*.db shards using real Name2Id.rowid."""
    try:
        import pilk  # type: ignore
    except ImportError:
        return {"decoded": 0, "linked": 0, "skipped": "pilk not installed"}

    msg_dir = plain_dir / "message"
    media_dbs = sorted(msg_dir.glob("media_[0-9]*.db")) if msg_dir.is_dir() else []
    if not media_dbs:
        return {"decoded": 0, "linked": 0}

    vdir = media_dir / "voice"
    vdir.mkdir(parents=True, exist_ok=True)
    idx: dict[tuple[str, int], str] = {}
    decoded = 0

    with tempfile.TemporaryDirectory() as td:
        tmp_dir = Path(td)
        sp = tmp_dir / "voice.silk"
        dp = tmp_dir / "voice.pcm"

        for mdb in media_dbs:
            conn = _ro(mdb)
            try:
                names = {
                    int(rid): uname
                    for rid, uname in conn.execute("SELECT rowid, user_name FROM Name2Id")
                    if uname
                }
                rows = conn.execute(
                    "SELECT chat_name_id, create_time, voice_data FROM VoiceInfo"
                ).fetchall()
                for cn_id, ct, blob in rows:
                    uname = names.get(int(cn_id or 0))
                    if not uname or not ct or not blob or len(blob) < 64:
                        continue
                    h = hashlib.md5(uname.encode("utf-8")).hexdigest()
                    wav_name = f"{h[:16]}_{int(ct)}.wav"
                    dst = vdir / wav_name
                    if not dst.is_file() or force:
                        silk = blob[1:] if blob[:1] == b"\x02" else blob
                        sp.write_bytes(silk)
                        try:
                            pilk.decode(str(sp), str(dp))
                            pcm = dp.read_bytes()
                            tmp_wav = tmp_dir / wav_name
                            with wave.open(str(tmp_wav), "wb") as w:
                                w.setnchannels(1)
                                w.setsampwidth(2)
                                w.setframerate(24000)
                                w.writeframes(pcm)
                            shutil.move(str(tmp_wav), str(dst))
                            decoded += 1
                        except Exception as exc:
                            log.debug("Voice decode failed (%s/%s): %s", uname, ct, exc)
                            continue
                    idx[(h, int(ct))] = f"voice/{wav_name}"
            except sqlite3.Error as exc:
                log.warning("Failed reading %s: %s", mdb.name, exc)
            finally:
                conn.close()

    linked = 0
    with store.write_conn() as conn:
        cond = "" if force else "AND m.media_path = ''"
        vrows = conn.execute(
            "SELECT m.id, c.username, m.ts "
            "FROM messages m JOIN conversations c ON c.id = m.conv_id "
            f"WHERE m.account_id=? AND m.type='voice' {cond}",
            (account_id,),
        ).fetchall()
        upd = []
        for mid, uname, ts in vrows:
            if not ts or not uname:
                continue
            h = hashlib.md5(uname.encode("utf-8")).hexdigest()
            rel = idx.get((h, int(ts)))
            if rel:
                upd.append((f"/media/{rel}", int(mid)))
        if upd:
            conn.executemany("UPDATE messages SET media_path=? WHERE id=?", upd)
            linked = len(upd)

    return {"decoded": decoded, "linked": linked}


def sync_files(
    account_dir: Path,
    store: VaultStore,
    account_id: int,
    media_dir: Path,
    *,
    force: bool = False,
) -> dict[str, Any]:
    """Link local files using content-SHA256 filenames so identically named files never collide."""
    froot = account_dir / "msg" / "file"
    if not froot.is_dir():
        return {"files": 0, "linked": 0}

    index: dict[str, Path] = {}
    for p in sorted(froot.rglob("*")):
        if p.is_file():
            index.setdefault(p.name, p)
            index.setdefault(re.sub(r"\s+", " ", p.name).strip(), p)

    fdir = media_dir / "file"
    fdir.mkdir(parents=True, exist_ok=True)
    linked = 0

    with store.write_conn() as conn:
        cond = "" if force else "AND m.media_path = ''"
        rows = conn.execute(
            "SELECT m.id, m.content FROM messages m "
            f"WHERE m.account_id=? AND m.type='file' {cond}",
            (account_id,),
        ).fetchall()
        upd = []
        for mid, content in rows:
            m = re.match(r"\[文件\]\s*(.+)$", (content or "").strip())
            if not m:
                continue
            nm = m.group(1).strip()
            src = index.get(nm)
            if not src:
                p_nm = Path(nm)
                alt = re.sub(r"\(\d+\)$", "", nm)
                src = (
                    index.get(f"{p_nm.stem}(1){p_nm.suffix}")
                    or index.get(f"{nm}(1)")
                    or index.get(alt)
                )
            if not src or not src.is_file():
                continue

            h = hashlib.sha256()
            with open(src, "rb") as fh:
                while chunk := fh.read(1 << 16):
                    h.update(chunk)
            safe_name = f"{h.hexdigest()[:16]}{src.suffix.lower()}"
            dst = fdir / safe_name
            if not dst.is_file():
                tmp_dst = fdir / f".{safe_name}.tmp"
                try:
                    shutil.copy2(src, tmp_dst)
                    os.replace(tmp_dst, dst)
                except OSError:
                    tmp_dst.unlink(missing_ok=True)
                    raise
            upd.append((f"/media/file/{safe_name}", int(mid)))

        if upd:
            conn.executemany("UPDATE messages SET media_path=? WHERE id=?", upd)
            linked = len(upd)

    return {"indexed": len(index), "linked": linked}


def resolve_public_http_url(url: str) -> tuple[str, str]:
    """Validate URL is public http/https and return `(clean_url, pinned_ip)`."""
    try:
        parsed = urllib.parse.urlparse((url or "").strip())
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        return "", ""
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return "", ""
    host = (parsed.hostname or "").strip()
    if not host or host.lower() == "localhost":
        return "", ""

    try:
        infos = socket.getaddrinfo(host, port)
    except OSError:
        return "", ""
    if not infos:
        return "", ""
    pinned_ip = ""
    for info in infos:
        ip_str = info[4][0].split("%")[0]
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            return "", ""
        if not ip.is_global or ip.is_multicast:
            return "", ""
        if not pinned_ip:
            pinned_ip = ip_str
    return url.strip(), pinned_ip


def validate_public_http_url(url: str) -> str:
    """Validate URL is public http/https and resolves strictly to global non-multicast IPs."""
    clean_url, _ip = resolve_public_http_url(url)
    return clean_url


def _build_pinned_opener():
    import http.client
    import ssl

    class _PinnedHTTPConn(http.client.HTTPConnection):
        def __init__(self, host, port=None, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, pinned_ip=None, **kw):
            super().__init__(host, port=port, timeout=timeout, **kw)
            self._pinned_ip = pinned_ip

        def connect(self):
            target = self._pinned_ip or self.host
            self.sock = socket.create_connection((target, self.port), self.timeout, self.source_address)
            if self._tunnel_host:
                self._tunnel()

    class _PinnedHTTPSConn(http.client.HTTPSConnection):
        def __init__(self, host, port=None, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, context=None, pinned_ip=None, **kw):
            super().__init__(host, port=port, timeout=timeout, context=context, **kw)
            self._pinned_ip = pinned_ip
            self._sni_host = host

        def connect(self):
            target = self._pinned_ip or self.host
            raw_sock = socket.create_connection((target, self.port), self.timeout, self.source_address)
            ctx = self._context or ssl.create_default_context()
            self.sock = ctx.wrap_socket(raw_sock, server_hostname=self._sni_host)

    class _PinnedHTTPHandler(urllib.request.HTTPHandler):
        def http_open(self, req):
            clean_u, pinned_ip = resolve_public_http_url(req.full_url)
            if not clean_u or not pinned_ip:
                raise urllib.error.URLError("Blocked non-public target")
            return self.do_open(
                lambda host, **kw: _PinnedHTTPConn(host, pinned_ip=pinned_ip, **kw),
                req,
            )

    class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
        def https_open(self, req):
            clean_u, pinned_ip = resolve_public_http_url(req.full_url)
            if not clean_u or not pinned_ip:
                raise urllib.error.URLError("Blocked non-public target")
            return self.do_open(
                lambda host, **kw: _PinnedHTTPSConn(host, pinned_ip=pinned_ip, **kw),
                req,
            )

    class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            abs_url = urllib.parse.urljoin(req.full_url, newurl)
            if not validate_public_http_url(abs_url):
                raise urllib.error.URLError("Blocked redirect to non-public target")
            return super().redirect_request(req, fp, code, msg, headers, abs_url)

    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _PinnedHTTPHandler,
        _PinnedHTTPSHandler,
        _SafeRedirectHandler,
    )


def sync_emojis(
    store: VaultStore,
    account_id: int,
    media_dir: Path,
    meta: dict[str, dict],
    *,
    limit: int = 6000,
    max_download: int = 400,
    force: bool = False,
) -> dict[str, Any]:
    """Index existing emojis on disk, download missing top emojis concurrently (SSRF-safe), and link."""
    emoji_meta = meta["emoji_meta"]
    freq: collections.Counter[str] = collections.Counter()
    raw_urls: dict[str, str] = {}
    for items in emoji_meta.values():
        for md5_val, cdn in items:
            freq[md5_val] += 1
            if cdn and md5_val not in raw_urls:
                raw_urls[md5_val] = cdn

    edir = media_dir / "emoji"
    edir.mkdir(parents=True, exist_ok=True)

    # First index ALL already-downloaded files on disk (instant, zero network!)
    idx: dict[str, str] = {}
    if edir.is_dir():
        for p in edir.iterdir():
            if p.is_file() and _RE_MD5_32.match(p.stem.lower()):
                idx[p.stem.lower()] = f"emoji/{p.name}"

    failed_scope = "failed_emoji_md5s"
    failed_set = set() if force else set(store.get_sync_state(failed_scope, []) or [])

    urls: dict[str, str] = {}
    to_fetch: list[str] = []
    for md5_val, _ in freq.most_common(limit):
        if md5_val in idx or md5_val in failed_set or md5_val not in raw_urls:
            continue
        safe_u = validate_public_http_url(raw_urls[md5_val])
        if not safe_u:
            continue
        urls[md5_val] = safe_u
        to_fetch.append(md5_val)
        if len(to_fetch) >= max_download:
            break

    opener = _build_pinned_opener()
    downloaded = 0

    def _fetch_one(md5_val: str) -> tuple[str, str | None]:
        try:
            req = urllib.request.Request(
                urls[md5_val],
                headers={"User-Agent": "Mozilla/5.0", "Referer": "https://wx.qq.com/"},
            )
            with opener.open(req, timeout=4) as resp:
                blob = resp.read(MAX_EMOJI_BYTES + 1)
            if len(blob) < 64 or len(blob) > MAX_EMOJI_BYTES:
                return md5_val, None
            ext = (
                ".gif"
                if blob[:3] == b"GIF"
                else ".png"
                if blob[:8] == b"\x89PNG\r\n\x1a\n"
                else ".jpg"
                if blob[:3] == b"\xff\xd8\xff"
                else ".webp"
                if (blob[:4] == b"RIFF" and blob[8:12] == b"WEBP")
                else ""
            )
            if not ext:
                return md5_val, None
            atomic_write_bytes(edir / f"{md5_val}{ext}", blob)
            return md5_val, f"emoji/{md5_val}{ext}"
        except Exception as exc:
            log.debug("Emoji fetch failed %s: %s", md5_val, exc)
            return md5_val, None

    if to_fetch:
        with ThreadPoolExecutor(max_workers=8) as pool:
            futs = [pool.submit(_fetch_one, m) for m in to_fetch]
            for fut in as_completed(futs):
                md5_val, rel = fut.result()
                if rel:
                    idx[md5_val] = rel
                    downloaded += 1
                else:
                    failed_set.add(md5_val)
        if len(failed_set) > 8000:
            failed_set = set(list(failed_set)[-8000:])
        store.set_sync_state(failed_scope, sorted(failed_set))

    linked = 0
    with store.write_conn() as conn:
        cond = "" if force else "AND m.media_path = ''"
        rows = conn.execute(
            "SELECT m.id, c.username, m.ts "
            "FROM messages m JOIN conversations c ON c.id = m.conv_id "
            f"WHERE m.account_id=? AND m.type='emoji' {cond}",
            (account_id,),
        ).fetchall()
        upd = []
        for mid, uname, ts in rows:
            if not ts or not uname:
                continue
            h = hashlib.md5(uname.encode("utf-8")).hexdigest()
            for md5_val, _ in emoji_meta.get((h, int(ts)), []):
                rel = idx.get(md5_val)
                if rel:
                    upd.append((f"/media/{rel}", int(mid)))
                    break
        if upd:
            conn.executemany("UPDATE messages SET media_path=? WHERE id=?", upd)
            linked = len(upd)

    return {"downloaded": downloaded, "linked": linked}


def sync_avatars(
    plain_dir: Path, store: VaultStore, media_dir: Path, *, max_download: int = 400
) -> dict[str, Any]:
    """Extract `head_image.db` + backfill missing avatars from `contact.db` URLs, and merge `avatar_index.json`."""
    src_db = plain_dir / "head_image" / "head_image.db"
    cd = plain_dir / "contact" / "contact.db"
    if not src_db.is_file() and not cd.is_file():
        return {"avatars": 0}

    names: dict[str, list[str]] = {}
    contact_urls: list[tuple[str, str]] = []
    if cd.is_file():
        cc = _ro(cd)
        try:
            cols = {r[1] for r in cc.execute("PRAGMA table_info(contact)")}
            sel = (
                "SELECT username, remark, nick_name, alias"
                + (", small_head_url" if "small_head_url" in cols else ", ''")
                + (", big_head_url" if "big_head_url" in cols else ", ''")
                + " FROM contact"
            )
            for u, rm, nk, al, sm_u, bg_u in cc.execute(sel):
                if not u:
                    continue
                aliases = [v.strip() for v in (rm, nk, al) if v and v.strip()]
                names[u] = aliases
                raw_url = (sm_u or bg_u or "").strip()
                if raw_url:
                    contact_urls.append((u, raw_url))
        except sqlite3.Error:
            pass
        finally:
            cc.close()

    adir = media_dir / "avatars"
    adir.mkdir(parents=True, exist_ok=True)
    idx_path = media_dir / "avatar_index.json"
    existing_idx: dict[str, str] = {}
    if idx_path.is_file():
        try:
            import json

            loaded_idx = json.loads(idx_path.read_text(encoding="utf-8"))
            existing_idx = loaded_idx if isinstance(loaded_idx, dict) else {}
        except Exception:
            existing_idx = {}

    n = 0
    if src_db.is_file():
        conn = _ro(src_db)
        try:
            rows = conn.execute(
                "SELECT username, image_buffer FROM head_image WHERE image_buffer IS NOT NULL"
            )
            for u, blob in rows:
                if not u or not blob or len(blob) < 64:
                    continue
                ext = "jpg"
                if blob[:8] == b"\x89PNG\r\n\x1a\n":
                    ext = "png"
                elif blob[:3] == b"GIF":
                    ext = "gif"
                fn = f"{hashlib.md5(u.encode('utf-8')).hexdigest()}.{ext}"
                dst = adir / fn
                if not dst.is_file():
                    atomic_write_bytes(dst, blob)
                existing_idx[u] = fn
                for disp in names.get(u, []):
                    existing_idx.setdefault(disp, fn)
                n += 1
        except sqlite3.Error as exc:
            log.warning("Failed extracting head_image.db: %s", exc)
        finally:
            conn.close()

    # Backfill missing avatars from contact.db URLs concurrently (SSRF-safe)
    failed_scope = "failed_avatar_users"
    failed_users = set(store.get_sync_state(failed_scope, []) or [])
    to_fetch: list[tuple[str, str]] = []
    for u, raw_u in contact_urls:
        fn_existing = existing_idx.get(u)
        if fn_existing and (adir / fn_existing).is_file():
            for disp in names.get(u, []):
                existing_idx.setdefault(disp, fn_existing)
            continue
        if u in failed_users:
            continue
        safe_u = validate_public_http_url(raw_u)
        if not safe_u:
            continue
        to_fetch.append((u, safe_u))
        if len(to_fetch) >= max_download:
            break

    fetched_urls = 0
    if to_fetch:
        opener = _build_pinned_opener()

        def _fetch_av(item: tuple[str, str]) -> tuple[str, str | None]:
            uname, url = item
            try:
                req = urllib.request.Request(
                    url, headers={"User-Agent": "Mozilla/5.0"}
                )
                with opener.open(req, timeout=4) as resp:
                    blob = resp.read(2 * 1024 * 1024 + 1)
                if len(blob) < 64 or len(blob) > 2 * 1024 * 1024:
                    return uname, None
                ext = (
                    "png"
                    if blob[:8] == b"\x89PNG\r\n\x1a\n"
                    else "gif"
                    if blob[:3] == b"GIF"
                    else "jpg"
                    if blob[:3] == b"\xff\xd8\xff"
                    else "webp"
                    if (blob[:4] == b"RIFF" and blob[8:12] == b"WEBP")
                    else ""
                )
                if not ext:
                    return uname, None
                fn = f"{hashlib.md5(uname.encode('utf-8')).hexdigest()}.{ext}"
                atomic_write_bytes(adir / fn, blob)
                return uname, fn
            except Exception:
                return uname, None

        with ThreadPoolExecutor(max_workers=8) as pool:
            for uname, fn in pool.map(_fetch_av, to_fetch):
                if fn:
                    existing_idx[uname] = fn
                    for disp in names.get(uname, []):
                        existing_idx.setdefault(disp, fn)
                    fetched_urls += 1
                else:
                    failed_users.add(uname)
        if len(failed_users) > 8000:
            failed_users = set(list(failed_users)[-8000:])
        store.set_sync_state(failed_scope, sorted(failed_users))

    atomic_write_json(idx_path, existing_idx)
    store.invalidate_caches()
    return {"avatars": n, "fetched_urls": fetched_urls, "index_entries": len(existing_idx)}


def sync_all_media(
    settings: Settings,
    store: VaultStore,
    *,
    force: bool = False,
    progress_cb: Callable[[int, str], None] | None = None,
) -> dict[str, Any]:
    """Run full media pipeline (images + WxAM + videos + voices + files + emojis + avatars) per account."""
    accounts = discover_wechat_accounts(settings.wechat_files_dir)
    if not accounts:
        return {"accounts": []}

    out: list[dict[str, Any]] = []
    errors: list[str] = []
    for acct in accounts:
        wxid = acct["wxid"]
        try:
            plain_dir = resolve_plain_dir(settings, acct["dir"])
            if not plain_dir.is_dir():
                continue
            with store.write_conn() as conn:
                account_id = store.adopt_or_ensure_account(conn, wxid, {acct["name"]}, alias=wxid)

            meta = scan_plain_media_meta(plain_dir)
            if progress_cb:
                progress_cb(60, f"{wxid}: 解码图片与原图")
            imgs = sync_images_and_wxam(
                acct["dir"],
                store,
                account_id,
                wxid,
                settings.media_dir,
                meta,
                tz_offset=settings.tz_offset,
                ffmpeg_bin=settings.ffmpeg_bin,
                ffmpeg_timeout=settings.ffmpeg_timeout,
                force=force,
            )
            if progress_cb:
                progress_cb(70, f"{wxid}: 关联视频与封面")
            vids = sync_videos(
                acct["dir"],
                store,
                account_id,
                settings.media_dir,
                meta,
                tz_offset=settings.tz_offset,
                force=force,
            )
            if progress_cb:
                progress_cb(76, f"{wxid}: 解码语音 (SILK)")
            vois = sync_voices(
                plain_dir, store, account_id, settings.media_dir, force=force
            )
            if progress_cb:
                progress_cb(80, f"{wxid}: 索引本地文件")
            fils = sync_files(
                acct["dir"], store, account_id, settings.media_dir, force=force
            )
            if progress_cb:
                progress_cb(84, f"{wxid}: 同步表情包")
            emos = sync_emojis(
                store, account_id, settings.media_dir, meta, force=force
            )
            if progress_cb:
                progress_cb(90, f"{wxid}: 同步头像库")
            avs = sync_avatars(plain_dir, store, settings.media_dir)
            out.append(
                {
                    "wxid": wxid,
                    "images": imgs,
                    "videos": vids,
                    "voices": vois,
                    "files": fils,
                    "emojis": emos,
                    "avatars": avs,
                }
            )
        except Exception as exc:
            log.exception("sync_all_media error for %s", wxid)
            errors.append(f"{wxid}: {exc}")
            out.append({"wxid": wxid, "error": str(exc)})

    store.invalidate_caches()
    summary: dict[str, Any] = {"accounts": out}
    if errors:
        summary["error"] = "; ".join(errors)
    return summary
