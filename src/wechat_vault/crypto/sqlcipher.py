"""Single-source SQLCipher 4 streaming decryption, HMAC verification, and Decrypt Judge."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import sqlite3
import struct
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..io_utils import atomic_write_json

try:
    from Crypto.Cipher import AES as _AES
except ImportError:  # pragma: no cover
    try:
        from Cryptodome.Cipher import AES as _AES
    except ImportError:
        _AES = None

log = logging.getLogger(__name__)

PAGE_SZ = 4096
RESERVE = 80
IV_OFF = 4016
HMAC_OFF = 4032
SALT_SZ = 16
PBKDF2_ROUNDS = 256_000
SQLITE_HEADER = b"SQLite format 3\x00"

PASSPHRASE_FILE = "passphrase.json"
ALL_KEYS_FILE = "all_keys.json"

_RE_HEX32 = re.compile(r"^[0-9a-fA-F]{32}$")
_RE_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
_RE_HEX96 = re.compile(r"^[0-9a-fA-F]{96}$")


def derive_aes_key(passphrase_hex: str, salt: bytes) -> bytes:
    """Derive 32-byte AES-256-CBC key from 64-hex passphrase and 16-byte file salt."""
    pw = (passphrase_hex or "").strip().lower()
    if not _RE_HEX64.match(pw):
        raise ValueError(f"passphrase must be 64 hex chars, got {len(pw)}")
    if len(salt) != SALT_SZ:
        raise ValueError(f"salt must be {SALT_SZ} bytes, got {len(salt)}")
    return hashlib.pbkdf2_hmac(
        "sha512", bytes.fromhex(pw), salt, PBKDF2_ROUNDS, dklen=32
    )


def derive_mac_key(aes_key: bytes, salt: bytes) -> bytes:
    """Derive SQLCipher 4 HMAC key: PBKDF2-HMAC-SHA512(aes_key, salt ^ 0x3a, 2)."""
    mac_salt = bytes(b ^ 0x3A for b in salt)
    return hashlib.pbkdf2_hmac("sha512", aes_key, mac_salt, 2, dklen=32)


def verify_page_hmac(page: bytes, page_no_1based: int, mac_key: bytes) -> bool:
    """Verify SQLCipher 4 SHA-512 HMAC for a single 4096-byte page."""
    if len(page) != PAGE_SZ:
        return False
    start = SALT_SZ if page_no_1based == 1 else 0
    hmac_data = page[start:HMAC_OFF] + struct.pack("<I", page_no_1based)
    expected = hmac.new(mac_key, hmac_data, hashlib.sha512).digest()
    return hmac.compare_digest(expected, page[HMAC_OFF:PAGE_SZ])


def decrypt_page0(page0: bytes, aes_key: bytes) -> bytes | None:
    """Decrypt page 0 and reconstruct SQLite header."""
    if _AES is None:
        raise RuntimeError("pycryptodome is required for SQLCipher decryption")
    if len(page0) < PAGE_SZ or len(aes_key) != 32:
        return None
    iv = page0[IV_OFF:HMAC_OFF]
    ct = page0[SALT_SZ:IV_OFF]
    try:
        pt = _AES.new(aes_key, _AES.MODE_CBC, iv).decrypt(ct)
    except ValueError as exc:
        log.debug("page0 decrypt failed: %s", exc)
        return None
    return SQLITE_HEADER + pt + (b"\x00" * RESERVE)


def looks_like_sqlite_page0(page: bytes) -> bool:
    """Validate SQLite 3 page 0 structural invariants."""
    if len(page) < 100 or not page.startswith(SQLITE_HEADER):
        return False
    (psz,) = struct.unpack(">H", page[16:18])
    if psz == 1:
        psz = 65536
    if psz < 512 or psz > 65536 or (psz & (psz - 1)):
        return False
    if page[18] not in (1, 2) or page[19] not in (1, 2):
        return False
    if page[21] != 64 or page[22] != 32 or page[23] != 32:
        return False
    if struct.unpack(">I", page[44:48])[0] not in (1, 2, 3, 4):
        return False
    return struct.unpack(">I", page[56:60])[0] in (1, 2, 3)


def decrypt_db_stream(
    src: Path,
    dst: Path,
    *,
    enc_key_hex: str = "",
    passphrase_hex: str = "",
    verify_hmac: bool = True,
) -> bool:
    """Stream-decrypt a SQLCipher 4 DB page by page with HMAC verification & atomic replace."""
    if _AES is None:
        log.error("pycryptodome missing; cannot decrypt %s", src)
        return False
    src_path = Path(src)
    dst_path = Path(dst)
    try:
        fsize = src_path.stat().st_size
    except OSError as exc:
        log.warning("Cannot stat %s: %s", src_path.name, exc)
        return False
    if fsize < PAGE_SZ or (fsize % PAGE_SZ) != 0:
        log.warning("Invalid/truncated SQLCipher DB size for %s: %d", src_path.name, fsize)
        return False

    n_pages = fsize // PAGE_SZ
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(dst_path.parent), prefix=f".{dst_path.name}.", suffix=".tmp"
    )
    tmp_path = Path(tmp_name)
    fd_owned = True
    succeeded = False

    def _pick_keys(page0_bytes: bytes, *, prefer_enc_only: bool = False) -> tuple[bytes, bytes] | None:
        salt = page0_bytes[:SALT_SZ]
        if not prefer_enc_only and passphrase_hex:
            try:
                ak = derive_aes_key(passphrase_hex, salt)
                mk = derive_mac_key(ak, salt) if verify_hmac else b""
                return ak, mk
            except ValueError as exc:
                log.warning("Invalid passphrase for %s: %s", src_path.name, exc)
                if not enc_key_hex:
                    return None
        kh = (enc_key_hex or "").strip().lower()
        if not _RE_HEX64.match(kh):
            log.error("Invalid enc_key length for %s", src_path.name)
            return None
        ak = bytes.fromhex(kh)
        mk = derive_mac_key(ak, salt) if verify_hmac else b""
        return ak, mk

    try:
        with open(src_path, "rb") as fin:
            fd_owned = False
            with os.fdopen(fd, "wb") as fout:
                page0 = fin.read(PAGE_SZ)
                if len(page0) < PAGE_SZ:
                    return False

                key_pair = _pick_keys(page0, prefer_enc_only=False)
                if key_pair is None:
                    return False
                aes_key, mac_key = key_pair

                # Validate page0; fall back to enc_key_hex if passphrase mismatches a single DB
                if verify_hmac and not verify_page_hmac(page0, 1, mac_key):
                    if passphrase_hex and enc_key_hex:
                        fb = _pick_keys(page0, prefer_enc_only=True)
                        if fb and verify_page_hmac(page0, 1, fb[1]):
                            aes_key, mac_key = fb
                        else:
                            log.warning("HMAC mismatch on page 1 of %s (wrong key or torn write)", src_path.name)
                            return False
                    else:
                        log.warning("HMAC mismatch on page 1 of %s (wrong key or torn write)", src_path.name)
                        return False

                zero_res = b"\x00" * RESERVE
                for page_idx in range(n_pages):
                    page = page0 if page_idx == 0 else fin.read(PAGE_SZ)
                    if len(page) < PAGE_SZ:
                        log.warning("Truncated page %d in %s", page_idx, src_path.name)
                        return False
                    if page_idx > 0 and verify_hmac and not verify_page_hmac(page, page_idx + 1, mac_key):
                        log.warning(
                            "HMAC mismatch on page %d of %s (wrong key or torn write)",
                            page_idx + 1,
                            src_path.name,
                        )
                        return False
                    iv = page[IV_OFF:HMAC_OFF]
                    if page_idx == 0:
                        ct = page[SALT_SZ:IV_OFF]
                        pt = _AES.new(aes_key, _AES.MODE_CBC, iv).decrypt(ct)
                        plain_page = SQLITE_HEADER + pt + zero_res
                        if not looks_like_sqlite_page0(plain_page):
                            if passphrase_hex and enc_key_hex:
                                fb = _pick_keys(page0, prefer_enc_only=True)
                                if fb and (not verify_hmac or verify_page_hmac(page0, 1, fb[1])):
                                    pt_fb = _AES.new(fb[0], _AES.MODE_CBC, iv).decrypt(ct)
                                    pp_fb = SQLITE_HEADER + pt_fb + zero_res
                                    if looks_like_sqlite_page0(pp_fb):
                                        aes_key, mac_key = fb
                                        plain_page = pp_fb
                            if not looks_like_sqlite_page0(plain_page):
                                log.warning("Decrypted page 0 invalid SQLite header: %s", src_path.name)
                                return False
                        fout.write(plain_page)
                    else:
                        ct = page[:IV_OFF]
                        pt = _AES.new(aes_key, _AES.MODE_CBC, iv).decrypt(ct)
                        fout.write(pt)
                        fout.write(zero_res)

                fout.flush()
                try:
                    os.fsync(fout.fileno())
                except OSError:
                    pass

        os.replace(tmp_path, dst_path)
        succeeded = True
        return True
    finally:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
        if not succeeded:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


def judge_db(
    db_path: Path,
    *,
    passphrase_hex: str = "",
    enc_key_hex: str = "",
    full: bool = False,
) -> bool:
    """Decrypt Judge: verify key against real SQLCipher 4 database (page 0 + optional full sqlite3 open)."""
    if _AES is None:
        raise RuntimeError("pycryptodome is required for decrypt verification")
    p = Path(db_path)
    try:
        with open(p, "rb") as f:
            page0 = f.read(PAGE_SZ)
    except OSError:
        return False
    if len(page0) < PAGE_SZ:
        return False

    salt = page0[:SALT_SZ]
    if passphrase_hex:
        try:
            aes_key = derive_aes_key(passphrase_hex, salt)
        except ValueError:
            return False
    elif enc_key_hex:
        kh = enc_key_hex.strip().lower()
        if not _RE_HEX64.match(kh):
            return False
        aes_key = bytes.fromhex(kh)
    else:
        return False

    mac_key = derive_mac_key(aes_key, salt)
    if not verify_page_hmac(page0, 1, mac_key):
        return False

    plain_p0 = decrypt_page0(page0, aes_key)
    if plain_p0 is None or not looks_like_sqlite_page0(plain_p0):
        return False

    if not full:
        return True

    with tempfile.TemporaryDirectory() as td:
        out_db = Path(td) / "judge.db"
        if not decrypt_db_stream(
            p,
            out_db,
            enc_key_hex=enc_key_hex if not passphrase_hex else "",
            passphrase_hex=passphrase_hex,
            verify_hmac=True,
        ):
            return False
        try:
            conn = sqlite3.connect(f"{out_db.as_uri()}?mode=ro", uri=True)
            try:
                conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
                return True
            finally:
                conn.close()
        except sqlite3.Error:
            return False


def _normalize_entry(val: Any) -> dict[str, str] | None:
    if isinstance(val, str):
        v = val.strip().lower()
        if _RE_HEX96.match(v):
            return {"enc_key": v[:64], "salt": v[64:96]}
        if _RE_HEX64.match(v):
            return {"enc_key": v, "salt": ""}
        return None
    if isinstance(val, dict):
        ek = str(val.get("enc_key") or "").strip().lower()
        salt = str(val.get("salt") or "").strip().lower()
        if _RE_HEX96.match(ek):
            return {"enc_key": ek[:64], "salt": salt if _RE_HEX32.match(salt) else ek[64:96]}
        if _RE_HEX64.match(ek):
            return {"enc_key": ek, "salt": salt if _RE_HEX32.match(salt) else ""}
    return None


def normalize_key_payload(obj: Any) -> dict[str, Any]:
    """Parse raw 64/96 hex or JSON object (passphrase.json / all_keys.json / legacy flat) into normalized dict."""
    out: dict[str, Any] = {
        "passphrase": "",
        "keys": {},
        "universal": None,
        "meta": {},
    }
    if isinstance(obj, str):
        v = obj.strip().lower()
        if _RE_HEX64.match(v):
            out["passphrase"] = v
            return out
        if _RE_HEX96.match(v):
            out["universal"] = {"enc_key": v[:64], "salt": v[64:96]}
            return out
        raise ValueError("Input must be 64-hex passphrase, 96-hex key, or JSON")

    if not isinstance(obj, dict):
        raise ValueError("Key payload must be JSON object or hex string")

    if isinstance(obj.get("meta"), dict):
        for mk in ("wxid", "captured_at", "source", "wechat_version", "db_dir"):
            if mk in obj["meta"] and isinstance(obj["meta"][mk], str):
                out["meta"][mk] = obj["meta"][mk]
    for mk in ("wxid", "captured_at", "source", "wechat_version", "db_dir"):
        if mk in obj and isinstance(obj[mk], str) and mk not in out["meta"]:
            out["meta"][mk] = obj[mk]

    raw_pass = obj.get("passphrase")
    if isinstance(raw_pass, str) and raw_pass.strip():
        pw = raw_pass.strip().lower()
        if not _RE_HEX64.match(pw):
            raise ValueError(f"passphrase must be 64 hex chars, got {len(pw)}")
        out["passphrase"] = pw

    keys_src = obj.get("keys") if isinstance(obj.get("keys"), dict) else obj
    for rel, val in (keys_src or {}).items():
        if rel in ("passphrase", "db_dir", "wxid", "captured_at", "source", "wechat_version", "meta"):
            continue
        ent = _normalize_entry(val)
        if ent:
            out["keys"][str(rel)] = ent
    return out


def _keys_file_lock(keys_dir: Path):
    """Cross-process exclusive file lock for safe all_keys.json read-modify-write."""
    import contextlib

    @contextlib.contextmanager
    def _ctx():
        keys_dir.mkdir(parents=True, exist_ok=True)
        lock_path = keys_dir / ".keys.lock"
        fh = open(lock_path, "a+b")
        try:
            try:
                import fcntl  # type: ignore

                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            except ImportError:
                import msvcrt

                fh.seek(0)
                if fh.seek(0, os.SEEK_END) == 0:
                    fh.write(b"0")
                    fh.flush()
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
            yield
        finally:
            try:
                import fcntl  # type: ignore

                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except ImportError:
                try:
                    import msvcrt

                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
            fh.close()

    return _ctx()


def load_key_material(
    keys_dir: Path, *, wxid: str = ""
) -> tuple[dict[str, dict[str, str]], str, str]:
    """Load account-scoped `all_keys.json` and `passphrase.json` from `keys_dir`.

    Returns `(keys_dict, passphrase_hex, error_message)`.
    """
    keys: dict[str, dict[str, str]] = {}
    passphrase_hex = ""

    ak_path = keys_dir / ALL_KEYS_FILE
    if ak_path.is_file():
        try:
            raw = json.loads(ak_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                parsed = normalize_key_payload(raw)
                keys = dict(parsed["keys"])
                if not passphrase_hex and parsed["passphrase"]:
                    passphrase_hex = parsed["passphrase"]
                accts = raw.get("accounts")
                if wxid and isinstance(accts, dict):
                    acct_raw = accts.get(wxid)
                    if isinstance(acct_raw, dict):
                        acct_norm: dict[str, dict[str, str]] = {}
                        for rel, val in acct_raw.items():
                            ent = _normalize_entry(val)
                            if ent:
                                acct_norm[str(rel)] = ent
                        if acct_norm:
                            # Account-scoped keys take precedence over legacy flat entries
                            keys = {**keys, **acct_norm}
        except (OSError, ValueError) as exc:
            log.warning("Failed to parse %s: %s", ak_path, exc)

    pp_path = keys_dir / PASSPHRASE_FILE
    if pp_path.is_file():
        try:
            raw_pp = json.loads(pp_path.read_text(encoding="utf-8"))
            v = str(raw_pp.get("passphrase") or "").strip().lower()
            if _RE_HEX64.match(v):
                passphrase_hex = v
        except (OSError, ValueError) as exc:
            log.warning("Failed to parse %s: %s", pp_path, exc)

    if not keys and not passphrase_hex:
        return (
            {},
            "",
            f"No valid key material in {keys_dir} (need passphrase.json or all_keys.json)",
        )
    return keys, passphrase_hex, ""


def save_key_material(
    keys_dir: Path,
    *,
    passphrase_hex: str = "",
    keys: dict[str, Any] | None = None,
    wxid: str = "",
    source: str = "web",
    db_dir: str = "",
    wechat_version: str = "",
    merge_keys: bool = True,
) -> dict[str, str]:
    """Atomically persist `passphrase.json` and/or account-scoped `all_keys.json` (0600, locked)."""
    written: dict[str, str] = {}
    keys_dir.mkdir(parents=True, exist_ok=True)
    with _keys_file_lock(keys_dir):
        if passphrase_hex:
            pw = passphrase_hex.strip().lower()
            if not _RE_HEX64.match(pw):
                raise ValueError("Invalid 64-hex passphrase")
            doc = {
                "passphrase": pw,
                "wxid": wxid,
                "captured_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "source": source,
                "wechat_version": wechat_version,
            }
            p = keys_dir / PASSPHRASE_FILE
            atomic_write_json(p, doc, mode=0o600)
            written[PASSPHRASE_FILE] = str(p)

        if keys is not None:
            p2 = keys_dir / ALL_KEYS_FILE
            flat_norm: dict[str, dict[str, str]] = {}
            accts_norm: dict[str, dict[str, dict[str, str]]] = {}
            eff_db_dir = db_dir
            if merge_keys and p2.is_file():
                try:
                    old_obj = json.loads(p2.read_text("utf-8"))
                    if isinstance(old_obj, dict):
                        if not eff_db_dir and isinstance(old_obj.get("db_dir"), str):
                            eff_db_dir = old_obj["db_dir"]
                        old_raw = old_obj.get("keys") if isinstance(old_obj.get("keys"), dict) else old_obj
                        for rel, val in (old_raw or {}).items():
                            if rel in ("accounts", "db_dir", "keys", "passphrase", "wxid", "captured_at", "source", "wechat_version", "meta"):
                                continue
                            ent = _normalize_entry(val)
                            if ent:
                                flat_norm[str(rel)] = ent
                        old_accts = old_obj.get("accounts")
                        if isinstance(old_accts, dict):
                            for ak, adict in old_accts.items():
                                if isinstance(adict, dict):
                                    bucket: dict[str, dict[str, str]] = {}
                                    for rel, val in adict.items():
                                        ent = _normalize_entry(val)
                                        if ent:
                                            bucket[str(rel)] = ent
                                    if bucket:
                                        accts_norm[str(ak)] = bucket
                except (OSError, json.JSONDecodeError):
                    pass

            clean_new: dict[str, dict[str, str]] = {}
            for rel, val in keys.items():
                ent = _normalize_entry(val)
                if ent:
                    clean_new[str(rel)] = ent

            if wxid:
                target_bucket = dict(accts_norm.get(wxid, {})) if merge_keys else {}
                target_bucket.update(clean_new)
                accts_norm[wxid] = target_bucket
                # Keep top-level `keys` synced only when there is a single account
                if len(accts_norm) == 1:
                    flat_norm.update(clean_new)
            else:
                flat_norm.update(clean_new)

            doc2: dict[str, Any] = {"db_dir": eff_db_dir, "keys": flat_norm}
            if accts_norm:
                doc2["accounts"] = accts_norm
            atomic_write_json(p2, doc2, mode=0o600)
            written[ALL_KEYS_FILE] = str(p2)

    return written


def probe_db_dir(
    db_dir: Path,
    *,
    passphrase_hex: str = "",
    keys: dict[str, dict[str, str]] | None = None,
    extras: list[dict[str, str] | str] | None = None,
    full: bool = False,
) -> dict[str, Any]:
    """Run Decrypt Judge across all `.db` files under `db_dir`; returns ONLY verified keys."""
    root = Path(db_dir)
    if not root.is_dir():
        raise ValueError(f"db_storage directory not found: {root}")
    candidate_keys: dict[str, dict[str, str]] = {
        k: dict(v) for k, v in (keys or {}).items()
    }
    verified_keys: dict[str, dict[str, str]] = {}
    extras_list: list[dict[str, str]] = []
    for item in (extras or []):
        if isinstance(item, str):
            s = item.strip().lower()
            if _RE_HEX64.match(s) or _RE_HEX96.match(s):
                extras_list.append({"enc_key": s[:64]})
        elif isinstance(item, dict):
            ek = str(item.get("enc_key") or "").strip().lower()
            if _RE_HEX64.match(ek):
                extras_list.append({"enc_key": ek})
    ok: list[str] = []
    failed: list[str] = []
    skipped: list[str] = []

    dbs = sorted(p for p in root.rglob("*.db") if p.is_file())
    for db in dbs:
        rel = db.relative_to(root).as_posix()
        try:
            with open(db, "rb") as f:
                salt = f.read(SALT_SZ)
        except OSError:
            skipped.append(rel)
            continue
        if len(salt) < SALT_SZ:
            skipped.append(rel)
            continue
        salt_hex = salt.hex()
        matched = False

        if passphrase_hex and judge_db(db, passphrase_hex=passphrase_hex, full=full):
            verified_keys[rel] = {
                "enc_key": derive_aes_key(passphrase_hex, salt).hex(),
                "salt": salt_hex,
            }
            matched = True
        elif rel in candidate_keys and judge_db(
            db, enc_key_hex=candidate_keys[rel].get("enc_key", ""), full=full
        ):
            verified_keys[rel] = {
                "enc_key": str(candidate_keys[rel].get("enc_key", "")).lower(),
                "salt": salt_hex,
            }
            matched = True
        else:
            cands = list(extras_list)
            seen = {c.get("enc_key", "") for c in cands}
            for ent in (*verified_keys.values(), *candidate_keys.values()):
                ek = ent.get("enc_key", "")
                if ek and ek not in seen:
                    seen.add(ek)
                    cands.append({"enc_key": ek})
            tried = False
            for cand in cands:
                ek = cand.get("enc_key", "")
                if ek:
                    tried = True
                    if judge_db(db, enc_key_hex=ek, full=full):
                        verified_keys[rel] = {"enc_key": ek, "salt": salt_hex}
                        matched = True
                        break
            if not matched:
                if (rel in candidate_keys) or passphrase_hex or tried or extras_list:
                    failed.append(rel)
                else:
                    skipped.append(rel)

        if matched:
            ok.append(rel)

    return {
        "ok": ok,
        "failed": failed,
        "skipped": skipped,
        "keys": verified_keys,
        "verified_keys": verified_keys,
    }


def _repack_sqlite_with_reserve(plain_db: Path, reserve: int = RESERVE) -> bytes:
    """Copy a standard SQLite DB into a 4096-byte-page SQLite DB with ``reserve`` bytes/page."""
    import sqlite3
    import tempfile

    with tempfile.TemporaryDirectory(prefix="wv_repack_") as td:
        rep_path = Path(td) / "repacked.db"
        c = sqlite3.connect(str(rep_path))
        try:
            c.execute(f"PRAGMA page_size = {PAGE_SZ}")
            c.execute("PRAGMA journal_mode = DELETE")
            c.execute("VACUUM")
        finally:
            c.close()

        hdr = bytearray(rep_path.read_bytes())
        if len(hdr) < PAGE_SZ:
            raise RuntimeError("Initialized SQLite DB smaller than one page")
        hdr[20] = reserve
        # Page 1 B-tree header holds cell content start offset at [105:107] (= usable_size when empty)
        struct.pack_into(">H", hdr, 105, PAGE_SZ - reserve)
        rep_path.write_bytes(bytes(hdr))

        dst = sqlite3.connect(str(rep_path))
        try:
            dst.execute("ATTACH DATABASE ? AS src_db", (str(plain_db),))
            objs = dst.execute(
                "SELECT type, name, sql FROM src_db.sqlite_master "
                "WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' "
                "ORDER BY CASE type WHEN 'table' THEN 0 WHEN 'index' THEN 1 WHEN 'trigger' THEN 2 ELSE 3 END"
            ).fetchall()
            for obj_type, name, ddl in objs:
                dst.execute(ddl)
                if obj_type == "table":
                    qname = name.replace('"', '""')
                    cols = [
                        r[1] for r in dst.execute(f'PRAGMA src_db.table_info("{qname}")').fetchall()
                    ]
                    if not cols:
                        continue
                    col_list = ", ".join(f'"{col.replace(chr(34), chr(34) * 2)}"' for col in cols)
                    if "without rowid" in ddl.lower():
                        dst.execute(
                            f'INSERT INTO main."{qname}" ({col_list}) SELECT {col_list} FROM src_db."{qname}"'
                        )
                    else:
                        dst.execute(
                            f'INSERT INTO main."{qname}" (rowid, {col_list}) '
                            f'SELECT rowid, {col_list} FROM src_db."{qname}"'
                        )
            dst.commit()
            dst.execute("DETACH DATABASE src_db")
        finally:
            dst.close()
        return rep_path.read_bytes()


def encrypt_test_db_sqlcipher4(
    plain_db: Path, enc_db: Path, passphrase_hex: str, salt: bytes | None = None
) -> bytes:
    """Encrypt a standard SQLite DB into authentic SQLCipher 4 format (with valid page HMACs).

    Used by automated tests to exercise real SQLCipher 4 decryption & tamper detection.
    """
    if _AES is None:
        raise RuntimeError("pycryptodome is required")
    raw = Path(plain_db).read_bytes()
    if len(raw) < PAGE_SZ or len(raw) % PAGE_SZ != 0:
        raise ValueError("Plain SQLite DB size must be a positive multiple of 4096 bytes")
    if raw[20] != RESERVE:
        raw = _repack_sqlite_with_reserve(Path(plain_db), RESERVE)
        if len(raw) < PAGE_SZ or len(raw) % PAGE_SZ != 0 or raw[20] != RESERVE:
            raise RuntimeError("Failed to repack SQLite DB with SQLCipher reserve bytes")

    salt_bytes = salt if salt is not None else secrets.token_bytes(SALT_SZ)
    aes_key = derive_aes_key(passphrase_hex, salt_bytes)
    mac_key = derive_mac_key(aes_key, salt_bytes)

    n_pages = len(raw) // PAGE_SZ
    out = bytearray()
    for page_idx in range(n_pages):
        pt_page = raw[page_idx * PAGE_SZ : (page_idx + 1) * PAGE_SZ]
        iv = secrets.token_bytes(16)
        if page_idx == 0:
            ct = _AES.new(aes_key, _AES.MODE_CBC, iv).encrypt(pt_page[SALT_SZ:IV_OFF])
            body = salt_bytes + ct + iv
            hmac_in = ct + iv + struct.pack("<I", 1)
        else:
            ct = _AES.new(aes_key, _AES.MODE_CBC, iv).encrypt(pt_page[:IV_OFF])
            body = ct + iv
            hmac_in = ct + iv + struct.pack("<I", page_idx + 1)
        mac = hmac.new(mac_key, hmac_in, hashlib.sha512).digest()
        out.extend(body)
        out.extend(mac)

    Path(enc_db).parent.mkdir(parents=True, exist_ok=True)
    Path(enc_db).write_bytes(bytes(out))
    return salt_bytes
