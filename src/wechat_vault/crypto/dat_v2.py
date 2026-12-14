"""WeChat 4.x .dat V2 offline key derivation, decryption, and legacy XOR fallback."""

from __future__ import annotations

import collections
import glob
import hashlib
import logging
import os
import re
import struct
import multiprocessing as mp
from pathlib import Path

try:
    from Crypto.Cipher import AES as _AES
except ImportError:  # pragma: no cover
    try:
        from Cryptodome.Cipher import AES as _AES
    except ImportError:
        _AES = None

log = logging.getLogger(__name__)

V2_MAGIC = b"\x07\x08V2\x08\x07"
FIXED_BLOCK = bytes.fromhex("4b34278883a017cadb25201c644dafad")

IMAGE_MAGIC: dict[bytes, str] = {
    b"\xff\xd8\xff": "jpg",
    b"\x89PNG\r\n\x1a\n": "png",
    b"GIF87a": "gif",
    b"GIF89a": "gif",
    b"RIFF": "webp",
    b"BM": "bmp",
    b"wxgf": "wxgf",
}

JPEG_STRICT = {
    b"\xff\xd8\xff\xe0",
    b"\xff\xd8\xff\xe1",
    b"\xff\xd8\xff\xdb",
    b"\xff\xd8\xff\xee",
    b"\xff\xd8\xff\xed",
    b"\xff\xd8\xff\xfe",
}

_META_DAT_STEMS = frozenset(
    {
        "alt_name",
        "detail",
        "phoneid",
        "backup_time",
        "phone_history",
        "roam_device_info",
        "device_info",
        "session_info",
        "contact_info",
        "backup",
        "manifest",
        "index_info",
    }
)
_META_DAT_NAMES = frozenset(f"{s}.dat" for s in _META_DAT_STEMS) | frozenset(
    {"backup.attr", "backup_time.dat"}
)


def is_metadata_dat(path_or_name: str | Path) -> bool:
    """Return True if filename is a non-media WeChat metadata .dat file."""
    name = str(path_or_name).replace("\\", "/").rsplit("/", 1)[-1].lower()
    if name in _META_DAT_NAMES:
        return True
    stem = name[:-4] if name.endswith(".dat") else name
    return stem in _META_DAT_STEMS


def xor_table(xor_key: int) -> bytes:
    """Build 256-byte translation table for fast single-byte XOR."""
    return bytes.maketrans(bytes(range(256)), bytes(b ^ xor_key for b in range(256)))


def derive_xor_key(thumbs: list[str], sample: int = 120) -> int | None:
    """Infer account-level XOR byte from JPEG EOI (FF D9) tail of thumbnail *_t.dat files."""
    votes: collections.Counter[int] = collections.Counter()
    subset = thumbs[:sample]
    for p in subset:
        try:
            with open(p, "rb") as f:
                f.seek(-2, os.SEEK_END)
                t = f.read(2)
        except OSError:
            continue
        if len(t) == 2:
            votes[t[0] ^ 0xFF] += 1
    if not votes:
        return None
    k, n = votes.most_common(1)[0]
    return k if n >= max(3, len(subset) // 4) else None


def aes_key_of(code: int, wxid: str) -> bytes:
    """Derive 16-byte AES-128-ECB key from integer code and wxid."""
    return hashlib.md5(f"{code}{wxid}".encode("utf-8")).hexdigest()[:16].encode("ascii")


def _strict_ok(block: bytes, key: bytes) -> bool:
    if _AES is None:
        return False
    try:
        pt = _AES.new(key, _AES.MODE_ECB).decrypt(block)
    except ValueError:
        return False
    return pt[:4] in JPEG_STRICT


_SCAN_CTX: dict = {}


def _scan_init(blocks: list[bytes], wxid: str) -> None:
    _SCAN_CTX["blocks"] = blocks
    _SCAN_CTX["wxid"] = wxid


def _scan_worker(rng: tuple[int, int]) -> int | None:
    lo, hi = rng
    blocks: list[bytes] = _SCAN_CTX["blocks"]
    wxid: str = _SCAN_CTX["wxid"]
    for code in range(lo, hi, 256):
        key = aes_key_of(code, wxid)
        if not _strict_ok(blocks[0], key):
            continue
        if all(_strict_ok(b, key) for b in blocks[1:3]):
            return code
    return None


def find_code(
    blocks: list[bytes], wxid: str, xor_key: int, workers: int = 4
) -> int | None:
    """Search 2^24 code candidates matching `(code & 0xff) == xor_key` with 256-aligned partitions."""
    if not blocks:
        return None
    n_units = 2**32 // 256
    per = (n_units + workers - 1) // workers
    jobs: list[tuple[int, int]] = []
    for i in range(workers):
        u0 = i * per
        if u0 >= n_units:
            break
        u1 = min(u0 + per, n_units)
        lo = u0 * 256
        while lo < u1 * 256 and (lo & 0xFF) != xor_key:
            lo += 1
        hi = u1 * 256
        if lo < hi:
            jobs.append((lo, hi))

    if workers <= 1 or len(jobs) == 1:
        _scan_init(blocks, wxid)
        for job in jobs:
            hit = _scan_worker(job)
            if hit is not None:
                return hit
        return None

    ctx = mp.get_context("spawn")
    pool = ctx.Pool(workers, _scan_init, (blocks, wxid))
    found_code: int | None = None
    terminated = False
    try:
        for res in pool.imap_unordered(_scan_worker, jobs):
            if res is not None:
                found_code = res
                pool.terminate()
                terminated = True
                break
        else:
            pool.close()
    except BaseException:
        if not terminated:
            pool.terminate()
        raise
    finally:
        pool.join()
    return found_code


def wxid_candidates(account_dir_name: str) -> list[str]:
    """Generate ordered wxid candidates from `<wxid>_<suffix>` directory name."""
    cands: list[str] = []
    m = re.match(r"^(wxid_[0-9A-Za-z]+)_[0-9a-fA-F]{3,10}$", account_dir_name)
    if m:
        cands.append(m.group(1))
        cands.append("".join(account_dir_name.split("_")[:2]))
    cands.append(account_dir_name)
    if "_" in account_dir_name:
        cands.append(account_dir_name.split("_", 1)[0])
    seen: set[str] = set()
    out: list[str] = []
    for c in cands:
        if c and c not in seen:
            seen.add(c)
            out.append(c)
    return out


def calibrate_v2_keys(
    attach_dir: str | Path, wxid_names: list[str] | str, workers: int = 4
) -> dict:
    """Offline calibration of `(code, xor_key, wxid, aes_key)` from thumbnail .dat files."""
    thumbs = sorted(glob.glob(str(Path(attach_dir) / "*" / "*" / "Img" / "*_t.dat")))
    if not thumbs:
        raise RuntimeError(f"No *_t.dat thumbnails found in {attach_dir}")
    xk = derive_xor_key(thumbs)
    if xk is None:
        raise RuntimeError("Could not derive xor_key from thumbnails")

    blocks: list[bytes] = []
    for p in thumbs:
        try:
            d = Path(p).read_bytes()
        except OSError:
            continue
        if d[:6] == V2_MAGIC and len(d) > 1200:
            blocks.append(d[15:31])
        if len(blocks) >= 3:
            break
    if not blocks:
        raise RuntimeError("No V2 *_t.dat thumbnails found for AES calibration")

    names = [wxid_names] if isinstance(wxid_names, str) else list(wxid_names)
    for nm in names:
        code = find_code(blocks, nm, xk, workers=workers)
        if code is not None:
            return {
                "code": code,
                "xor_key": xk,
                "wxid": nm,
                "aes_key": aes_key_of(code, nm).decode("ascii"),
            }
    raise RuntimeError("Failed to calibrate V2 AES key across wxid candidates")


def v2_strip(blob: bytes, aes_key: bytes, xor_key: int) -> bytes | None:
    """Decrypt a WeChat 4.x V2 .dat container into raw inner payload (jpg/png/gif/wxgf/...)."""
    if _AES is None or len(blob) < 64 or blob[:6] != V2_MAGIC:
        return None
    aes_size, xor_size = struct.unpack("<II", blob[6:14])
    if aes_size == 0 or (aes_size % 16) != 0:
        return None
    if 15 + aes_size + 16 + xor_size > len(blob):
        return None
    if blob[15 + aes_size : 15 + aes_size + 16] != FIXED_BLOCK:
        return None
    head = _AES.new(aes_key, _AES.MODE_ECB).decrypt(blob[15 : 15 + aes_size])
    tail = blob[15 + aes_size + 16 : 15 + aes_size + 16 + xor_size].translate(
        xor_table(xor_key)
    )
    return head + tail


def identify_image_ext(plain: bytes) -> str | None:
    """Identify image/container extension by magic bytes."""
    for magic, ext in IMAGE_MAGIC.items():
        if plain.startswith(magic):
            if ext == "webp" and plain[8:12] != b"WEBP":
                continue
            return ext
    return None


def decode_v2(blob: bytes, aes_key: bytes, xor_key: int) -> tuple[bytes, str] | None:
    """Decode V2 .dat and validate output image/container header."""
    plain = v2_strip(blob, aes_key, xor_key)
    if not plain:
        return None
    ext = identify_image_ext(plain)
    return (plain, ext) if ext else None


def strong_validate_image(buf: bytes) -> str | None:
    """Validate structural integrity of legacy plaintext/XOR-decoded image."""
    if not buf or len(buf) < 16:
        return None
    if buf[:2] == b"\xff\xd8" and buf[-2:] == b"\xff\xd9":
        return "jpg"
    if buf.startswith(b"\x89PNG\r\n\x1a\n") and b"IHDR" in buf[:32] and buf[-8:-4] == b"IEND":
        return "png"
    if buf[:6] in (b"GIF87a", b"GIF89a") and buf[-1:] == b"\x3b":
        return "gif"
    if buf[:4] == b"RIFF" and buf[8:12] == b"WEBP":
        return "webp"
    if buf[:2] == b"BM" and len(buf) >= 54:
        try:
            fsize = struct.unpack_from("<I", buf, 2)[0]
            off = struct.unpack_from("<I", buf, 10)[0]
            hsz = struct.unpack_from("<I", buf, 14)[0]
            w, h = struct.unpack_from("<ii", buf, 18)
            planes = struct.unpack_from("<H", buf, 26)[0]
            bpp = struct.unpack_from("<H", buf, 28)[0]
            if (
                fsize in (0, len(buf))
                and 54 <= off < len(buf)
                and hsz in (40, 52, 56, 108, 124)
                and 0 < w <= 20000
                and 0 < abs(h) <= 20000
                and planes == 1
                and bpp in (1, 4, 8, 16, 24, 32)
            ):
                return "bmp"
        except struct.error:
            return None
    return None


def decode_legacy_xor_or_plain(blob: bytes) -> tuple[bytes, str] | None:
    """Decode unencrypted or single-byte XOR .dat with strong structural validation."""
    if not blob or len(blob) < 16:
        return None
    ext = strong_validate_image(blob)
    if ext:
        return blob, ext
    for sig, _ext in (
        (b"\xff\xd8\xff", "jpg"),
        (b"\x89PNG\r\n\x1a\n", "png"),
        (b"GIF87a", "gif"),
        (b"GIF89a", "gif"),
    ):
        key = blob[0] ^ sig[0]
        if key == 0:
            continue
        if all((b ^ key) == s for b, s in zip(blob[: len(sig)], sig)):
            plain = blob.translate(xor_table(key))
            if strong_validate_image(plain) == _ext:
                return plain, _ext
    return None
