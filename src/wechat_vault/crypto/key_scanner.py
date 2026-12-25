"""Zero-offset SQLCipher 4 process memory key scanner for WeChat 4.x (Linux & Windows)."""

from __future__ import annotations

import logging
import os
import re
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator, Protocol

from .sqlcipher import (
    PAGE_SZ,
    SALT_SZ,
    SQLITE_HEADER,
    decrypt_page0,
    derive_aes_key,
    derive_mac_key,
    looks_like_sqlite_page0,
    verify_page_hmac,
)

log = logging.getLogger(__name__)

_RE_HEX64_BYTES = re.compile(rb"^[0-9a-fA-F]{64}$")
_RE_HEX64_FIND = re.compile(rb"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")

_NEAR_RAW_OFFSETS = (
    -32,
    -48,
    -64,
    -40,
    -56,
    -24,
    -16,
    -8,
    16,
    24,
    32,
    40,
    48,
    56,
    64,
    -72,
    -80,
    -96,
)

DEFAULT_CHUNK_BYTES = 8 * 1024 * 1024
DEFAULT_OVERLAP_BYTES = 256


@dataclass(slots=True)
class DbTarget:
    """Metadata and first page for one encrypted WeChat `.db` file."""

    rel_path: str
    path: Path
    salt: bytes
    salt_hex: str
    page0: bytes
    size_mb: float


def index_db_storage(db_storage_dir: Path) -> list[DbTarget]:
    """Enumerate all encrypted `*.db` files under `db_storage` and capture page 0."""
    root = Path(db_storage_dir)
    if not root.is_dir():
        return []
    targets: list[DbTarget] = []
    for p in sorted(root.rglob("*.db")):
        if not p.is_file():
            continue
        name_l = p.name.lower()
        if name_l.endswith(("-wal", "-shm", "-journal")):
            continue
        try:
            st = p.stat()
            if st.st_size < PAGE_SZ:
                continue
            with open(p, "rb") as f:
                page0 = f.read(PAGE_SZ)
        except OSError:
            continue
        if len(page0) < PAGE_SZ or page0.startswith(SQLITE_HEADER):
            continue
        salt = page0[:SALT_SZ]
        rel = p.relative_to(root).as_posix()
        targets.append(
            DbTarget(
                rel_path=rel,
                path=p,
                salt=salt,
                salt_hex=salt.hex(),
                page0=page0,
                size_mb=round(st.st_size / (1024 * 1024), 2),
            )
        )
    return targets


def verify_enc_key_page0(page0: bytes, enc_key_hex: str) -> bool:
    """Fast in-memory Decrypt Judge for a 32-byte raw enc_key against encrypted page 0."""
    if len(page0) < PAGE_SZ or len(enc_key_hex) != 64:
        return False
    try:
        aes_key = bytes.fromhex(enc_key_hex)
    except ValueError:
        return False
    if len(aes_key) != 32:
        return False
    mac_key = derive_mac_key(aes_key, page0[:SALT_SZ])
    if not verify_page_hmac(page0, 1, mac_key):
        return False
    plain0 = decrypt_page0(page0, aes_key)
    return plain0 is not None and looks_like_sqlite_page0(plain0)


def verify_passphrase_page0(page0: bytes, passphrase_hex: str) -> str:
    """Derive per-DB enc_key from 64-hex passphrase and verify page 0; returns enc_key_hex or ''."""
    if len(page0) < PAGE_SZ or len(passphrase_hex) != 64:
        return ""
    try:
        aes_key = derive_aes_key(passphrase_hex, page0[:SALT_SZ])
    except ValueError:
        return ""
    enc_hex = aes_key.hex()
    return enc_hex if verify_enc_key_page0(page0, enc_hex) else ""


def _record_match(
    found: dict[str, dict[str, Any]],
    target: DbTarget,
    enc_key_hex: str,
) -> None:
    found[target.rel_path] = {
        "enc_key": enc_key_hex.lower(),
        "salt": target.salt_hex,
        "size_mb": target.size_mb,
    }


def scan_buffer_for_targets(
    buf: bytes,
    targets: list[DbTarget],
    found: dict[str, dict[str, Any]],
    *,
    seen_passphrase_cands: set[str] | None = None,
) -> int:
    """Scan a memory chunk for Pattern 1 (96-hex ASCII key+salt) & Pattern 2 (raw salt + nearby key).

    Updates `found` in-place with newly verified DB entries and returns count of new matches.
    """
    if not buf:
        return 0
    new_matches = 0
    pending = [t for t in targets if t.rel_path not in found]
    if not pending:
        return 0

    for target in pending:
        # Pattern 1: ASCII 32-hex salt preceded by 64-hex enc_key (e.g. x'<64hex><32hex>')
        matched = False
        for salt_ascii in (
            target.salt_hex.encode("ascii"),
            target.salt_hex.upper().encode("ascii"),
        ):
            idx = 0
            while True:
                pos = buf.find(salt_ascii, idx)
                if pos == -1:
                    break
                if pos >= 64:
                    cand = buf[pos - 64 : pos]
                    if _RE_HEX64_BYTES.match(cand):
                        enc_hex = cand.decode("ascii").lower()
                        if verify_enc_key_page0(target.page0, enc_hex):
                            _record_match(found, target, enc_hex)
                            new_matches += 1
                            matched = True
                            break
                idx = pos + 32
            if matched:
                break
        if matched:
            continue

        # Pattern 2: Raw 16-byte salt in heap/cipher_ctx -> inspect nearby 32B slices & 64-hex tokens
        if target.salt == b"\x00" * SALT_SZ:
            continue
        idx = 0
        buf_len = len(buf)
        while True:
            pos = buf.find(target.salt, idx)
            if pos == -1:
                break
            # Avoid matching obvious DB page buffers only if page0 bytes sit right after salt
            # Inspect candidate raw 32-byte keys at common struct offsets
            for off in _NEAR_RAW_OFFSETS:
                ks = pos + off
                ke = ks + 32
                if ks < 0 or ke > buf_len:
                    continue
                raw_k = buf[ks:ke]
                if len(set(raw_k)) <= 2:
                    continue
                enc_hex = raw_k.hex()
                if verify_enc_key_page0(target.page0, enc_hex):
                    _record_match(found, target, enc_hex)
                    new_matches += 1
                    matched = True
                    break
            if matched:
                break

            # Inspect nearby ASCII 64-hex strings within +/-160 bytes
            win = buf[max(0, pos - 160) : min(buf_len, pos + 160)]
            for m in _RE_HEX64_FIND.finditer(win):
                tok = m.group(0).decode("ascii").lower()
                if verify_enc_key_page0(target.page0, tok):
                    _record_match(found, target, tok)
                    new_matches += 1
                    matched = True
                    break
                if (
                    seen_passphrase_cands is not None
                    and tok not in seen_passphrase_cands
                    and len(seen_passphrase_cands) < 64
                ):
                    seen_passphrase_cands.add(tok)
                    derived = verify_passphrase_page0(target.page0, tok)
                    if derived:
                        _record_match(found, target, derived)
                        new_matches += 1
                        matched = True
                        break
            if matched:
                break
            idx = pos + SALT_SZ

    return new_matches


def _find_linux_wechat_pids() -> list[int]:
    proc = Path("/proc")
    if not proc.is_dir():
        return []
    candidates: list[tuple[int, int]] = []
    excluded = ("crashpad", "wxocr", "wxplayer", "wxutility", "python", "wv")
    for entry in proc.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            comm = (entry / "comm").read_text(encoding="utf-8", errors="ignore").strip().lower()
            cmd_raw = (entry / "cmdline").read_bytes()
            args = [a.decode("utf-8", "ignore") for a in cmd_raw.split(b"\x00") if a]
        except OSError:
            continue
        if not args and not comm:
            continue
        exe_name = Path(args[0]).name.lower() if args else comm
        if any(bad in exe_name or bad in comm for bad in excluded):
            continue
        if exe_name in ("wechat", "weixin") or comm in ("wechat", "weixin"):
            rss = 0
            try:
                for line in (entry / "status").read_text(encoding="utf-8", errors="ignore").splitlines():
                    if line.startswith("VmRSS:"):
                        rss = int(line.split()[1])
                        break
            except (OSError, ValueError, IndexError):
                pass
            candidates.append((rss, pid))
    candidates.sort(reverse=True)
    return [pid for _, pid in candidates]


def _find_windows_wechat_pids() -> list[int]:
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)

    TH32CS_SNAPPROCESS = 0x00000002
    PROCESS_QUERY_INFORMATION = 0x0400
    PROCESS_VM_READ = 0x0010

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_void_p),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("PageFaultCount", wintypes.DWORD),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
        ]

    kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    kernel32.Process32FirstW.restype = wintypes.BOOL
    kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    kernel32.Process32NextW.restype = wintypes.BOOL
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    psapi.GetProcessMemoryInfo.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(PROCESS_MEMORY_COUNTERS),
        wintypes.DWORD,
    ]
    psapi.GetProcessMemoryInfo.restype = wintypes.BOOL

    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == ctypes.c_void_p(-1).value:
        return []

    found: list[tuple[int, int]] = []
    try:
        pe = PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        if not kernel32.Process32FirstW(snap, ctypes.byref(pe)):
            return []
        while True:
            exe = pe.szExeFile.lower()
            if exe in ("weixin.exe", "wechat.exe"):
                pid = int(pe.th32ProcessID)
                rss = 0
                h = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
                if h:
                    try:
                        pmc = PROCESS_MEMORY_COUNTERS()
                        pmc.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
                        if psapi.GetProcessMemoryInfo(h, ctypes.byref(pmc), pmc.cb):
                            rss = int(pmc.WorkingSetSize)
                    finally:
                        kernel32.CloseHandle(h)
                found.append((rss, pid))
            if not kernel32.Process32NextW(snap, ctypes.byref(pe)):
                break
    finally:
        kernel32.CloseHandle(snap)

    found.sort(reverse=True)
    return [pid for _, pid in found]


def find_wechat_pids() -> list[int]:
    """Return running WeChat / Weixin PIDs ordered by working set / RSS descending."""
    if sys.platform == "win32":
        return _find_windows_wechat_pids()
    if sys.platform.startswith("linux"):
        return _find_linux_wechat_pids()
    return []


def iter_linux_process_memory(
    pid: int,
    *,
    chunk_size: int = DEFAULT_CHUNK_BYTES,
    overlap: int = DEFAULT_OVERLAP_BYTES,
) -> Iterator[bytes]:
    """Yield readable writable memory chunks from `/proc/<pid>/mem` (skips device/shared code)."""
    maps_path = Path(f"/proc/{pid}/maps")
    mem_path = Path(f"/proc/{pid}/mem")
    try:
        maps_lines = maps_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError as exc:
        log.debug("Cannot read %s: %s", maps_path, exc)
        return

    regions: list[tuple[int, int]] = []
    for line in maps_lines:
        parts = line.split(None, 5)
        if len(parts) < 2:
            continue
        addr_range, perms = parts[0], parts[1]
        if not perms.startswith("rw") or "p" not in perms:
            continue
        pathname = parts[5].strip() if len(parts) == 6 else ""
        if pathname.startswith("[v") or pathname.endswith((".so", ".ttf", ".otf", ".pak", ".db")):
            continue
        if ".so." in pathname or pathname.startswith("/dev/") or pathname.startswith("/memfd:"):
            continue
        try:
            s_hex, e_hex = addr_range.split("-", 1)
            start = int(s_hex, 16)
            end = int(e_hex, 16)
        except ValueError:
            continue
        if end > start and (end - start) <= 512 * 1024 * 1024:
            regions.append((start, end))

    try:
        fd = os.open(str(mem_path), os.O_RDONLY)
    except OSError as exc:
        log.warning("Cannot open %s: %s", mem_path, exc)
        return

    try:
        for start, end in regions:
            tail = b""
            off = start
            while off < end:
                to_read = min(chunk_size, end - off)
                try:
                    data = os.pread(fd, to_read, off)
                except OSError:
                    tail = b""
                    off += to_read
                    continue
                if not data:
                    break
                buf = tail + data if tail else data
                yield buf
                tail = buf[-overlap:] if len(buf) >= overlap else buf
                off += len(data)
    finally:
        os.close(fd)


def iter_windows_process_memory(
    pid: int,
    *,
    chunk_size: int = DEFAULT_CHUNK_BYTES,
    overlap: int = DEFAULT_OVERLAP_BYTES,
) -> Iterator[bytes]:
    """Yield readable committed private/mapped memory chunks from a Windows process."""
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    PROCESS_QUERY_INFORMATION = 0x0400
    PROCESS_VM_READ = 0x0010
    MEM_COMMIT = 0x1000
    MEM_PRIVATE = 0x20000
    PAGE_READWRITE = 0x04
    PAGE_WRITECOPY = 0x08
    PAGE_EXECUTE_READWRITE = 0x40
    PAGE_GUARD = 0x100
    PAGE_NOACCESS = 0x01
    ALLOWED_PROTECT = {PAGE_READWRITE, PAGE_WRITECOPY, PAGE_EXECUTE_READWRITE}

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BaseAddress", ctypes.c_void_p),
            ("AllocationBase", ctypes.c_void_p),
            ("AllocationProtect", wintypes.DWORD),
            ("PartitionId", wintypes.WORD),
            ("RegionSize", ctypes.c_size_t),
            ("State", wintypes.DWORD),
            ("Protect", wintypes.DWORD),
            ("Type", wintypes.DWORD),
        ]

    class SYSTEM_INFO(ctypes.Structure):
        _fields_ = [
            ("wProcessorArchitecture", wintypes.WORD),
            ("wReserved", wintypes.WORD),
            ("dwPageSize", wintypes.DWORD),
            ("lpMinimumApplicationAddress", ctypes.c_void_p),
            ("lpMaximumApplicationAddress", ctypes.c_void_p),
            ("dwActiveProcessorMask", ctypes.c_size_t),
            ("dwNumberOfProcessors", wintypes.DWORD),
            ("dwProcessorType", wintypes.DWORD),
            ("dwAllocationGranularity", wintypes.DWORD),
            ("wProcessorLevel", wintypes.WORD),
            ("wProcessorRevision", wintypes.WORD),
        ]

    kernel32.VirtualQueryEx.argtypes = [
        wintypes.HANDLE,
        wintypes.LPCVOID,
        ctypes.POINTER(MEMORY_BASIC_INFORMATION),
        ctypes.c_size_t,
    ]
    kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    kernel32.ReadProcessMemory.argtypes = [
        wintypes.HANDLE,
        wintypes.LPCVOID,
        wintypes.LPVOID,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    kernel32.ReadProcessMemory.restype = wintypes.BOOL

    si = SYSTEM_INFO()
    kernel32.GetSystemInfo(ctypes.byref(si))
    min_addr = si.lpMinimumApplicationAddress or 0x10000
    max_addr = si.lpMaximumApplicationAddress or 0x7FFFFFFFFFFF

    handle = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not handle:
        log.warning("OpenProcess failed for PID %d (err=%d)", pid, ctypes.get_last_error())
        return

    try:
        addr = int(min_addr)
        mbi = MEMORY_BASIC_INFORMATION()
        mbi_sz = ctypes.sizeof(MEMORY_BASIC_INFORMATION)
        while addr < max_addr:
            res = kernel32.VirtualQueryEx(handle, ctypes.c_void_p(addr), ctypes.byref(mbi), mbi_sz)
            if not res:
                break
            base = int(mbi.BaseAddress or addr)
            rsize = int(mbi.RegionSize)
            if rsize <= 0:
                break
            next_addr = base + rsize
            is_readable = (
                mbi.State == MEM_COMMIT
                and mbi.Type == MEM_PRIVATE
                and not (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))
                and (mbi.Protect & 0xFF) in ALLOWED_PROTECT
                and rsize <= 512 * 1024 * 1024
            )
            if is_readable:
                tail = b""
                off = 0
                while off < rsize:
                    to_read = min(chunk_size, rsize - off)
                    buf = (ctypes.c_ubyte * to_read)()
                    bytes_read = ctypes.c_size_t(0)
                    ok = kernel32.ReadProcessMemory(
                        handle,
                        ctypes.c_void_p(base + off),
                        buf,
                        to_read,
                        ctypes.byref(bytes_read),
                    )
                    if not ok or bytes_read.value == 0:
                        tail = b""
                        off += to_read
                        continue
                    data = bytes(buf[: bytes_read.value])
                    chunk = tail + data if tail else data
                    yield chunk
                    tail = chunk[-overlap:] if len(chunk) >= overlap else chunk
                    off += bytes_read.value
            addr = next_addr
    finally:
        kernel32.CloseHandle(handle)


def _iter_process_memory(pid: int) -> Iterator[bytes]:
    if sys.platform == "win32":
        return iter_windows_process_memory(pid)
    if sys.platform.startswith("linux"):
        return iter_linux_process_memory(pid)
    return iter(())


class ProcessMemoryReader(Protocol):
    """Process memory accessor supporting region enumeration & pointer dereferencing."""

    def regions(self) -> list[tuple[int, bytes]]: ...

    def read_at(self, addr: int, size: int) -> bytes: ...

    def close(self) -> None: ...


def unmask_keyspec_32(raw99: bytes, target: DbTarget) -> str:
    """Recover verified 64-hex `enc_key` from a raw or 32-byte-XOR-masked SQLCipher keyspec."""
    if len(raw99) < 99:
        return ""
    buf = raw99[:99]

    if buf.startswith(b"x'") and buf.endswith(b"'"):
        salt_part = buf[66:98].decode("ascii", "ignore").lower()
        cand = buf[2:66].decode("ascii", "ignore").lower()
        if (
            salt_part == target.salt_hex
            and _RE_HEX64_BYTES.match(cand.encode("ascii"))
            and verify_enc_key_page0(target.page0, cand)
        ):
            return cand

    for salt_variant in (target.salt_hex, target.salt_hex.upper()):
        suf = (salt_variant + "'").encode("ascii")
        mask = bytearray(32)
        for i in range(32):
            mask[(66 + i) % 32] = buf[66 + i] ^ suf[i]
        if (buf[98] ^ mask[98 % 32]) != suf[32]:
            continue
        unmasked = bytes(buf[i] ^ mask[i % 32] for i in range(99))
        if not (unmasked.startswith(b"x'") and unmasked.endswith(b"'")):
            continue
        cand = unmasked[2:66].decode("ascii", "ignore").lower()
        if _RE_HEX64_BYTES.match(cand.encode("ascii")) and verify_enc_key_page0(
            target.page0, cand
        ):
            return cand
    return ""


class _LinuxProcessReader:
    def __init__(self, pid: int, max_region_bytes: int = 128 * 1024 * 1024) -> None:
        self.pid = pid
        self.max_region_bytes = max_region_bytes
        self._fd: int | None = None
        self._cached_regions: list[tuple[int, bytes]] | None = None
        mem_path = Path(f"/proc/{pid}/mem")
        try:
            self._fd = os.open(str(mem_path), os.O_RDONLY)
        except OSError as exc:
            log.debug("Cannot open %s: %s", mem_path, exc)

    def regions(self) -> list[tuple[int, bytes]]:
        if self._cached_regions is not None:
            return self._cached_regions
        if self._fd is None:
            self._cached_regions = []
            return self._cached_regions
        maps_path = Path(f"/proc/{self.pid}/maps")
        out: list[tuple[int, bytes]] = []
        try:
            lines = maps_path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            self._cached_regions = out
            return out
        for line in lines:
            parts = line.split(None, 5)
            if len(parts) < 2:
                continue
            addr_range, perms = parts[0], parts[1]
            if not perms.startswith("rw") or "p" not in perms:
                continue
            pathname = parts[5].strip() if len(parts) == 6 else ""
            if pathname.startswith("[v") or pathname.endswith((".so", ".ttf", ".otf", ".pak", ".db")):
                continue
            if ".so." in pathname or pathname.startswith("/dev/") or pathname.startswith("/memfd:"):
                continue
            try:
                s_hex, e_hex = addr_range.split("-", 1)
                start, end = int(s_hex, 16), int(e_hex, 16)
            except ValueError:
                continue
            rsize = end - start
            if rsize <= 0:
                continue
            if rsize <= 64 * 1024 * 1024:
                data = self.read_at(start, rsize)
                if data:
                    out.append((start, data))
            else:
                # Chunk oversized regions so large heaps aren't silently skipped
                chunk_sz = 64 * 1024 * 1024
                overlap = 4096
                off = 0
                while off < rsize:
                    to_read = min(chunk_sz, rsize - off)
                    data = self.read_at(start + off, to_read)
                    if data:
                        out.append((start + off, data))
                    if off + to_read >= rsize:
                        break
                    off += chunk_sz - overlap
        self._cached_regions = out
        return out

    def read_at(self, addr: int, size: int) -> bytes:
        if self._fd is None or addr < 0x10000 or addr > 0x7FFFFFFFFFFF or size <= 0:
            return b""
        chunks: list[bytes] = []
        off = 0
        while off < size:
            try:
                part = os.pread(self._fd, min(DEFAULT_CHUNK_BYTES, size - off), addr + off)
            except OSError:
                return b""
            if not part:
                break
            chunks.append(part)
            off += len(part)
        res = b"".join(chunks)
        return res if len(res) == size else b""

    def close(self) -> None:
        self._cached_regions = None
        if self._fd is not None:
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = None


class _WindowsProcessReader:
    def __init__(self, pid: int, max_region_bytes: int = 128 * 1024 * 1024) -> None:
        import ctypes
        from ctypes import wintypes

        self.pid = pid
        self.max_region_bytes = max_region_bytes
        self._ctypes = ctypes
        self._wintypes = wintypes
        self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        class MBI(ctypes.Structure):
            _fields_ = [
                ("BaseAddress", ctypes.c_void_p),
                ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", wintypes.DWORD),
                ("PartitionId", wintypes.WORD),
                ("RegionSize", ctypes.c_size_t),
                ("State", wintypes.DWORD),
                ("Protect", wintypes.DWORD),
                ("Type", wintypes.DWORD),
            ]

        class SYSINFO(ctypes.Structure):
            _fields_ = [
                ("wProcessorArchitecture", wintypes.WORD),
                ("wReserved", wintypes.WORD),
                ("dwPageSize", wintypes.DWORD),
                ("lpMinimumApplicationAddress", ctypes.c_void_p),
                ("lpMaximumApplicationAddress", ctypes.c_void_p),
                ("dwActiveProcessorMask", ctypes.c_size_t),
                ("dwNumberOfProcessors", wintypes.DWORD),
                ("dwProcessorType", wintypes.DWORD),
                ("dwAllocationGranularity", wintypes.DWORD),
                ("wProcessorLevel", wintypes.WORD),
                ("wProcessorRevision", wintypes.WORD),
            ]

        self._MBI = MBI
        self._kernel32.VirtualQueryEx.argtypes = [
            wintypes.HANDLE,
            wintypes.LPCVOID,
            ctypes.POINTER(MBI),
            ctypes.c_size_t,
        ]
        self._kernel32.VirtualQueryEx.restype = ctypes.c_size_t
        self._kernel32.ReadProcessMemory.argtypes = [
            wintypes.HANDLE,
            wintypes.LPCVOID,
            wintypes.LPVOID,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        self._kernel32.ReadProcessMemory.restype = wintypes.BOOL
        self._kernel32.GetSystemInfo.argtypes = [ctypes.POINTER(SYSINFO)]
        self._kernel32.GetSystemInfo.restype = None
        self._kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        self._kernel32.OpenProcess.restype = wintypes.HANDLE
        self._kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        self._kernel32.CloseHandle.restype = wintypes.BOOL

        si = SYSINFO()
        self._kernel32.GetSystemInfo(ctypes.byref(si))
        self._min_addr = int(si.lpMinimumApplicationAddress or 0x10000)
        self._max_addr = int(si.lpMaximumApplicationAddress or 0x7FFFFFFFFFFF)
        self._handle = self._kernel32.OpenProcess(0x0410, False, pid)
        self._cached_regions: list[tuple[int, bytes]] | None = None

    def read_at(self, addr: int, size: int) -> bytes:
        if not self._handle or addr < 0x10000 or addr > 0x7FFFFFFFFFFF or size <= 0:
            return b""
        buf = (self._ctypes.c_ubyte * size)()
        n_read = self._ctypes.c_size_t(0)
        ok = self._kernel32.ReadProcessMemory(
            self._handle,
            self._ctypes.c_void_p(addr),
            buf,
            size,
            self._ctypes.byref(n_read),
        )
        if not ok or n_read.value != size:
            return b""
        return bytes(buf)

    def regions(self) -> list[tuple[int, bytes]]:
        if self._cached_regions is not None:
            return self._cached_regions
        out: list[tuple[int, bytes]] = []
        if not self._handle:
            self._cached_regions = out
            return out
        addr = self._min_addr
        mbi = self._MBI()
        mbi_sz = self._ctypes.sizeof(self._MBI)
        while addr < self._max_addr:
            if not self._kernel32.VirtualQueryEx(
                self._handle, self._ctypes.c_void_p(addr), self._ctypes.byref(mbi), mbi_sz
            ):
                break
            base = int(mbi.BaseAddress or addr)
            rsize = int(mbi.RegionSize)
            if rsize <= 0:
                break
            if (
                mbi.State == 0x1000
                and mbi.Type == 0x20000
                and (mbi.Protect & 0xFF) in (0x04, 0x08, 0x40)
                and not (mbi.Protect & 0x101)
            ):
                if rsize <= 64 * 1024 * 1024:
                    data = self.read_at(base, rsize)
                    if data:
                        out.append((base, data))
                else:
                    chunk_sz = 64 * 1024 * 1024
                    overlap = 4096
                    off = 0
                    while off < rsize:
                        to_read = min(chunk_sz, rsize - off)
                        data = self.read_at(base + off, to_read)
                        if data:
                            out.append((base + off, data))
                        if off + to_read >= rsize:
                            break
                        off += chunk_sz - overlap
            addr = base + rsize
        self._cached_regions = out
        return out

    def close(self) -> None:
        self._cached_regions = None
        if self._handle:
            self._kernel32.CloseHandle(self._handle)
            self._handle = None


def _open_process_reader(pid: int) -> ProcessMemoryReader | None:
    if sys.platform == "win32":
        return _WindowsProcessReader(pid)
    if sys.platform.startswith("linux"):
        return _LinuxProcessReader(pid)
    return None


def scan_codec_ctx_for_targets(
    reader: ProcessMemoryReader,
    targets: list[DbTarget],
    found: dict[str, dict[str, Any]],
) -> int:
    """Pattern 3: Locate SQLCipher `codec_ctx` via `(kdf_salt*, hmac_kdf_salt*)` & unmask `cipher_ctx->keyspec`."""
    pending = [t for t in targets if t.rel_path not in found]
    if not pending:
        return 0
    regions = reader.regions()
    if not regions:
        return 0

    salt_va_to_t: dict[int, DbTarget] = {}
    xsalt_vas: set[int] = set()
    for base, d in regions:
        for t in pending:
            if t.salt == b"\x00" * SALT_SZ:
                continue
            idx = 0
            while True:
                p = d.find(t.salt, idx)
                if p == -1:
                    break
                salt_va_to_t[base + p] = t
                idx = p + SALT_SZ
            xs = bytes(b ^ 0x3A for b in t.salt)
            idx = 0
            while True:
                p = d.find(xs, idx)
                if p == -1:
                    break
                xsalt_vas.add(base + p)
                idx = p + SALT_SZ

    if not salt_va_to_t:
        return 0

    ptr_re = re.compile(
        b"|".join(re.escape(struct.pack("<Q", va)) for va in salt_va_to_t)
    )
    new_matches = 0

    for _base, d in regions:
        if len(found) == len(targets):
            break
        for m in ptr_re.finditer(d):
            p = m.start()
            if p & 7:
                continue
            va = struct.unpack_from("<Q", d, p)[0]
            t = salt_va_to_t.get(va)
            if t is None or t.rel_path in found:
                continue

            xs_match = False
            if p + 16 <= len(d) and struct.unpack_from("<Q", d, p + 8)[0] in xsalt_vas:
                xs_match = True
            elif p >= 8 and struct.unpack_from("<Q", d, p - 8)[0] in xsalt_vas:
                xs_match = True
            if not xs_match:
                continue

            matched = False
            for off in (32, 40, 24, 48, 16, -24, -32):
                ps = p + off
                if ps < 0 or ps + 8 > len(d):
                    continue
                c_ptr = struct.unpack_from("<Q", d, ps)[0]
                if not (0x100000 <= c_ptr <= 0x7FFFFFFFFFFF) or (c_ptr & 3):
                    continue
                ctx = reader.read_at(c_ptr, 64)
                if len(ctx) < 48:
                    continue

                if verify_enc_key_page0(t.page0, ctx[:32].hex()):
                    _record_match(found, t, ctx[:32].hex())
                    new_matches += 1
                    matched = True
                    break

                for co in (32, 40, 8, 16, 24, 48, 0, 56):
                    if co + 8 > len(ctx):
                        continue
                    k_ptr = struct.unpack_from("<Q", ctx, co)[0]
                    if not (0x100000 <= k_ptr <= 0x7FFFFFFFFFFF) or (k_ptr & 3):
                        continue
                    kb = reader.read_at(k_ptr, 99)
                    if len(kb) < 32:
                        continue
                    if len(kb) >= 99:
                        cand = unmask_keyspec_32(kb, t)
                        if cand:
                            _record_match(found, t, cand)
                            new_matches += 1
                            matched = True
                            break
                    raw_hex = kb[:32].hex()
                    if len(set(kb[:32])) > 3 and verify_enc_key_page0(t.page0, raw_hex):
                        _record_match(found, t, raw_hex)
                        new_matches += 1
                        matched = True
                        break
                if matched:
                    break

    return new_matches


def extract_keys_from_process(
    db_storage_dir: Path,
    *,
    pids: list[int] | None = None,
    existing_keys: dict[str, dict[str, Any]] | None = None,
    progress_cb: Callable[[int, str], None] | None = None,
) -> dict[str, Any]:
    """Scan WeChat / Weixin process memory and verify every discovered key with Decrypt Judge.

    Never returns plaintext keys in progress messages or logs.
    """
    db_dir = Path(db_storage_dir).expanduser().resolve()
    targets = index_db_storage(db_dir)
    wxid = db_dir.parent.name if db_dir.name == "db_storage" else db_dir.name

    found: dict[str, dict[str, Any]] = {}
    if existing_keys:
        for t in targets:
            prev = existing_keys.get(t.rel_path)
            if isinstance(prev, dict) and prev.get("salt") == t.salt_hex:
                ek = str(prev.get("enc_key") or "").lower()
                if verify_enc_key_page0(t.page0, ek):
                    _record_match(found, t, ek)

    if len(found) == len(targets) and targets:
        return {
            "ok": True,
            "wxid": wxid,
            "db_dir": str(db_dir),
            "total_dbs": len(targets),
            "matched_dbs": len(found),
            "unmatched": [],
            "passphrase": "",
            "keys": found,
            "pids_scanned": [],
        }

    scan_pids = list(pids) if pids is not None else find_wechat_pids()
    scanned_pids: list[int] = []
    seen_pp: set[str] = set()

    for idx_pid, pid in enumerate(scan_pids):
        if len(found) == len(targets) and targets:
            break
        scanned_pids.append(pid)
        if progress_cb:
            progress_cb(
                min(90, 10 + idx_pid * 20),
                f"Scanning WeChat PID {pid} ({len(found)}/{len(targets)} DBs matched)",
            )
        reader = _open_process_reader(pid)
        if reader is not None:
            try:
                scan_codec_ctx_for_targets(reader, targets, found)
                if len(found) < len(targets):
                    for _base, chunk in reader.regions():
                        scan_buffer_for_targets(
                            chunk, targets, found, seen_passphrase_cands=seen_pp
                        )
                        if len(found) == len(targets):
                            break
            finally:
                reader.close()
        else:
            for chunk in _iter_process_memory(pid):
                scan_buffer_for_targets(chunk, targets, found, seen_passphrase_cands=seen_pp)
                if len(found) == len(targets):
                    break

    unmatched = [t.rel_path for t in targets if t.rel_path not in found]
    if progress_cb:
        progress_cb(100, f"Matched {len(found)}/{len(targets)} databases")

    return {
        "ok": len(found) > 0,
        "wxid": wxid,
        "db_dir": str(db_dir),
        "total_dbs": len(targets),
        "matched_dbs": len(found),
        "unmatched": unmatched,
        "passphrase": "",
        "keys": found,
        "pids_scanned": scanned_pids,
    }
