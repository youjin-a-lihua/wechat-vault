"""Atomic filesystem I/O and secret redaction utilities."""

from __future__ import annotations

import json
import logging
import os
import re
import tempfile
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

_RE_HEX_LONG = re.compile(r"[0-9a-fA-F]{32,}")


def atomic_write_bytes(
    path: str | Path, data: bytes, mode: int | None = None
) -> Path:
    """Atomically write bytes via same-dir temp file, optional chmod, fsync, replace."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(
        dir=str(target.parent), prefix=f".{target.name}.", suffix=".tmp"
    )
    try:
        if mode is not None:
            try:
                os.chmod(tmp_path, mode)
            except OSError:
                pass
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError:
                pass
        os.replace(tmp_path, target)
        if mode is not None:
            try:
                os.chmod(target, mode)
            except OSError:
                pass
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError as exc:
            log.debug("Failed to clean temp file %s: %s", tmp_path, exc)
        raise
    return target


def atomic_write_text(
    path: str | Path, text: str, encoding: str = "utf-8", mode: int | None = None
) -> Path:
    """Atomically write UTF-8 text."""
    return atomic_write_bytes(path, text.encode(encoding), mode=mode)


def atomic_write_json(
    path: str | Path,
    obj: Any,
    *,
    ensure_ascii: bool = False,
    indent: int | None = 2,
    mode: int | None = None,
) -> Path:
    """Atomically write JSON document."""
    payload = json.dumps(obj, ensure_ascii=ensure_ascii, indent=indent)
    return atomic_write_text(path, payload, encoding="utf-8", mode=mode)


def mask_secret(secret: str) -> str:
    """Return masked secret showing only first 6 characters and total length."""
    s = secret or ""
    return f"{s[:6]}...(len={len(s)})"


def redact_hex(text: str) -> str:
    """Redact any 32+ character hex strings in logs or error messages."""
    return _RE_HEX_LONG.sub(lambda m: mask_secret(m.group(0)), text or "")
