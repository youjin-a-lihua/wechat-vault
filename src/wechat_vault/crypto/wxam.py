"""WxAM (wxgf) HEVC original image decoder via ffmpeg."""

from __future__ import annotations

import logging
import subprocess

log = logging.getLogger(__name__)

WXGF_MAGIC = b"wxgf"
WXGF_HDR_LEN = 12


def _detect_out_image(b: bytes) -> str | None:
    if len(b) < 64:
        return None
    if b[:3] == b"\xff\xd8\xff":
        return "jpg"
    if b[:8] == b"\x89PNG\r\n\x1a\n":
        return "png"
    if b[:3] == b"GIF":
        return "gif"
    return None


def _run_ffmpeg(
    args: list[str], stdin: bytes, ffmpeg_bin: str, timeout: int
) -> tuple[int, bytes, str]:
    try:
        res = subprocess.run(
            [ffmpeg_bin, "-hide_banner", "-loglevel", "error", *args],
            input=stdin,
            capture_output=True,
            timeout=timeout,
        )
        return res.returncode, res.stdout, res.stderr.decode("utf-8", "replace").strip()
    except subprocess.TimeoutExpired:
        return -9, b"", "ffmpeg timeout"
    except FileNotFoundError:
        return -1, b"", f"ffmpeg binary not found: {ffmpeg_bin}"
    except OSError as exc:
        return -1, b"", f"ffmpeg error: {exc}"


def decode_wxgf(
    data: bytes, *, ffmpeg_bin: str = "ffmpeg", timeout: int = 90
) -> dict:
    """Decode wxgf (WxAM) HEVC bitstream into JPEG/PNG."""
    out = {"ok": False, "fmt": None, "data": b"", "detail": ""}
    if not data or not data.startswith(WXGF_MAGIC):
        out["detail"] = "not wxgf"
        return out

    jpg = [
        "-f", "hevc", "-i", "pipe:0", "-vframes", "1",
        "-c:v", "mjpeg", "-q:v", "3", "-f", "image2pipe", "-",
    ]
    png = [
        "-f", "hevc", "-i", "pipe:0", "-vframes", "1",
        "-c:v", "png", "-f", "image2pipe", "-",
    ]
    auto = [
        "-i", "pipe:0", "-vframes", "1",
        "-c:v", "mjpeg", "-q:v", "3", "-f", "image2pipe", "-",
    ]

    attempts = (
        ("explicit_hevc", data, jpg),
        ("skip_hdr_hevc", data[WXGF_HDR_LEN:], jpg),
        ("auto_probe", data, auto),
        ("hevc_png", data, png),
        ("skip_hdr_png", data[WXGF_HDR_LEN:], png),
    )

    last_err = ""
    for tag, payload, args in attempts:
        rc, img_bytes, err = _run_ffmpeg(args, payload, ffmpeg_bin, timeout)
        fmt = _detect_out_image(img_bytes) if rc == 0 else None
        if fmt:
            out.update(ok=True, fmt=fmt, data=img_bytes, detail=tag)
            return out
        last_err = f"rc={rc} {err[:120]}"

    out["detail"] = f"decode failed ({last_err})"
    return out
