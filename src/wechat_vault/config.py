"""Typed runtime configuration loaded from environment variables."""

from __future__ import annotations

import datetime as dt
import logging
import math
import os
from dataclasses import dataclass, field
from logging.handlers import RotatingFileHandler
from pathlib import Path


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int, minimum: int = 0) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return max(minimum, int(raw.strip()))
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        val = float(raw.strip())
        return val if math.isfinite(val) else default
    except ValueError:
        return default


def _parse_backup_hour() -> int | None:
    raw = os.environ.get("WV_BACKUP_HOUR")
    if raw is None or raw.strip() == "":
        raw = os.environ.get("WV_SCAN_HOUR", "3")
    val = raw.strip().lower()
    if val in {"off", "none", "false", "disabled", "-1"}:
        return None
    try:
        h = int(val)
        return h if 0 <= h <= 23 else 3
    except ValueError:
        return 3


DEFAULT_ALLOW_CIDRS = [
    "127.0.0.1/32",
    "::1/128",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fc00::/7",
    "fe80::/10",
]


@dataclass
class Settings:
    """Centralized application settings."""

    data_dir: Path
    db_path: Path
    media_dir: Path
    wechat_files_dir: Path
    keys_dir: Path
    plain_dbs_dir: Path
    inbox_dir: Path
    raw_inbox_dir: Path
    raw_snapshots_dir: Path
    cold_dir: Path | None
    logs_dir: Path
    auth_file: Path

    host: str = "127.0.0.1"
    port: int = 8790
    tz_offset: float = 8.0

    password_hash: str = ""
    secret: str = ""
    allow_cidrs: list[str] = field(default_factory=lambda: list(DEFAULT_ALLOW_CIDRS))
    allow_skip_setup: bool = False
    trust_proxy: bool = False
    cookie_secure: bool = False
    token_ttl_days: float = 7.0

    autosync_enabled: bool = True
    autosync_poll_sec: int = 30
    autosync_stable_sec: int = 15
    inbox_poll_sec: int = 60
    backup_hour: int | None = 3
    sync_cold: bool = True
    archive_raw: bool = True

    ffmpeg_bin: str = "ffmpeg"
    ffmpeg_timeout: int = 90
    wechat_desktop_port: int = 13000
    wechat_desktop_https_port: int = 13001
    wechat_status_file: Path = Path("/data/wechat-state/status.json")
    wechat_ctl_script: Path = Path("/app/deploy/wechat-runtime.sh")

    log_level: str = "INFO"
    log_max_mb: float = 20.0
    log_keep: int = 3

    def tz(self) -> dt.timezone:
        offset = max(-12.0, min(14.0, self.tz_offset))
        return dt.timezone(dt.timedelta(hours=offset))

    def token_ttl_seconds(self) -> int:
        return max(3600, int(self.token_ttl_days * 86400))

    def ensure_dirs(self) -> None:
        for d in (
            self.data_dir,
            self.media_dir,
            self.keys_dir,
            self.plain_dbs_dir,
            self.inbox_dir,
            self.raw_inbox_dir,
            self.raw_snapshots_dir,
            self.logs_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)

    @classmethod
    def from_env(cls, data_dir_override: str | Path | None = None) -> "Settings":
        raw_data = (
            str(data_dir_override)
            if data_dir_override is not None
            else (
                os.environ.get("WV_DATA_DIR")
                or os.environ.get("WV_STORE")
                or "/data"
            )
        )
        data_dir = Path(raw_data).expanduser().resolve()

        def _path(env_name: str, default: Path) -> Path:
            val = os.environ.get(env_name, "").strip()
            return Path(val).expanduser().resolve() if val else default

        inbox_dir = _path("WV_INBOX", data_dir / "inbox")
        raw_cold = (
            os.environ.get("WV_COLD_DIR", "").strip()
            or os.environ.get("WV_COLD", "").strip()
        )
        cold_dir = Path(raw_cold).expanduser().resolve() if raw_cold else None

        raw_cidrs_env = os.environ.get("WV_ALLOW_CIDRS")
        if raw_cidrs_env is None:
            cidrs = list(DEFAULT_ALLOW_CIDRS)
        else:
            parsed_cidrs = [c.strip() for c in raw_cidrs_env.split(",") if c.strip()]
            # Fail-closed to loopback if explicitly set empty
            cidrs = parsed_cidrs if parsed_cidrs else ["127.0.0.1/32", "::1/128"]

        return cls(
            data_dir=data_dir,
            db_path=_path("WV_DB_PATH", data_dir / "vault_v2.db"),
            media_dir=_path("WV_MEDIA", data_dir / "media"),
            wechat_files_dir=_path("WV_WECHAT_FILES", Path("/config/xwechat_files")),
            keys_dir=_path("WV_KEYS_DIR", data_dir / "wx_backup"),
            plain_dbs_dir=_path("WV_PLAIN_DBS", data_dir / "wx_backup" / "plain_dbs"),
            inbox_dir=inbox_dir,
            raw_inbox_dir=_path("WV_RAW_INBOX", inbox_dir / "raw"),
            raw_snapshots_dir=_path("WV_RAW_SNAPSHOTS", data_dir / "raw-snapshots"),
            cold_dir=cold_dir,
            logs_dir=_path("WV_LOGS", data_dir / "logs"),
            auth_file=_path("WV_AUTH_FILE", data_dir / "auth.json"),
            host=os.environ.get("WV_HOST", "").strip() or "127.0.0.1",
            port=_env_int("WV_PORT", 8790, 1),
            tz_offset=max(-12.0, min(14.0, _env_float("WV_TZ_OFFSET", 8.0))),
            password_hash=os.environ.get("WV_PASSWORD_HASH", "").strip(),
            secret=os.environ.get("WV_SECRET", "").strip(),
            allow_cidrs=cidrs,
            allow_skip_setup=_env_bool("WV_ALLOW_SKIP_SETUP", False),
            trust_proxy=_env_bool("WV_TRUST_PROXY", False),
            cookie_secure=_env_bool("WV_COOKIE_SECURE", False),
            token_ttl_days=max(1.0 / 24.0, _env_float("WV_TOKEN_TTL_DAYS", 7.0)),
            autosync_enabled=_env_bool("WV_AUTOSYNC", True),
            autosync_poll_sec=_env_int("WV_AUTOSYNC_POLL", 30, 5),
            autosync_stable_sec=_env_int("WV_AUTOSYNC_STABLE", 15, 0),
            inbox_poll_sec=_env_int("WV_INBOX_POLL", 60, 10),
            backup_hour=_parse_backup_hour(),
            sync_cold=_env_bool("WV_SYNC_COLD", True),
            archive_raw=_env_bool("WV_ARCHIVE_RAW", True),
            ffmpeg_bin=os.environ.get("WV_FFMPEG", "ffmpeg").strip() or "ffmpeg",
            ffmpeg_timeout=_env_int("WV_FFMPEG_TIMEOUT", 90, 5),
            wechat_desktop_port=_env_int("WV_KASMVNC_PORT", 13000, 1),
            wechat_desktop_https_port=_env_int("WV_KASMVNC_HTTPS_PORT", 13001, 1),
            wechat_status_file=_path(
                "WV_WECHAT_STATUS", data_dir / "wechat-state" / "status.json"
            ),
            wechat_ctl_script=_path(
                "WV_WECHAT_CTL", Path("/app/deploy/wechat-runtime.sh")
            ),
            log_level=(os.environ.get("WV_LOG_LEVEL", "INFO") or "INFO").upper(),
            log_max_mb=max(1.0, _env_float("WV_LOG_MAX_MB", 20.0)),
            log_keep=_env_int("WV_LOG_KEEP", 3, 1),
        )


def setup_logging(settings: Settings) -> None:
    """Configure root logger with stdout and optional rotating file handler."""
    root = logging.getLogger()
    if root.handlers:
        return
    level = getattr(logging, settings.log_level, logging.INFO)
    root.setLevel(level)
    fmt = logging.Formatter(
        "%(asctime)s %(levelname).1s %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    sh = logging.StreamHandler()
    sh.setFormatter(fmt)
    root.addHandler(sh)

    log_file = os.environ.get("WV_LOG_FILE", "").strip()
    target = Path(log_file) if log_file else (settings.logs_dir / "vault.log")
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        fh = RotatingFileHandler(
            str(target),
            maxBytes=max(1, int(settings.log_max_mb * 1024 * 1024)),
            backupCount=max(1, settings.log_keep),
            encoding="utf-8",
        )
        fh.setFormatter(fmt)
        root.addHandler(fh)
    except OSError as exc:
        root.warning("File logging disabled (%s): %s", target, exc)
