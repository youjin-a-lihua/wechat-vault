"""Authentication, PBKDF2 password hashing, revocable HMAC sessions, CIDR & throttling."""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import secrets
import threading
import time
from pathlib import Path
from typing import Any, Iterable

from ..config import Settings
from ..io_utils import atomic_write_json

log = logging.getLogger(__name__)

PBKDF2_ROUNDS = 600_000
SALT_BYTES = 16
RENEW_LEFT = 24 * 3600
COOKIE_NAME = "wv_session"
MAX_REVOKED = 200
MAX_FAILS = 5
LOCK_SECONDS = 300


def hash_password(password: str, rounds: int = PBKDF2_ROUNDS, *, sep: str = "$") -> str:
    salt = secrets.token_bytes(SALT_BYTES)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, rounds)
    return sep.join(
        (
            "pbkdf2_sha256",
            str(rounds),
            base64.b64encode(salt).decode("ascii"),
            base64.b64encode(dk).decode("ascii"),
        )
    )


def verify_password(password: str, encoded: str) -> bool:
    if not encoded or not password:
        return False
    try:
        if encoded.startswith("pbkdf2_sha256:"):
            algo, rounds_s, salt_b64, hash_b64 = encoded.split(":")
        else:
            algo, rounds_s, salt_b64, hash_b64 = encoded.split("$")
        if algo != "pbkdf2_sha256":
            return False
        rounds = int(rounds_s)
        if rounds < 10_000:
            return False
        salt = base64.b64decode(salt_b64)
        expect = base64.b64decode(hash_b64)
    except (ValueError, IndexError):
        return False
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, rounds)
    return hmac.compare_digest(dk, expect)


def gen_secret() -> str:
    return secrets.token_urlsafe(32)


def _sign(secret: bytes, payload: str) -> str:
    return (
        base64.urlsafe_b64encode(
            hmac.new(secret, payload.encode("ascii"), hashlib.sha256).digest()
        )
        .decode("ascii")
        .rstrip("=")
    )


def make_token(secret: str, ttl: int, epoch: int = 1, sid: str = "") -> str:
    exp = int(time.time()) + max(3600, int(ttl))
    sid = sid or secrets.token_hex(8)
    payload = f"{exp}.{int(epoch)}.{sid}"
    sig = _sign(secret.encode("utf-8"), payload)
    return f"{payload}.{sig}"


def parse_token(secret: str, token: str) -> tuple[int, int, str] | None:
    if not token or not isinstance(token, str) or not token.isascii():
        return None
    parts = token.split(".")
    if len(parts) != 4:
        return None
    exp_s, epoch_s, sid, sig = parts
    payload = f"{exp_s}.{epoch_s}.{sid}"
    try:
        expected = _sign(secret.encode("utf-8"), payload)
        if not hmac.compare_digest(expected, sig):
            return None
        return int(exp_s), int(epoch_s), sid
    except (UnicodeEncodeError, ValueError, TypeError):
        return None


def check_token(
    secret: str,
    token: str,
    epoch: int = 1,
    revoked: Iterable[str] | None = None,
) -> bool:
    parsed = parse_token(secret, token)
    if not parsed:
        return False
    exp, ep, sid = parsed
    if ep != int(epoch):
        return False
    if revoked and sid in revoked:
        return False
    return exp > time.time()


def token_left(secret: str, token: str) -> int:
    parsed = parse_token(secret, token)
    if not parsed:
        return 0
    return max(0, parsed[0] - int(time.time()))


def parse_net(cidr: str):
    cidr = (cidr or "").strip()
    if not cidr:
        return None
    try:
        if "/" not in cidr:
            ip = ipaddress.ip_address(cidr)
            cidr = f"{cidr}/{32 if ip.version == 4 else 128}"
        return ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return None


def ip_in_any(ip: str, cidrs: Iterable[str]) -> bool:
    raw = [str(c or "").strip() for c in cidrs if str(c or "").strip()]
    if not raw:
        return False
    if "*" in raw:
        return True
    nets = []
    for c in raw:
        net = parse_net(c)
        if net is None:
            log.warning("Invalid CIDR entry %r in allow_cidrs; failing closed", c)
            return False
        nets.append(net)
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip.strip().split("%")[0])
    except ValueError:
        return False
    return any(addr.version == n.version and addr in n for n in nets)


class LoginThrottle:
    """Thread-safe, bounded per-IP login failure rate limiter."""

    def __init__(
        self,
        max_fails: int = MAX_FAILS,
        lock_seconds: int = LOCK_SECONDS,
        max_ips: int = 2048,
    ) -> None:
        self.max_fails = max_fails
        self.lock_seconds = lock_seconds
        self.max_ips = max_ips
        self._lock = threading.Lock()
        self._fails: dict[str, list[float]] = {}

    def is_locked(self, ip: str) -> tuple[bool, int]:
        now = time.time()
        with self._lock:
            hits = [
                t for t in self._fails.get(ip, []) if now - t < self.lock_seconds
            ]
            if hits:
                self._fails[ip] = hits
            else:
                self._fails.pop(ip, None)
            if len(hits) >= self.max_fails:
                return True, int(self.lock_seconds - (now - hits[0])) + 1
            return False, 0

    def record_fail(self, ip: str) -> int:
        now = time.time()
        with self._lock:
            if len(self._fails) >= self.max_ips and ip not in self._fails:
                stale = [
                    k
                    for k, v in self._fails.items()
                    if not v or (now - v[-1]) >= self.lock_seconds
                ]
                for k in stale:
                    self._fails.pop(k, None)
                if len(self._fails) >= self.max_ips:
                    oldest_key = next(iter(self._fails))
                    self._fails.pop(oldest_key, None)
            hits = [
                t for t in self._fails.get(ip, []) if now - t < self.lock_seconds
            ]
            hits.append(now)
            self._fails[ip] = hits
            return max(0, self.max_fails - len(hits))

    def reset(self, ip: str) -> None:
        with self._lock:
            self._fails.pop(ip, None)


class AuthManager:
    """Thread-safe runtime auth state backed by `auth.json` (0600)."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.auth_file = settings.auth_file
        self._lock = threading.RLock()
        self.throttle = LoginThrottle()

        file_data = self._load_file()
        self.password_hash: str = (
            settings.password_hash or file_data.get("password_hash", "")
        )
        generated_secret = not (settings.secret or file_data.get("secret"))
        self.secret: str = (
            settings.secret or file_data.get("secret", "") or gen_secret()
        )
        self.setup_skipped: bool = bool(file_data.get("setup_skipped", False))
        self.epoch: int = int(file_data.get("epoch") or 1)
        self.revoked: list[str] = list(file_data.get("revoked") or [])[-MAX_REVOKED:]
        if self.password_hash and generated_secret:
            try:
                self._persist()
            except OSError as exc:
                log.warning("Could not persist generated session secret: %s", exc)

    def _load_file(self) -> dict[str, Any]:
        if not self.auth_file.is_file():
            return {}
        try:
            data = json.loads(self.auth_file.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError) as exc:
            log.warning("Auth file unreadable, ignoring: %s", exc)
            return {}

    def _persist(self) -> None:
        data = self._load_file()
        if self.password_hash:
            data["password_hash"] = self.password_hash
        data["secret"] = self.secret
        data["setup_skipped"] = self.setup_skipped
        data["epoch"] = self.epoch
        data["revoked"] = self.revoked[-MAX_REVOKED:]
        atomic_write_json(self.auth_file, data, mode=0o600)

    @property
    def enabled(self) -> bool:
        return bool(self.password_hash)

    @property
    def uninitialized(self) -> bool:
        return (not self.enabled) and (not self.setup_skipped)

    def setup_password(self, password: str) -> str:
        with self._lock:
            if self.enabled or self.setup_skipped:
                raise RuntimeError("Already initialized")
            old = (self.password_hash, self.secret, self.epoch, list(self.revoked), self.setup_skipped)
            self.password_hash = hash_password(password)
            self.secret = self.settings.secret or gen_secret()
            self.epoch = 1
            self.revoked = []
            self.setup_skipped = False
            try:
                self._persist()
            except BaseException:
                self.password_hash, self.secret, self.epoch, self.revoked, self.setup_skipped = old
                raise
            return make_token(
                self.secret, self.settings.token_ttl_seconds(), epoch=self.epoch
            )

    def skip_setup(self) -> None:
        with self._lock:
            if self.enabled or self.setup_skipped:
                raise RuntimeError("Already initialized")
            old_skip = self.setup_skipped
            self.setup_skipped = True
            try:
                self._persist()
            except BaseException:
                self.setup_skipped = old_skip
                raise

    def issue_token(self) -> str:
        with self._lock:
            return make_token(
                self.secret, self.settings.token_ttl_seconds(), epoch=self.epoch
            )

    def verify_session(self, token: str) -> bool:
        with self._lock:
            return check_token(self.secret, token, self.epoch, self.revoked)

    def should_renew(self, token: str) -> bool:
        with self._lock:
            if not check_token(self.secret, token, self.epoch, self.revoked):
                return False
            return 0 < token_left(self.secret, token) < RENEW_LEFT

    def revoke_token(self, token: str, *, kick_all: bool = False) -> None:
        with self._lock:
            if kick_all:
                self.epoch += 1
                self.revoked = []
            else:
                parsed = parse_token(self.secret, token)
                if parsed:
                    sid = parsed[2]
                    if sid in self.revoked:
                        self.revoked.remove(sid)
                    self.revoked.append(sid)
                    self.revoked = self.revoked[-MAX_REVOKED:]
            try:
                self._persist()
            except OSError as exc:
                log.warning("Failed persisting revoked list: %s", exc)
