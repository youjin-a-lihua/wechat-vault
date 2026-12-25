"""SMB-free Windows keymate companion: zero-offset extract, verify, and push over private LAN HTTP."""

from __future__ import annotations

import argparse
import getpass
import http.client
import http.cookiejar
import ipaddress
import json
import os
import re
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any

from ..crypto.key_scanner import extract_keys_from_process
from ..crypto.sqlcipher import (
    normalize_key_payload,
    probe_db_dir,
    save_key_material,
)
from ..io_utils import mask_secret, redact_hex

_ALLOWED_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)


def _format_host_port(host: str, port: int) -> str:
    h = (host or "").strip()
    if ":" in h and not h.startswith("["):
        h = f"[{h}]"
    return f"{h}:{port}"


class _PrivateRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, expected_host: str) -> None:
        super().__init__()
        self._expected_host = (expected_host or "").strip().strip("[]").lower()

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        abs_url = urllib.parse.urljoin(req.full_url, newurl)
        parsed = urllib.parse.urlparse(abs_url)
        nhost = (parsed.hostname or "").strip().strip("[]").lower()
        if nhost != self._expected_host or not is_private_host(nhost):
            raise urllib.error.URLError("Blocked redirect to different or non-private host")
        return super().redirect_request(req, fp, code, msg, headers, abs_url)


def is_private_host(host: str) -> bool:
    h = (host or "").strip().strip("[]").lower()
    if not h:
        return False
    if h == "localhost":
        return True

    def _in(ip_str: str) -> bool:
        try:
            ip = ipaddress.ip_address(ip_str.split("%")[0])
        except ValueError:
            return False
        return any(ip in net for net in _ALLOWED_NETS)

    if _in(h):
        return True
    try:
        infos = socket.getaddrinfo(h, None)
    except OSError:
        return False
    addrs = {i[4][0] for i in infos}
    return bool(addrs) and all(_in(a) for a in addrs)


def ensure_private_host(host: str) -> str:
    if not is_private_host(host):
        raise ValueError(
            f"Target host {host!r} is not in private LAN allowlist (10/8, 172.16/12, 192.168/16, 127/8)"
        )
    return host


def _read_windows_registry_paths() -> list[Path]:
    if sys.platform != "win32":
        return []
    import winreg

    roots: list[Path] = []
    keys_to_check = [
        (winreg.HKEY_CURRENT_USER, r"Software\Tencent\WeChat", "FileSavePath"),
        (winreg.HKEY_CURRENT_USER, r"Software\Tencent\Weixin", "FileSavePath"),
        (winreg.HKEY_CURRENT_USER, r"Software\Tencent\bugReport\WeChat", "FileSavePath"),
    ]
    for hive, subkey, val_name in keys_to_check:
        try:
            with winreg.OpenKey(hive, subkey) as k:
                val, _ = winreg.QueryValueEx(k, val_name)
                if isinstance(val, str) and val.strip() and val.strip() != "MyDocument:":
                    p = Path(val.strip())
                    roots.extend([p, p / "xwechat_files", p / "WeChat Files"])
        except OSError:
            continue

    # Also check Tencent xwechat config files for custom storage directory hints
    appdata = os.environ.get("APPDATA", "")
    if appdata:
        xcfg = Path(appdata) / "Tencent" / "xwechat"
        if xcfg.is_dir():
            for cfg_file in xcfg.rglob("*"):
                if not cfg_file.is_file() or cfg_file.stat().st_size > 262144:
                    continue
                if cfg_file.suffix.lower() not in (".ini", ".json", ".txt", ".cfg", ""):
                    continue
                try:
                    raw = cfg_file.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                for m in re.findall(r"[A-Za-z]:[/\\][^\r\n\"'<>|]{2,120}", raw):
                    p = Path(m.strip().rstrip("\\/"))
                    if p.is_dir():
                        roots.extend([p, p / "xwechat_files"])
    return roots


def discover_windows_wechat_dirs() -> list[Path]:
    """Locate local WeChat 4.x `xwechat_files/*/db_storage` directories on Windows."""
    user_home = Path.home()
    user_prof = Path(os.environ.get("USERPROFILE", str(user_home)))
    candidates: list[Path] = [
        user_home / "Documents" / "xwechat_files",
        user_prof / "Documents" / "xwechat_files",
        user_home / "Documents" / "WeChat Files",
        user_prof / "Documents" / "WeChat Files",
    ]
    for drv in ("C", "D", "E", "F"):
        candidates.extend(
            [
                Path(f"{drv}:\\xwechat_files"),
                Path(f"{drv}:\\WeChat Files\\xwechat_files"),
                Path(f"{drv}:\\WeChatData\\xwechat_files"),
            ]
        )
    candidates.extend(_read_windows_registry_paths())

    found: list[Path] = []
    seen: set[Path] = set()
    for root in candidates:
        if not root.is_dir():
            continue
        if root.name == "db_storage":
            res = root.resolve()
            if res not in seen:
                seen.add(res)
                found.append(res)
            continue
        if (root / "db_storage").is_dir():
            res = (root / "db_storage").resolve()
            if res not in seen:
                seen.add(res)
                found.append(res)
        for p in sorted(root.glob("*_*/db_storage")):
            res = p.resolve()
            if res.is_dir() and res not in seen:
                seen.add(res)
                found.append(res)

    def _newest_db_mtime(db_dir: Path) -> float:
        best = 0.0
        sess = db_dir / "session" / "session.db"
        if sess.is_file():
            try:
                best = max(best, sess.stat().st_mtime)
            except OSError:
                pass
        for sub in db_dir.rglob("*.db"):
            try:
                best = max(best, sub.stat().st_mtime)
            except OSError:
                continue
        return best

    found.sort(key=_newest_db_mtime, reverse=True)
    return found


def _build_authenticated_opener(
    nas_host: str,
    port: int,
    *,
    password: str = "",
    use_https: bool = False,
    timeout: int = 30,
) -> tuple[str, urllib.request.OpenerDirector, http.cookiejar.CookieJar]:
    ensure_private_host(nas_host)
    scheme = "https" if use_https else "http"
    if not use_https:
        print(
            "[keymate] Warning: using plaintext HTTP on LAN; pass --https if your server has TLS.",
            file=sys.stderr,
        )
    base = f"{scheme}://{_format_host_port(nas_host, port)}"
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _PrivateRedirectHandler(nas_host),
        urllib.request.HTTPCookieProcessor(cj),
    )

    def _req_json(path: str, data: dict[str, Any] | None = None) -> dict[str, Any]:
        body = json.dumps(data).encode("utf-8") if data is not None else b""
        req = urllib.request.Request(
            f"{base}{path}",
            data=body if data is not None else None,
            method="POST" if data is not None else "GET",
            headers={"Content-Type": "application/json"} if data is not None else {},
        )
        with opener.open(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    auth_st = _req_json("/api/auth")
    if auth_st.get("enabled"):
        pw = password or os.environ.get("WV_PASSWORD", "")
        if not pw:
            pw = getpass.getpass("Vault access password: ")
        _req_json("/api/login", {"password": pw})
    return base, opener, cj


def _opener_json(
    opener: urllib.request.OpenerDirector,
    url: str,
    data: dict[str, Any] | None = None,
    *,
    timeout: int = 30,
) -> dict[str, Any]:
    body = json.dumps(data).encode("utf-8") if data is not None else b""
    req = urllib.request.Request(
        url,
        data=body if data is not None else None,
        method="POST" if data is not None else "GET",
        headers={"Content-Type": "application/json"} if data is not None else {},
    )
    with opener.open(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _upload_multipart_file(
    opener: urllib.request.OpenerDirector,
    url: str,
    *,
    fields: dict[str, str],
    file_path: Path,
    cj: http.cookiejar.CookieJar | None = None,
    timeout: int = 300,
) -> dict[str, Any]:
    """Stream multipart/form-data upload in 1 MiB chunks without loading whole file into RAM."""
    parsed = urllib.parse.urlparse(url)
    boundary = f"----wvkeymate{uuid.uuid4().hex}"
    head_parts: list[bytes] = []
    for k, v in fields.items():
        head_parts.append(
            (
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="{k}"\r\n\r\n'
                f"{v}\r\n"
            ).encode("utf-8")
        )
    fname = file_path.name.replace('"', "").replace("\r", "").replace("\n", "")
    head_parts.append(
        (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="file"; filename="{fname}"\r\n'
            f"Content-Type: application/octet-stream\r\n\r\n"
        ).encode("utf-8")
    )
    preamble = b"".join(head_parts)
    trailer = f"\r\n--{boundary}--\r\n".encode("utf-8")
    fsize = file_path.stat().st_size
    total_len = len(preamble) + fsize + len(trailer)

    host = (parsed.hostname or "").strip()
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path_q = parsed.path + (f"?{parsed.query}" if parsed.query else "")

    cookie_hdr = ""
    if cj is not None:
        pairs = [f"{c.name}={c.value}" for c in cj]
        cookie_hdr = "; ".join(pairs)

    conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    conn = conn_cls(host, port, timeout=timeout)
    try:
        conn.putrequest("POST", path_q)
        conn.putheader("Content-Type", f"multipart/form-data; boundary={boundary}")
        conn.putheader("Content-Length", str(total_len))
        if cookie_hdr:
            conn.putheader("Cookie", cookie_hdr)
        conn.endheaders()
        conn.send(preamble)
        with open(file_path, "rb") as fh:
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                conn.send(chunk)
        conn.send(trailer)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", "replace")
        if resp.status >= 400:
            raise urllib.error.HTTPError(url, resp.status, resp.reason, resp.headers, None)
        return json.loads(raw) if raw else {}
    finally:
        conn.close()


def push_keys_http(
    nas_host: str,
    port: int,
    payload: dict[str, Any],
    *,
    password: str = "",
    use_https: bool = False,
    trigger_sync: bool = True,
    timeout: int = 30,
) -> dict[str, Any]:
    """Push normalized key material directly to Vault `/api/keys/upload` bypassing system proxies."""
    base, opener, _cj = _build_authenticated_opener(
        nas_host, port, password=password, use_https=use_https, timeout=timeout
    )
    up_res = _opener_json(opener, f"{base}/api/keys/upload", payload, timeout=timeout)
    sync_res = None
    if trigger_sync:
        try:
            sync_res = _opener_json(opener, f"{base}/api/jobs/sync", {}, timeout=timeout)
        except urllib.error.HTTPError as exc:
            sync_res = {"http": exc.code, "detail": exc.read().decode("utf-8", "replace")}
    return {"upload": up_res, "sync": sync_res}


def push_sync_files_http(
    nas_host: str,
    port: int,
    acct_dir: Path,
    *,
    wxid: str = "",
    include_media: bool = False,
    password: str = "",
    use_https: bool = False,
    timeout: int = 120,
) -> dict[str, Any]:
    """Incrementally stream local `db_storage/**/*.db*` (and optionally `msg/**`) to Vault API."""
    root = Path(acct_dir).expanduser().resolve()
    wx_name = wxid or root.name
    base, opener, cj = _build_authenticated_opener(
        nas_host, port, password=password, use_https=use_https, timeout=timeout
    )
    manifest_url = f"{base}/api/sync/remote-manifest?wxid={urllib.parse.quote(wx_name)}"
    remote = _opener_json(opener, manifest_url, timeout=timeout).get("files", {})

    local_files: list[tuple[str, Path, int, int]] = []
    db_dir = root / "db_storage"
    if db_dir.is_dir():
        for p in sorted(db_dir.rglob("*")):
            if not p.is_file() or not p.name.lower().endswith((".db", ".db-wal", ".db-shm")):
                continue
            st = p.stat()
            local_files.append(
                (p.relative_to(root).as_posix(), p, int(st.st_size), int(st.st_mtime))
            )

    if include_media:
        msg_dir = root / "msg"
        if msg_dir.is_dir():
            for p in sorted(msg_dir.rglob("*")):
                if not p.is_file():
                    continue
                st = p.stat()
                local_files.append(
                    (p.relative_to(root).as_posix(), p, int(st.st_size), int(st.st_mtime))
                )

    uploaded = 0
    skipped = 0
    bytes_sent = 0
    for rel, path, size, mtime in local_files:
        rmeta = remote.get(rel)
        if rmeta and int(rmeta.get("size", -1)) == size and abs(int(rmeta.get("mtime", 0)) - mtime) <= 2:
            skipped += 1
            continue
        _upload_multipart_file(
            opener,
            f"{base}/api/sync/upload-file",
            fields={"wxid": wx_name, "rel_path": rel, "mtime": str(mtime)},
            file_path=path,
            cj=cj,
            timeout=timeout,
        )
        uploaded += 1
        bytes_sent += size

    return {
        "wxid": wx_name,
        "total_local": len(local_files),
        "uploaded": uploaded,
        "skipped": skipped,
        "bytes_sent": bytes_sent,
    }


def _load_source(source: str) -> dict[str, Any]:
    s = (source or "").strip()
    if re.fullmatch(r"[0-9a-fA-F]{64}|[0-9a-fA-F]{96}", s):
        return normalize_key_payload(s)
    p = Path(s)
    if p.is_file():
        return normalize_key_payload(json.loads(p.read_text(encoding="utf-8")))
    if s.startswith("{"):
        return normalize_key_payload(json.loads(s))
    raise ValueError(f"Unrecognized key input: {source}")


def _resolve_db_dir(db_dir_arg: str | None) -> Path:
    if db_dir_arg:
        p = Path(db_dir_arg).expanduser().resolve()
        if not p.is_dir():
            raise ValueError(f"db_storage directory not found: {p}")
        return p
    dirs = discover_windows_wechat_dirs()
    if not dirs:
        raise ValueError(
            "No WeChat db_storage directory auto-discovered; pass --db-dir explicitly"
        )
    return dirs[0]


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="wv keymate", description="WeChat Vault v2 Keymate")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("discover", help="Discover local WeChat db_storage directories")

    p_ext = sub.add_parser(
        "extract",
        help="Zero-offset extract + Decrypt Judge keys from running WeChat process",
    )
    p_ext.add_argument("--db-dir", default=None, help="Path to db_storage (auto-discovered if omitted)")
    p_ext.add_argument("--out", default="", help="Optional output directory for 0600 JSON")

    p_auto = sub.add_parser(
        "auto",
        help="One-click Windows extract + verify + HTTP push to NAS (keys + optional DB/media)",
    )
    p_auto.add_argument("--nas", required=True, help="Private LAN IP/host of NAS")
    p_auto.add_argument("--port", type=int, default=8790)
    p_auto.add_argument("--db-dir", default=None, help="Path to db_storage (auto-discovered if omitted)")
    p_auto.add_argument("--password", default="")
    p_auto.add_argument("--no-push-data", action="store_true", help="Only push keys, do not upload .db files")
    p_auto.add_argument("--include-media", action="store_true", help="Also upload local msg/ media files")
    p_auto.add_argument("--no-sync", action="store_true", help="Do not trigger remote sync after upload")
    p_auto.add_argument("--https", action="store_true", help="Use HTTPS with certificate verification")

    p_ver = sub.add_parser("verify", help="Run Decrypt Judge locally")
    p_ver.add_argument("input", help="64-hex passphrase, 96-hex key, or JSON file")
    p_ver.add_argument("--db-dir", required=True, help="Path to db_storage")
    p_ver.add_argument("--out", default="keymate_out", help="Output dir for normalized JSON")

    p_push = sub.add_parser("push", help="Push keys to NAS over private LAN HTTP/HTTPS (no SMB)")
    p_push.add_argument("input", help="64-hex passphrase, 96-hex key, or JSON file")
    p_push.add_argument("--nas", required=True, help="Private LAN IP/host of NAS")
    p_push.add_argument("--port", type=int, default=8790)
    p_push.add_argument("--password", default="")
    p_push.add_argument("--no-sync", action="store_true")
    p_push.add_argument("--https", action="store_true", help="Use HTTPS with certificate verification")

    p_run = sub.add_parser("run", help="Verify locally and push to NAS over HTTP/HTTPS")
    p_run.add_argument("input", help="64-hex passphrase, 96-hex key, or JSON file")
    p_run.add_argument("--db-dir", required=True)
    p_run.add_argument("--nas", required=True)
    p_run.add_argument("--port", type=int, default=8790)
    p_run.add_argument("--out", default="keymate_out")
    p_run.add_argument("--password", default="")
    p_run.add_argument("--no-sync", action="store_true")
    p_run.add_argument("--https", action="store_true", help="Use HTTPS with certificate verification")

    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.cmd == "discover":
            dirs = discover_windows_wechat_dirs()
            print(json.dumps([str(d) for d in dirs], ensure_ascii=False, indent=2))
            return 0

        if args.cmd == "extract":
            db_dir = _resolve_db_dir(args.db_dir)
            res = extract_keys_from_process(db_dir)
            if args.out and res["keys"]:
                save_key_material(
                    Path(args.out),
                    keys=res["keys"],
                    wxid=res["wxid"],
                    db_dir=str(db_dir),
                    source="keymate-extract",
                )
            summary = {
                "ok": res["ok"],
                "wxid": res["wxid"],
                "db_dir": res["db_dir"],
                "pids_scanned": res["pids_scanned"],
                "total_dbs": res["total_dbs"],
                "matched_dbs": res["matched_dbs"],
                "unmatched": res["unmatched"],
                "saved_to": args.out if (args.out and res["keys"]) else "",
            }
            if res["unmatched"]:
                summary["hint"] = (
                    "Some DB shards are lazy-loaded by WeChat and not yet open in RAM; "
                    "open those chats/moments/favorites inside WeChat and re-run keymate."
                )
            print(json.dumps(summary, ensure_ascii=False, indent=2))
            return 0 if res["ok"] else 1

        if args.cmd == "auto":
            db_dir = _resolve_db_dir(args.db_dir)
            acct_dir = db_dir.parent
            res = extract_keys_from_process(db_dir)
            if not res["ok"]:
                print(
                    json.dumps(
                        {
                            "ok": False,
                            "error": "No verified keys extracted from running WeChat process",
                            "wxid": res["wxid"],
                            "pids_scanned": res["pids_scanned"],
                            "total_dbs": res["total_dbs"],
                        },
                        ensure_ascii=False,
                        indent=2,
                    ),
                    file=sys.stderr,
                )
                return 1

            push_data_res = None
            if not args.no_push_data:
                push_data_res = push_sync_files_http(
                    args.nas,
                    args.port,
                    acct_dir,
                    wxid=res["wxid"],
                    include_media=args.include_media,
                    password=args.password,
                    use_https=args.https,
                )

            payload: dict[str, Any] = {
                "source": "keymate-auto",
                "keys": res["keys"],
                "meta": {"wxid": res["wxid"], "source": "keymate-auto", "db_dir": str(db_dir)},
            }
            rep = push_keys_http(
                args.nas,
                args.port,
                payload,
                password=args.password,
                use_https=args.https,
                trigger_sync=not args.no_sync,
            )
            out_doc: dict[str, Any] = {
                "ok": True,
                "wxid": res["wxid"],
                "matched_dbs": res["matched_dbs"],
                "total_dbs": res["total_dbs"],
                "push_data": push_data_res,
                **rep,
            }
            if res["unmatched"]:
                out_doc["unmatched"] = res["unmatched"]
                out_doc["hint"] = (
                    "Some DB shards are lazy-loaded by WeChat and not yet open in RAM; "
                    "open those chats inside WeChat and re-run keymate if needed."
                )
            print(json.dumps(out_doc, ensure_ascii=False, indent=2))
            return 0

        if args.cmd == "verify":
            bundle = _load_source(args.input)
            extras = [bundle["universal"]] if bundle["universal"] else []
            res = probe_db_dir(
                Path(args.db_dir),
                passphrase_hex=bundle["passphrase"],
                keys=bundle["keys"],
                extras=extras,
            )
            if not res["ok"]:
                print("Decrypt Judge failed: 0 databases unlocked", file=sys.stderr)
                return 1
            save_key_material(
                Path(args.out),
                passphrase_hex=bundle["passphrase"],
                keys=res["keys"],
                db_dir=args.db_dir,
                source="keymate",
            )
            print(json.dumps({"ok": res["ok"], "failed": res["failed"]}, ensure_ascii=False, indent=2))
            return 0

        if args.cmd == "push":
            bundle = _load_source(args.input)
            payload: dict[str, Any] = {"source": "keymate"}
            if bundle["passphrase"]:
                payload["passphrase"] = bundle["passphrase"]
            if bundle["keys"]:
                payload["keys"] = bundle["keys"]
            if bundle["meta"]:
                payload["meta"] = bundle["meta"]
            rep = push_keys_http(
                args.nas,
                args.port,
                payload,
                password=args.password,
                use_https=args.https,
                trigger_sync=not args.no_sync,
            )
            print(json.dumps(rep, ensure_ascii=False, indent=2))
            return 0

        if args.cmd == "run":
            bundle = _load_source(args.input)
            extras = [bundle["universal"]] if bundle["universal"] else []
            res = probe_db_dir(
                Path(args.db_dir),
                passphrase_hex=bundle["passphrase"],
                keys=bundle["keys"],
                extras=extras,
            )
            if not res["ok"]:
                print("Decrypt Judge failed: 0 databases unlocked", file=sys.stderr)
                return 1
            save_key_material(
                Path(args.out),
                passphrase_hex=bundle["passphrase"],
                keys=res["verified_keys"],
                db_dir=args.db_dir,
                source="keymate",
            )
            payload = {"source": "keymate", "keys": res["verified_keys"]}
            if bundle["passphrase"]:
                payload["passphrase"] = bundle["passphrase"]
            rep = push_keys_http(
                args.nas,
                args.port,
                payload,
                password=args.password,
                use_https=args.https,
                trigger_sync=not args.no_sync,
            )
            print(
                json.dumps(
                    {
                        "passphrase": mask_secret(bundle["passphrase"]),
                        "verified_ok": len(res["ok"]),
                        "verified_failed": len(res["failed"]),
                        **rep,
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
            return 0
    except (ValueError, RuntimeError, OSError, urllib.error.URLError) as exc:
        print(f"Error: {redact_hex(str(exc))}", file=sys.stderr)
        return 1
    return 0
