"""Tests for zero-offset key scanner, auto key-daemon status, and incremental sync upload API."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient

from wechat_vault.api.app import create_app
from wechat_vault.config import Settings
from wechat_vault.crypto.key_daemon import STATUS_FILE, run_key_daemon_once
from wechat_vault.crypto.key_scanner import (
    index_db_storage,
    scan_buffer_for_targets,
    scan_codec_ctx_for_targets,
    unmask_keyspec_32,
    verify_enc_key_page0,
)
from wechat_vault.crypto.sqlcipher import (
    derive_aes_key,
    encrypt_test_db_sqlcipher4,
)
from wechat_vault.db.store import VaultStore


def _make_plain_db(path: Path, table_sql: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(path))
    con.execute("PRAGMA page_size = 4096")
    con.execute("PRAGMA journal_mode = DELETE")
    con.execute(table_sql)
    con.execute("INSERT INTO t VALUES (1, 'hello')")
    con.commit()
    con.close()


def test_scan_buffer_pattern1_and_pattern2(tmp_path: Path) -> None:
    db_storage = tmp_path / "xwechat_files" / "wxid_test_1234" / "db_storage"
    p1 = tmp_path / "p1.db"
    p2 = tmp_path / "p2.db"
    _make_plain_db(p1, "CREATE TABLE t(id INTEGER PRIMARY KEY, body TEXT)")
    _make_plain_db(p2, "CREATE TABLE t(id INTEGER PRIMARY KEY, body TEXT)")

    passphrase = "aa" * 32
    enc1 = db_storage / "contact" / "contact.db"
    enc2 = db_storage / "message" / "message_0.db"
    salt1 = encrypt_test_db_sqlcipher4(p1, enc1, passphrase, salt=b"\x11" * 16)
    salt2 = encrypt_test_db_sqlcipher4(p2, enc2, passphrase, salt=b"\x22" * 16)

    aes1 = derive_aes_key(passphrase, salt1)
    aes2 = derive_aes_key(passphrase, salt2)

    targets = index_db_storage(db_storage)
    assert len(targets) == 2

    # Build buffer with Pattern 1 for contact.db and Pattern 2 (raw aes + raw salt) for message_0.db
    buf = (
        b"noise...."
        + f"PRAGMA key = \"x'{aes1.hex()}{salt1.hex()}'\";".encode("ascii")
        + b"\x00" * 64
        + aes2
        + salt2
        + b"\x00" * 32
    )

    found: dict[str, dict] = {}
    matched = scan_buffer_for_targets(buf, targets, found)
    assert matched == 2
    assert found["contact/contact.db"]["enc_key"] == aes1.hex()
    assert found["message/message_0.db"]["enc_key"] == aes2.hex()
    assert verify_enc_key_page0(targets[0].page0, found[targets[0].rel_path]["enc_key"])


def test_key_daemon_once_status_and_redaction(tmp_path: Path, monkeypatch) -> None:
    data_dir = tmp_path / "data"
    wx_dir = tmp_path / "xwechat_files"
    db_storage = wx_dir / "wxid_abc_1234" / "db_storage"
    plain = tmp_path / "plain.db"
    _make_plain_db(plain, "CREATE TABLE t(id INTEGER PRIMARY KEY, body TEXT)")
    passphrase = "bb" * 32
    salt = encrypt_test_db_sqlcipher4(
        plain, db_storage / "contact" / "contact.db", passphrase, salt=b"\x33" * 16
    )
    aes_hex = derive_aes_key(passphrase, salt).hex()

    settings = Settings.from_env(data_dir)
    settings.wechat_files_dir = wx_dir
    settings.ensure_dirs()

    # Case 1: No process running -> waiting_process
    monkeypatch.setattr("wechat_vault.crypto.key_daemon.find_wechat_pids", lambda: [])
    res1 = run_key_daemon_once(settings)
    assert res1["phase"] == "waiting_process"

    # Case 2: Process alive -> simulated extract saves all_keys.json, status file never leaks key
    monkeypatch.setattr("wechat_vault.crypto.key_daemon.find_wechat_pids", lambda: [4321])
    monkeypatch.setattr(
        "wechat_vault.crypto.key_daemon.extract_keys_from_process",
        lambda db_dir, **kw: {
            "ok": True,
            "wxid": "wxid_abc_1234",
            "keys": {
                "contact/contact.db": {
                    "enc_key": aes_hex,
                    "salt": salt.hex(),
                    "size_mb": 0.01,
                }
            },
        },
    )
    res2 = run_key_daemon_once(settings)
    assert res2["phase"] == "ready"
    assert res2["matched_dbs"] == 1

    st_text = (settings.keys_dir / STATUS_FILE).read_text(encoding="utf-8")
    assert aes_hex not in st_text
    st_json = json.loads(st_text)
    assert st_json["phase"] == "ready"
    assert st_json["matched_dbs"] == 1


def test_sync_remote_manifest_and_upload_file_security(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    settings = Settings.from_env(data_dir)
    settings.wechat_files_dir = tmp_path / "xwechat_files"
    settings.autosync_enabled = False
    settings.ensure_dirs()
    store = VaultStore(settings.db_path)
    app = create_app(settings, store=store)

    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        r = client.post("/api/setup", json={"password": "StrongPassword!123"})
        assert r.status_code == 200

        # Valid incremental DB upload
        up = client.post(
            "/api/sync/upload-file",
            data={
                "wxid": "wxid_demo_0001",
                "rel_path": "db_storage/message/message_0.db",
                "mtime": "1700000000",
            },
            files={"file": ("message_0.db", b"DUMMYDBBYTES", "application/octet-stream")},
        )
        assert up.status_code == 200
        assert up.json()["size"] == 12

        man = client.get("/api/sync/remote-manifest", params={"wxid": "wxid_demo_0001"})
        assert man.status_code == 200
        files = man.json()["files"]
        assert "db_storage/message/message_0.db" in files
        assert files["db_storage/message/message_0.db"]["size"] == 12

        # Traversal & forbidden path prefixes must return 400
        for bad_rel in ("../escape.db", "keys/all_keys.json", "/etc/passwd"):
            bad = client.post(
                "/api/sync/upload-file",
                data={"wxid": "wxid_demo_0001", "rel_path": bad_rel},
                files={"file": ("x.db", b"BAD", "application/octet-stream")},
            )
            assert bad.status_code == 400


def test_unmask_keyspec_32_and_codec_ctx_scan(tmp_path: Path) -> None:
    import os
    import struct

    db_storage = tmp_path / "xwechat_files" / "wxid_codec_1234" / "db_storage"
    plain = tmp_path / "p3.db"
    _make_plain_db(plain, "CREATE TABLE t(id INTEGER PRIMARY KEY, body TEXT)")

    passphrase = "cc" * 32
    salt = b"\x55" * 16
    encrypt_test_db_sqlcipher4(plain, db_storage / "session" / "session.db", passphrase, salt=salt)
    aes_hex = derive_aes_key(passphrase, salt).hex()
    target = index_db_storage(db_storage)[0]

    plain99 = f"x'{aes_hex}{salt.hex()}'".encode("ascii")
    mask = os.urandom(32)
    masked99 = bytes(plain99[i] ^ mask[i % 32] for i in range(99))
    assert unmask_keyspec_32(masked99, target) == aes_hex

    xsalt = bytes(b ^ 0x3A for b in salt)
    # Build synthetic process address space with codec_ctx (+0 salt*, +8 xsalt*, +32 read_ctx*)
    # -> cipher_ctx (+32 keyspec*) -> masked99 (all 8-byte aligned VAs >= 0x100000)
    base_va = 0x20000000
    buf = bytearray(4096)
    buf[0x100:0x110] = salt
    buf[0x120:0x130] = xsalt
    buf[0x200:0x200 + 99] = masked99
    # cipher_ctx at +0x400: +32 points to masked99 (base_va + 0x200)
    struct.pack_into("<Q", buf, 0x400 + 32, base_va + 0x200)
    # codec_ctx at +0x800: +0 salt*, +8 xsalt*, +32 cipher_ctx*
    struct.pack_into("<Q", buf, 0x800 + 0, base_va + 0x100)
    struct.pack_into("<Q", buf, 0x800 + 8, base_va + 0x120)
    struct.pack_into("<Q", buf, 0x800 + 32, base_va + 0x400)

    raw_bytes = bytes(buf)

    class _MockReader:
        def regions(self):
            return [(base_va, raw_bytes)]

        def read_at(self, addr: int, size: int) -> bytes:
            off = addr - base_va
            if off < 0 or off + size > len(raw_bytes):
                return b""
            return raw_bytes[off : off + size]

        def close(self) -> None:
            pass

    found: dict[str, dict] = {}
    matched = scan_codec_ctx_for_targets(_MockReader(), [target], found)
    assert matched == 1
    assert found["session/session.db"]["enc_key"] == aes_hex
