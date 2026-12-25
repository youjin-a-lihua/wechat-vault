"""Regression tests for DeepSeek audit P0/P1 remediations."""

from __future__ import annotations

import asyncio
import http.cookiejar
import http.server
import json
import os
import socket
import sqlite3
import threading
import urllib.request
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from wechat_vault.api.app import create_app
from wechat_vault.api.auth import hash_password, ip_in_any, parse_token, verify_password
from wechat_vault.config import Settings
from wechat_vault.crypto.key_daemon import run_key_daemon_once
from wechat_vault.crypto.sqlcipher import (
    derive_aes_key,
    encrypt_test_db_sqlcipher4,
    load_key_material,
    probe_db_dir,
    save_key_material,
)
from wechat_vault.db.maintenance import merge_accounts
from wechat_vault.db.queries import safe_media_url
from wechat_vault.db.store import VaultStore
from wechat_vault.export.exporter import _csv_cell, build_offline_zip, iter_conversations
from wechat_vault.keymate.cli import _upload_multipart_file
from wechat_vault.pipeline.engine import VaultEngine
from wechat_vault.pipeline.media import resolve_public_http_url, validate_public_http_url
from wechat_vault.pipeline.raw_archive import COLD_MARKER, _mirror_tree, backup_cold
from wechat_vault.pipeline.sync import sync_all_accounts


def _make_plain_db(path: Path, sql: str = "CREATE TABLE t(id INTEGER PRIMARY KEY, body TEXT)") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(path))
    con.execute("PRAGMA page_size = 4096")
    con.execute("PRAGMA journal_mode = DELETE")
    con.execute(sql)
    con.execute("INSERT INTO t VALUES (1, 'hello')")
    con.commit()
    con.close()


# Cold backup data safety
def test_p0_1_cold_backup_disjoint_and_marker_safety(tmp_path: Path) -> None:
    parent = tmp_path / "root"
    data_dir = parent / "data"
    settings = Settings.from_env(data_dir)
    settings.ensure_dirs()
    store = VaultStore(settings.db_path)

    # Same file online_backup must raise
    with pytest.raises(ValueError):
        store.online_backup(settings.db_path)

    # Parent directory rejected
    settings.cold_dir = parent
    with pytest.raises(ValueError):
        backup_cold(store, settings)

    # Child directory rejected
    settings.cold_dir = data_dir / "cold_inside"
    with pytest.raises(ValueError):
        backup_cold(store, settings)

    # Non-empty unrelated directory without marker/db rejected
    unrelated = tmp_path / "unrelated"
    unrelated.mkdir()
    (unrelated / "keep.txt").write_text("do not delete", encoding="utf-8")
    settings.cold_dir = unrelated
    with pytest.raises(ValueError):
        backup_cold(store, settings)
    assert (unrelated / "keep.txt").read_text(encoding="utf-8") == "do not delete"

    # Valid disjoint cold backup creates marker, preserves unrelated files, prunes removed managed files
    cold = tmp_path / "cold_safe"
    (data_dir / "media").mkdir(parents=True, exist_ok=True)
    f1 = data_dir / "media" / "one.txt"
    f2 = data_dir / "media" / "two.txt"
    f1.write_text("1", encoding="utf-8")
    f2.write_text("2", encoding="utf-8")
    settings.cold_dir = cold

    res1 = backup_cold(store, settings)
    assert res1["db_snapshot"] and res1["db_bytes"] > 0
    assert (cold / COLD_MARKER).is_file()
    assert (cold / "media" / "one.txt").is_file()
    assert (cold / "media" / "two.txt").is_file()

    # Add an unrelated file inside cold_dir and remove one managed source file
    extra = cold / "manual_keep.txt"
    extra.write_text("keep-me", encoding="utf-8")
    f2.unlink()

    res2 = backup_cold(store, settings)
    assert res2["mirror"]["errors"] == 0
    assert extra.is_file() and extra.read_text(encoding="utf-8") == "keep-me"
    assert (cold / "media" / "one.txt").is_file()
    assert not (cold / "media" / "two.txt").exists()


# Fail-closed auth, CIDR, /healthz, /api/setup/skip, cookie, ':' hash
def test_p0_2_fail_closed_auth_cidr_and_compose_hash(tmp_path: Path) -> None:
    assert ip_in_any("127.0.0.1", []) is False
    assert ip_in_any("192.168.1.10", ["192.168.0.0/16", "invalid"]) is False
    assert ip_in_any("203.0.113.9", ["*"]) is True

    h_colon = hash_password("MyPass!1234", sep=":")
    assert "$" not in h_colon and h_colon.startswith("pbkdf2_sha256:")
    assert verify_password("MyPass!1234", h_colon) is True
    assert verify_password("Wrong!1234", h_colon) is False

    h_dollar = hash_password("MyPass!1234", sep="$")
    assert verify_password("MyPass!1234", h_dollar) is True

    settings = Settings.from_env(tmp_path / "data")
    settings.autosync_enabled = False
    settings.allow_skip_setup = False
    settings.ensure_dirs()
    store = VaultStore(settings.db_path)
    app = create_app(settings, store=store)

    # Remote public IP blocked on /healthz, /api/setup, and /api/setup/skip
    with TestClient(app, client=("203.0.113.9", 50000)) as remote:
        assert remote.get("/healthz").status_code == 403
        assert remote.post("/api/setup", json={"password": "strongpassword123"}).status_code == 403
        assert remote.post("/api/setup/skip").status_code == 403

    # LAN non-loopback blocked on /api/setup/skip when allow_skip_setup=False
    with TestClient(app, client=("192.168.1.25", 50000)) as lan:
        assert lan.get("/healthz").status_code == 200
        assert lan.post("/api/setup/skip").status_code == 403

    # Loopback allowed; non-ASCII cookie returns 401 (never 500)
    assert parse_token("你好世界", "secret") is None
    with TestClient(app, client=("127.0.0.1", 50000)) as local:
        assert local.post("/api/setup", json={"password": "strongpassword123"}).status_code == 200
        local.cookies.clear()
        r = local.get("/api/status", headers=[(b"cookie", "wv_session=你好世界".encode("utf-8"))])
        assert r.status_code == 401
        assert local.get("/api/status").status_code == 401


# Safe merge_accounts dedup & dry_run
def test_p0_3_merge_accounts_dedup_and_dry_run(tmp_path: Path) -> None:
    store = VaultStore(tmp_path / "vault.db")
    long_prefix = "A" * 90
    with store.write_conn() as conn:
        a1 = store.ensure_account(conn, "acct_old", wxid="wxid_same", alias="Old")
        a2 = store.ensure_account(conn, "acct_new", wxid="wxid_same", alias="New")
        c_dm1 = store.upsert_conversation(conn, a1, "wxid_f", "Friend")
        c_dm2 = store.upsert_conversation(conn, a2, "wxid_f", "Friend")
        c_g1 = store.upsert_conversation(conn, a1, "999@chatroom", "Group")
        c_g2 = store.upsert_conversation(conn, a2, "999@chatroom", "Group")

        conn.executemany(
            "INSERT INTO messages(msg_uid, conv_id, account_id, seq, ts, sender, sender_username, "
            "is_self, type, content, media_path, media_full_path) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            [
                # Two distinct media files at same ts must both survive
                ("m_img1", c_dm1, a1, 1, 1700001000, "Friend", "wxid_f", 0, "image", "[图片]", "/media/a/1.jpg", ""),
                ("m_img2", c_dm2, a2, 1, 1700001000, "Friend", "wxid_f", 0, "image", "[图片]", "/media/a/2.jpg", ""),
                # Two long texts with identical 80-char prefix must both survive
                ("m_txt1", c_dm1, a1, 2, 1700002000, "Friend", "wxid_f", 0, "text", long_prefix + "ONE", "", ""),
                ("m_txt2", c_dm2, a2, 2, 1700002000, "Friend", "wxid_f", 0, "text", long_prefix + "TWO", "", ""),
                # Same display name in group chat, different sender_username -> both survive
                ("m_grp1", c_g1, a1, 1, 1700003000, "张三", "wxid_z1", 0, "text", "收到", "", ""),
                ("m_grp2", c_g2, a2, 1, 1700003000, "张三", "wxid_z2", 0, "text", "收到", "", ""),
            ],
        )

    # Dry run makes zero DB changes and keeps all 3 FTS triggers intact
    dry = merge_accounts(store, source_account_id=a1, target_account_id=a2, dry_run=True)
    assert dry["dry_run"] is True
    with store.read_conn() as conn:
        assert conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0] == 6
        assert conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0] == 2
        trigs = {
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='trigger' AND name IN ('messages_ai','messages_ad','messages_au')"
            ).fetchall()
        }
        assert trigs == {"messages_ai", "messages_ad", "messages_au"}

    # Real merge preserves all 6 distinct messages
    real = merge_accounts(store, source_account_id=a1, target_account_id=a2, dry_run=False)
    assert real["merged"] is True
    assert real["dups_deleted"] == 0
    assert real["msgs_moved"] == 3
    with store.read_conn() as conn:
        assert conn.execute("SELECT COUNT(*) FROM messages WHERE account_id=?", (a2,)).fetchone()[0] == 6
        assert conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0] == 1


# Decrypt failure, per-account keys, verified keys, daemon phase
def test_p1_crypto_multi_account_verified_keys_and_daemon(tmp_path: Path, monkeypatch) -> None:
    wx_dir = tmp_path / "xwechat_files"
    plain = tmp_path / "plain.db"
    _make_plain_db(plain)

    pp1, pp2 = "11" * 32, "22" * 32
    d1 = wx_dir / "wxid_acct1_0001" / "db_storage"
    d2 = wx_dir / "wxid_acct2_0002" / "db_storage"
    s1 = encrypt_test_db_sqlcipher4(plain, d1 / "message" / "message_0.db", pp1, salt=b"\x11" * 16)
    s2 = encrypt_test_db_sqlcipher4(plain, d2 / "message" / "message_0.db", pp2, salt=b"\x22" * 16)
    k1 = derive_aes_key(pp1, s1).hex()
    k2 = derive_aes_key(pp2, s2).hex()

    keys_dir = tmp_path / "data" / "keys"
    save_key_material(
        keys_dir,
        keys={"message/message_0.db": {"enc_key": k1, "salt": s1.hex()}},
        wxid="wxid_acct1_0001",
    )
    save_key_material(
        keys_dir,
        keys={"message/message_0.db": {"enc_key": k2, "salt": s2.hex()}},
        wxid="wxid_acct2_0002",
    )
    loaded1, _, _ = load_key_material(keys_dir, wxid="wxid_acct1_0001")
    loaded2, _, _ = load_key_material(keys_dir, wxid="wxid_acct2_0002")
    assert loaded1["message/message_0.db"]["enc_key"] == k1
    assert loaded2["message/message_0.db"]["enc_key"] == k2

    # probe_db_dir only returns verified keys
    bogus = "ff" * 32
    pr = probe_db_dir(
        d1,
        keys={"message/message_0.db": {"enc_key": bogus, "salt": s1.hex()}},
    )
    assert pr["ok"] == [] and pr["verified_keys"] == {}

    # /api/keys/upload returns verified=True and does not persist bogus unverified entry
    settings = Settings.from_env(tmp_path / "data")
    settings.wechat_files_dir = wx_dir
    settings.autosync_enabled = False
    settings.ensure_dirs()
    store = VaultStore(settings.db_path)
    app = create_app(settings, store=store)
    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        client.post("/api/setup", json={"password": "strongpassword123"})
        r_up = client.post(
            "/api/keys/upload",
            json={
                "keys": {
                    "message/message_0.db": {"enc_key": k1, "salt": s1.hex()},
                    "contact/bogus.db": {"enc_key": bogus, "salt": s1.hex()},
                }
            },
        )
        assert r_up.status_code == 200
        assert r_up.json()["verified"] is True
        acct1_keys, _, _ = load_key_material(settings.keys_dir, wxid="wxid_acct1_0001")
        assert "message/message_0.db" in acct1_keys
        assert "contact/bogus.db" not in acct1_keys

    # key_daemon with matching salt but WRONG enc_key must NOT report ready
    settings2 = Settings.from_env(tmp_path / "data2")
    settings2.wechat_files_dir = tmp_path / "wx_single"
    _ = encrypt_test_db_sqlcipher4(
        plain, settings2.wechat_files_dir / "wxid_only_0001" / "db_storage" / "contact" / "contact.db", pp1, salt=b"\x33" * 16
    )
    settings2.ensure_dirs()
    monkeypatch.setattr("wechat_vault.crypto.key_daemon.find_wechat_pids", lambda: [9999])
    monkeypatch.setattr(
        "wechat_vault.crypto.key_daemon.extract_keys_from_process",
        lambda db_dir, **kw: {
            "ok": True,
            "wxid": "wxid_only_0001",
            "keys": {"contact/contact.db": {"enc_key": bogus, "salt": (b"\x33" * 16).hex()}},
        },
    )
    kd_res = run_key_daemon_once(settings2)
    assert kd_res["phase"] != "ready"
    assert kd_res["matched_dbs"] == 0

    # Decrypt failure deletes stale plaintext & reports error
    settings3 = Settings.from_env(tmp_path / "data3")
    settings3.wechat_files_dir = wx_dir
    settings3.ensure_dirs()
    stale = settings3.plain_dbs_dir / "wxid_acct1" / "message" / "message_0.db"
    stale.parent.mkdir(parents=True, exist_ok=True)
    stale.write_bytes(b"STALE_PLAIN_DB")
    save_key_material(
        settings3.keys_dir,
        keys={"message/message_0.db": {"enc_key": bogus, "salt": s1.hex()}},
        wxid="wxid_acct1_0001",
    )
    sync_res = sync_all_accounts(settings3, VaultStore(settings3.db_path), force_decrypt=True)
    assert not stale.exists()
    assert sync_res.get("error")


def test_p1_account_guard_fts_export_urls_backup_loop_and_keymate_stream(tmp_path: Path, monkeypatch) -> None:
    # adopt_or_ensure_account with zero overlap must NOT adopt default account
    store = VaultStore(tmp_path / "vault.db")
    with store.write_conn() as conn:
        a_def = store.ensure_account(conn, "default", wxid="", alias="Default")
        store.upsert_conversation(conn, a_def, "wxid_old_friend", "OldFriend")
        a_new = store.adopt_or_ensure_account(conn, "wxid_brandnew", ["wxid_unrelated"])
        assert a_new != a_def

        # 3+ char FTS5 search hits file & transfer messages
        cid = store.upsert_conversation(conn, a_new, "wxid_boss", "Boss")
        conn.execute(
            "INSERT INTO messages(msg_uid, conv_id, account_id, seq, ts, sender, is_self, type, content) "
            "VALUES ('f1', ?, ?, 1, 1700000001, 'Boss', 0, 'file', '季度报告终稿.pdf')",
            (cid, a_new),
        )
        conn.execute(
            "INSERT INTO messages(msg_uid, conv_id, account_id, seq, ts, sender, is_self, type, content) "
            "VALUES ('t1', ?, ?, 2, 1700000002, 'Boss', 0, 'transfer', '转账金额五千元')",
            (cid, a_new),
        )
        hits_f = conn.execute(
            "SELECT rowid FROM messages_fts WHERE messages_fts MATCH ?", ('"季度报"',)
        ).fetchall()
        hits_t = conn.execute(
            "SELECT rowid FROM messages_fts WHERE messages_fts MATCH ?", ('"五千元"',)
        ).fetchall()
        assert len(hits_f) == 1 and len(hits_t) == 1

        # ZIP deduplicates identical titles cleanly
        c_dup1 = store.upsert_conversation(conn, a_new, "u_a", "a")
        c_dup2 = store.upsert_conversation(conn, a_new, "u_b", "a")
        c_dup3 = store.upsert_conversation(conn, a_new, "u_c", "a_2")
        for idx, c in enumerate((c_dup1, c_dup2, c_dup3), start=1):
            conn.execute(
                "INSERT INTO messages(msg_uid, conv_id, account_id, seq, ts, sender, is_self, type, content) "
                "VALUES (?, ?, ?, 1, 1700000005, 'S', 0, 'text', 'hi')",
                (f"dup_{idx}", c, a_new),
            )

    assert _csv_cell("=CMD()").startswith("'")
    zip_path = build_offline_zip(iter_conversations(store, account_id=a_new), tmp_path / "media")
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            assert zf.testzip() is None
            chat_htmls = [n for n in zf.namelist() if n.startswith("chats/") and n.endswith(".html")]
            assert len(chat_htmls) == len(set(chat_htmls)) == 4
    finally:
        zip_path.unlink(missing_ok=True)

    # URL sanitization & invalid port & DNS rebinding check
    assert safe_media_url("/\\evil.com/x") == ""
    assert safe_media_url("/media/ok\n.jpg") == ""
    assert validate_public_http_url("http://example.com:99999/x") == ""

    def _fake_getaddrinfo(host, port, *a, **kw):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    with monkeypatch.context() as mp:
        mp.setattr(socket, "getaddrinfo", _fake_getaddrinfo)
        clean_url, pinned_ip = resolve_public_http_url("https://example.com/a.png")
    assert clean_url == "https://example.com/a.png" and pinned_ip == "93.184.216.34"

    # _daily_backup_loop starts even when autosync_enabled=False
    async def _check_engine() -> None:
        settings = Settings.from_env(tmp_path / "eng_data")
        settings.autosync_enabled = False
        settings.backup_hour = 3
        settings.ensure_dirs()
        eng = VaultEngine(settings, VaultStore(settings.db_path))
        await eng.start()
        assert len(eng._tasks) == 1
        await eng.stop()

    asyncio.run(_check_engine())

    # keymate streaming multipart upload works end-to-end
    received: dict[str, bytes] = {}

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            ln = int(self.headers.get("Content-Length") or "0")
            received["body"] = self.rfile.read(ln)
            received["cookie"] = (self.headers.get("Cookie") or "").encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"ok":true,"size":10}')

        def log_message(self, *args):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        src_file = tmp_path / "sample.db"
        payload = b"0123456789" * 1024
        src_file.write_bytes(payload)
        cj = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
        res = _upload_multipart_file(
            opener,
            f"http://127.0.0.1:{port}/api/sync/upload-file",
            fields={"wxid": "wxid_test", "rel_path": "db_storage/message/m.db"},
            file_path=src_file,
            cj=cj,
        )
        assert res["ok"] is True
        assert payload in received["body"]
        assert b"db_storage/message/m.db" in received["body"]
    finally:
        srv.shutdown()
        srv.server_close()
