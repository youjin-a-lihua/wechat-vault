"""Regression tests for Codex/GPT independent review findings (all 3 reports)."""

from __future__ import annotations

import asyncio
import json
import shutil
import socket
import sqlite3
import threading
import time
import zipfile
from pathlib import Path

import pytest
import uvicorn
from fastapi.testclient import TestClient
from playwright.sync_api import sync_playwright

from wechat_vault.api.app import create_app
from wechat_vault.config import Settings
from wechat_vault.crypto.sqlcipher import (
    derive_aes_key,
    encrypt_test_db_sqlcipher4,
    save_key_material,
)
from wechat_vault.db.store import VaultStore
from wechat_vault.export.exporter import build_offline_zip, iter_conversations
from wechat_vault.pipeline.engine import VaultEngine
from wechat_vault.pipeline.importer import scan_inbox
from wechat_vault.pipeline.media import sync_all_media
from wechat_vault.pipeline.raw_archive import backup_cold, ingest_raw
from wechat_vault.pipeline.sync import sync_all_accounts


def test_importer_cross_account_same_filename_and_id(tmp_path: Path) -> None:
    inbox = tmp_path / "inbox"
    for acct, text in (("acct_a", "来自账号A"), ("acct_b", "来自账号B")):
        d = inbox / acct
        d.mkdir(parents=True)
        (d / "same.json").write_text(
            json.dumps(
                [
                    {
                        "msg_id": "1",
                        "ts": "2026-01-01 10:00:00",
                        "sender": "Alice",
                        "is_self": False,
                        "type": "text",
                        "content": text,
                    }
                ],
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )

    store = VaultStore(tmp_path / "vault.db")
    res1 = scan_inbox(inbox, store)
    assert res1["imported_files"] == 2
    assert res1["added"] == 2

    with store.read_conn() as conn:
        rows = conn.execute(
            "SELECT a.key, m.content FROM messages m JOIN accounts a ON a.id=m.account_id ORDER BY a.key"
        ).fetchall()
        assert [(r[0], r[1]) for r in rows] == [("acct_a", "来自账号A"), ("acct_b", "来自账号B")]

    res2 = scan_inbox(inbox, store)
    assert res2["added"] == 0
    assert res2["skipped_files"] == 2


def test_cold_backup_partial_and_unconfigured_job_status(tmp_path: Path, monkeypatch) -> None:
    data_dir = tmp_path / "data"
    settings = Settings.from_env(data_dir)
    settings.ensure_dirs()
    (data_dir / "media").mkdir(parents=True, exist_ok=True)
    (data_dir / "media" / "x.jpg").write_bytes(b"IMGDATA")
    store = VaultStore(settings.db_path)

    # Unconfigured cold_dir -> job status skipped (not done)
    settings.cold_dir = None
    async def _run_unconf() -> str:
        eng = VaultEngine(settings, store)
        jid = await eng.submit_job("backup", eng.run_backup_blocking)
        await eng.wait_job(jid)
        with store.read_conn() as conn:
            return conn.execute("SELECT status FROM jobs WHERE id=?", (jid,)).fetchone()[0]
    assert asyncio.run(_run_unconf()) == "skipped"

    # Configured cold_dir with copy failure -> partial status
    settings.cold_dir = tmp_path / "cold"
    orig_copy2 = shutil.copy2
    def _fail_copy(src, dst, *a, **kw):
        if Path(src).name == "x.jpg":
            raise OSError("disk full")
        return orig_copy2(src, dst, *a, **kw)

    monkeypatch.setattr(shutil, "copy2", _fail_copy)
    res = backup_cold(store, settings)
    assert res["errors"] == 1 and res["partial"] is True

    async def _run_partial() -> str:
        eng = VaultEngine(settings, store)
        jid = await eng.submit_job("backup", eng.run_backup_blocking)
        await eng.wait_job(jid)
        with store.read_conn() as conn:
            return conn.execute("SELECT status FROM jobs WHERE id=?", (jid,)).fetchone()[0]
    assert asyncio.run(_run_partial()) == "partial"


def test_ingest_raw_partial_failure_and_reconcile(tmp_path: Path, monkeypatch) -> None:
    src = tmp_path / "raw_in"
    dst = tmp_path / "raw_out"
    src.mkdir()
    (src / "a.db").write_bytes(b"SQLITE_A_CONTENT")
    (src / "b.db").write_bytes(b"SQLITE_B_CONTENT")
    store = VaultStore(tmp_path / "vault.db")

    orig_move = shutil.move
    def _fail_b(s, d, *a, **kw):
        if Path(s).name == "b.db":
            raise OSError("injected move error")
        return orig_move(s, d, *a, **kw)

    monkeypatch.setattr(shutil, "move", _fail_b)
    r1 = ingest_raw(src, dst, store)
    assert r1["moved"] == 1 and len(r1.get("errors") or []) == 1

    with store.read_conn() as conn:
        names = [r[0] for r in conn.execute("SELECT orig_name FROM raw_archives").fetchall()]
        assert names == ["a.db"]

    # Drop an unindexed orphan file directly into dst and delete archive-index.json
    gen_dir = dst / r1["generation"]
    (gen_dir / "orphan.db").write_bytes(b"ORPHAN_BYTES")
    (dst / "archive-index.json").unlink()

    monkeypatch.setattr(shutil, "move", orig_move)
    r2 = ingest_raw(src, dst, store)
    assert r2["moved"] == 1 and r2["reconciled"] == 1

    idx = json.loads((dst / "archive-index.json").read_text(encoding="utf-8"))
    assert {f["orig_name"] for f in idx["files"]} == {"a.db", "b.db", "orphan.db"}


def test_fts_trigger_auto_upgrade_from_old_5_type_db(tmp_path: Path) -> None:
    db_path = tmp_path / "old_v2.db"
    # Bootstrap with current store, then downgrade triggers to legacy 5-type & clear fts_revision
    s1 = VaultStore(db_path)
    with s1.write_conn() as conn:
        aid = s1.ensure_account(conn, "default")
        cid = s1.upsert_conversation(conn, aid, "wxid_f", "Friend")
        conn.execute("DROP TRIGGER IF EXISTS messages_ai")
        conn.execute("DROP TRIGGER IF EXISTS messages_ad")
        conn.execute("DROP TRIGGER IF EXISTS messages_au")
        conn.execute(
            """CREATE TRIGGER messages_ai AFTER INSERT ON messages
               WHEN new.type IN ('text','quote','link','miniprogram','other') AND COALESCE(new.content,'')<>''
               BEGIN
                 INSERT INTO messages_fts(rowid, content, sender) VALUES (new.id, new.content, new.sender);
               END"""
        )
        conn.execute("DELETE FROM meta WHERE k='fts_revision'")
        conn.execute(
            "INSERT INTO messages(msg_uid, conv_id, account_id, seq, ts, sender, is_self, type, content) "
            "VALUES ('old_file', ?, ?, 1, 1700000001, 'Friend', 0, 'file', '年度审计报告.pdf')",
            (cid, aid),
        )
    # Confirm old trigger missed it
    with s1.read_conn() as conn:
        assert conn.execute("SELECT rowid FROM messages_fts WHERE messages_fts MATCH ?", ('"审计报"',)).fetchall() == []

    # Re-open with VaultStore -> auto-upgrades triggers & rebuilds FTS5
    s2 = VaultStore(db_path)
    with s2.read_conn() as conn:
        hits = conn.execute("SELECT rowid FROM messages_fts WHERE messages_fts MATCH ?", ('"审计报"',)).fetchall()
        assert len(hits) == 1
        rev = conn.execute("SELECT v FROM meta WHERE k='fts_revision'").fetchone()[0]
        assert rev == "2"

    # Insert new file message after upgrade -> immediately searchable
    with s2.write_conn() as conn:
        conn.execute(
            "INSERT INTO messages(msg_uid, conv_id, account_id, seq, ts, sender, is_self, type, content) "
            "VALUES ('new_transfer', ?, ?, 2, 1700000002, 'Friend', 0, 'transfer', '项目定金八万元')",
            (cid, aid),
        )
        hits2 = conn.execute("SELECT rowid FROM messages_fts WHERE messages_fts MATCH ?", ('"八万元"',)).fetchall()
        assert len(hits2) == 1


def test_engine_inserted_triggers_media_and_isolation_and_interrupted_jobs(tmp_path: Path, monkeypatch) -> None:
    data_dir = tmp_path / "data"
    settings = Settings.from_env(data_dir)
    settings.autosync_enabled = False
    settings.ensure_dirs()
    store = VaultStore(settings.db_path)
    # Pretend media synced 1 second ago
    store.set_sync_state("last_media_sync_ts", str(int(time.time())))

    # Insert a stale running job before engine.start()
    with store.write_conn() as conn:
        conn.execute(
            "INSERT INTO jobs(id, kind, status, phase, progress, message, started_at) "
            "VALUES ('stale1', 'sync', 'running', 'sync', 30, 'busy', 1700000000)"
        )

    called = {"media": 0}
    monkeypatch.setattr(
        "wechat_vault.pipeline.engine.sync_all_accounts",
        lambda *a, **kw: {"accounts": [], "inserted": 2},
    )
    def _fake_media(*a, **kw):
        called["media"] += 1
        return {"accounts": []}
    monkeypatch.setattr("wechat_vault.pipeline.engine.sync_all_media", _fake_media)

    eng = VaultEngine(settings, store)
    res = eng.run_full_sync_blocking()
    assert called["media"] == 1
    assert res["media"] == {"accounts": []}

    async def _check_start() -> None:
        await eng.start()
        with store.read_conn() as conn:
            row = conn.execute("SELECT status, phase FROM jobs WHERE id='stale1'").fetchone()
            assert row["status"] == "failed" and row["phase"] == "interrupted"
        await eng.stop()
    asyncio.run(_check_start())

    # sync_all_media per-account error isolation
    wx = tmp_path / "wx"
    for name in ("wxid_bad_0001", "wxid_good_0002"):
        (wx / name / "db_storage").mkdir(parents=True)
        (settings.plain_dbs_dir / name.split("_000")[0]).mkdir(parents=True, exist_ok=True)
    settings.wechat_files_dir = wx

    def _boom_scan(plain_dir: Path):
        if "wxid_bad" in str(plain_dir):
            raise RuntimeError("corrupt media db")
        return {"img_sizes": {}, "img_orig_sizes": {}, "img_thumbs": {}, "vid_thumbs": {}, "emoji_meta": {}}

    monkeypatch.setattr("wechat_vault.pipeline.media.scan_plain_media_meta", _boom_scan)
    mres = sync_all_media(settings, store)
    assert "error" in mres and "wxid_bad" in mres["error"]
    assert len(mres["accounts"]) == 2
    assert "error" in mres["accounts"][0]
    assert "error" not in mres["accounts"][1]


def test_offline_zip_strips_external_urls_and_marks_missing(tmp_path: Path) -> None:
    store = VaultStore(tmp_path / "vault.db")
    media_dir = tmp_path / "media"
    (media_dir / "ok").mkdir(parents=True)
    (media_dir / "ok" / "a.jpg").write_bytes(b"\xff\xd8\xff\xe0OK")

    with store.write_conn() as conn:
        aid = store.ensure_account(conn, "acct1")
        cid = store.upsert_conversation(conn, aid, "wxid_f", "Friend")
        conn.executemany(
            "INSERT INTO messages(msg_uid, conv_id, account_id, seq, ts, sender, is_self, type, content, media_path) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            [
                ("u1", cid, aid, 1, 1700000001, "F", 0, "image", "[图片]", "/media/ok/a.jpg"),
                ("u2", cid, aid, 2, 1700000002, "F", 0, "image", "[图片]", "/media/missing/b.jpg"),
                ("u3", cid, aid, 3, 1700000003, "F", 0, "image", "[图片]", "https://example.invalid/remote.jpg"),
            ],
        )

    zp = build_offline_zip(iter_conversations(store, account_id=aid), media_dir)
    try:
        with zipfile.ZipFile(zp, "r") as zf:
            idx_html = zf.read("index.html").decode("utf-8")
            assert "缺失媒体 2 处" in idx_html
            chat_name = next(n for n in zf.namelist() if n.startswith("chats/"))
            chat_html = zf.read(chat_name).decode("utf-8")
            assert "../media/ok/a.jpg" in chat_html
            assert "example.invalid" not in chat_html
            assert "外部媒体未离线打包" in chat_html
            assert "本地媒体缺失" in chat_html
    finally:
        zp.unlink(missing_ok=True)


def test_auth_can_skip_flag_and_missing_required_db_key(tmp_path: Path) -> None:
    settings = Settings.from_env(tmp_path / "data")
    settings.autosync_enabled = False
    settings.allow_skip_setup = False
    settings.ensure_dirs()
    app = create_app(settings, store=VaultStore(settings.db_path))

    with TestClient(app, client=("127.0.0.1", 50000)) as local:
        assert local.get("/api/auth").json()["can_skip"] is True
    with TestClient(app, client=("192.168.1.25", 50000)) as lan:
        assert lan.get("/api/auth").json()["can_skip"] is False

    # 4 DBs, only contact.db has a key -> missing_required includes message/message_0.db & top-level error
    plain = tmp_path / "plain.db"
    con = sqlite3.connect(str(plain))
    con.execute("PRAGMA page_size=4096")
    con.execute("PRAGMA journal_mode=DELETE")
    con.execute("CREATE TABLE t(id INTEGER PRIMARY KEY)")
    con.commit()
    con.close()

    wx_dir = tmp_path / "xwechat_files"
    db_dir = wx_dir / "wxid_ktest_0001" / "db_storage"
    pp = "aa" * 32
    s_c = encrypt_test_db_sqlcipher4(plain, db_dir / "contact" / "contact.db", pp, salt=b"\x01" * 16)
    encrypt_test_db_sqlcipher4(plain, db_dir / "session" / "session.db", pp, salt=b"\x02" * 16)
    encrypt_test_db_sqlcipher4(plain, db_dir / "message" / "message_0.db", pp, salt=b"\x03" * 16)
    encrypt_test_db_sqlcipher4(plain, db_dir / "favorite" / "favorite.db", pp, salt=b"\x04" * 16)

    s2 = Settings.from_env(tmp_path / "data2")
    s2.wechat_files_dir = wx_dir
    s2.ensure_dirs()
    save_key_material(
        s2.keys_dir,
        keys={"contact/contact.db": {"enc_key": derive_aes_key(pp, s_c).hex(), "salt": s_c.hex()}},
        wxid="wxid_ktest_0001",
    )
    res = sync_all_accounts(s2, VaultStore(s2.db_path))
    dec = res["accounts"][0]["decrypt"]
    assert dec["discovered"] == 4
    assert dec["missing_keys"] == 3
    assert "message/message_0.db" in dec["missing_required"]
    assert res.get("error") and "missing key" in res["error"]


def test_playwright_chat_pagination_race_guard(tmp_path: Path) -> None:
    settings = Settings.from_env(tmp_path / "race_data")
    settings.autosync_enabled = False
    settings.ensure_dirs()
    store = VaultStore(settings.db_path)
    with store.write_conn() as conn:
        aid = store.ensure_account(conn, "wxid_r", wxid="wxid_r", alias="Race")
        cid = store.upsert_conversation(conn, aid, "wxid_f", "Friend")
        batch = []
        for i in range(160):
            batch.append(
                (f"t-{i}", cid, aid, i, 1700000000 + i * 10, "Friend", "wxid_f", 0, "text", f"TEXT_ROW_{i}", "", "", "r", 1)
            )
        batch.append(
            ("img-1", cid, aid, 200, 1700010000, "Friend", "wxid_f", 0, "image", "[图片]", "", "", "r", 1)
        )
        conn.executemany(
            "INSERT INTO messages(msg_uid, conv_id, account_id, seq, ts, sender, sender_username, "
            "is_self, type, content, media_path, media_full_path, source, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            batch,
        )
        store.recompute_conversation_stats(conn, cid)

    app = create_app(settings, store=store)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    url = f"http://127.0.0.1:{port}"
    for _ in range(50):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                break
        except OSError:
            time.sleep(0.1)

    try:
        with sync_playwright() as p:
            browser = None
            for ch in (None, "msedge", "chrome"):
                try:
                    browser = p.chromium.launch(headless=True, **({"channel": ch} if ch else {}))
                    break
                except Exception:
                    continue
            if browser is None:
                pytest.skip("Chromium unavailable")
            page = browser.new_page()
            page.goto(url, wait_until="networkidle")
            page.fill("#pw1", "vaultpass2026")
            page.fill("#pw2", "vaultpass2026")
            page.click("#setupBtn")
            page.wait_for_selector(".conv-item", timeout=10000)
            page.locator(".conv-item").first.click()
            page.wait_for_selector(".msg", timeout=5000)

            # Intercept loadOlder request and delay it while switching type filter to image
            gate = threading.Event()
            seen_older = threading.Event()

            def _handle(route):
                if "offset=" in route.request.url and "offset=0" not in route.request.url and "type=image" not in route.request.url:
                    seen_older.set()
                    gate.wait(timeout=3.0)
                route.continue_()

            page.route("**/api/messages?*", _handle)
            page.click("#btnLoadOlder")
            assert seen_older.wait(timeout=3.0)
            page.click('#chatTypeBar .type-chip[data-type="image"]')
            page.wait_for_function(
                "() => document.querySelectorAll('#msgList .msg').length === 1",
                timeout=5000,
            )
            gate.set()
            page.wait_for_timeout(300)
            # Stale text rows must NOT have been prepended into the image-filtered view
            assert "TEXT_ROW_" not in page.locator("#msgList").inner_text()
            browser.close()
    finally:
        srv.should_exit = True
        t.join(timeout=3)
