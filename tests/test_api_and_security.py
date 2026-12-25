"""API & Security tests: Auth, CIDR, CSRF Origin, XSS escape, nosniff, inline HTML, streaming CSV, ZIP, Key Upload."""

from __future__ import annotations

import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from wechat_vault.api.app import create_app
from wechat_vault.config import Settings
from wechat_vault.db.store import VaultStore


def _make_app_with_data(tmp_path: Path, *, trust_proxy: bool = False):
    data_dir = tmp_path / "data"
    settings = Settings.from_env(data_dir)
    settings.autosync_enabled = False
    settings.trust_proxy = trust_proxy
    settings.ensure_dirs()

    # Create sample media image & file
    img_path = settings.media_dir / "ab" / "sample.jpg"
    img_path.parent.mkdir(parents=True, exist_ok=True)
    img_path.write_bytes(b"\xff\xd8\xff\xe0SAMPLEJPEG\xff\xd9")

    file_path = settings.media_dir / "file" / "deadbeef.txt"
    file_path.parent.mkdir(parents=True, exist_ok=True)
    file_path.write_text("<script>alert(1)</script>", encoding="utf-8")

    store = VaultStore(settings.db_path)
    with store.write_conn() as conn:
        aid = store.ensure_account(conn, "<script>alert(1)</script>", alias="acct<xss>")
        cid1 = store.upsert_conversation(conn, aid, "wxid_1", "好友A")
        cid2 = store.upsert_conversation(conn, aid, "wxid_2", "好友B")
        conn.execute(
            "INSERT INTO messages(msg_uid, conv_id, account_id, seq, ts, sender, is_self, type, content, media_path) "
            "VALUES ('m1', ?, ?, 1, 1700000100, '好友A', 0, 'image', '[图片]', '/media/ab/sample.jpg')",
            (cid1, aid),
        )
        conn.execute(
            "INSERT INTO messages(msg_uid, conv_id, account_id, seq, ts, sender, is_self, type, content, media_path) "
            "VALUES ('m2', ?, ?, 2, 1700000200, '我', 1, 'file', '[文件] test.txt', '/media/file/deadbeef.txt')",
            (cid1, aid),
        )
        conn.execute(
            "INSERT INTO messages(msg_uid, conv_id, account_id, seq, ts, sender, is_self, type, content) "
            "VALUES ('m3', ?, ?, 1, 1700000300, '好友B', 0, 'text', '快递到了')",
            (cid2, aid),
        )
        store.recompute_conversation_stats(conn, cid1)
        store.recompute_conversation_stats(conn, cid2)

    app = create_app(settings, store=store)
    return app, settings, store, aid, cid1


def test_auth_csrf_xss_media_and_exports(tmp_path: Path) -> None:
    app, settings, store, aid, cid1 = _make_app_with_data(tmp_path)

    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        # 1. /healthz works unauthenticated
        hz = client.get("/healthz")
        assert hz.status_code == 200
        assert hz.json()["db"] == "ok"

        # 2. Uninitialized blocks /api/status with 401
        assert client.get("/api/status").status_code == 401

        # 3. Strict CSRF Origin check rejects prefix-spoofed Origin http://testserver.evil.com
        bad_origin = client.post(
            "/api/setup",
            json={"password": "strongpassword123"},
            headers={"Host": "testserver", "Origin": "http://testserver.evil.com"},
        )
        assert bad_origin.status_code == 403

        # 4. Valid setup sets session cookie
        r_setup = client.post(
            "/api/setup",
            json={"password": "strongpassword123"},
            headers={"Host": "testserver", "Origin": "http://testserver"},
        )
        assert r_setup.status_code == 200

        # 5. X-Forwarded-Proto ignored when trust_proxy=False
        r_login = client.post(
            "/api/login",
            json={"password": "strongpassword123"},
            headers={"X-Forwarded-Proto": "https"},
        )
        assert r_login.status_code == 200
        assert "Secure" not in (r_login.headers.get("set-cookie") or "")

        # 6. Media hardening: nosniff + attachment for /media/file/* + path traversal blocked
        m_file = client.get("/media/file/deadbeef.txt")
        assert m_file.status_code == 200
        assert m_file.headers.get("x-content-type-options") == "nosniff"
        assert "attachment" in (m_file.headers.get("content-disposition") or "")
        assert client.get("/media/../auth.json").status_code in (403, 404)

        # 7. Reflected XSS escaped in /api/export/all & single <script> in multi-conv HTML
        exp_all = client.get(f"/api/export/all?account_id={aid}&fmt=html")
        assert exp_all.status_code == 200
        assert "<title>微信聊天记录 · acct&lt;xss&gt;</title>" in exp_all.text
        assert exp_all.text.count("<script>") == 1

        # 8. HTML inline_media=1 actually embeds base64 JPEG (no /media/media/ bug!)
        exp_inline = client.get(f"/api/export/conv?conv_id={cid1}&fmt=html&inline_media=1")
        assert exp_inline.status_code == 200
        assert "data:image/jpeg;base64," in exp_inline.text

        # 9. Streaming CSV has BOM & content
        exp_csv = client.get("/api/export/all?fmt=csv")
        assert exp_csv.status_code == 200
        assert exp_csv.content.startswith(b"\xef\xbb\xbf")
        assert "快递到了" in exp_csv.content.decode("utf-8-sig")

        # 10. Offline ZIP export contains index.html, chats/*.html, and media/ab/sample.jpg
        exp_zip = client.get("/api/export/zip")
        assert exp_zip.status_code == 200
        zpath = tmp_path / "dl.zip"
        zpath.write_bytes(exp_zip.content)
        with zipfile.ZipFile(zpath, "r") as zf:
            names = set(zf.namelist())
            assert "index.html" in names
            assert "media/ab/sample.jpg" in names
            assert any(n.startswith("chats/") and n.endswith(".html") for n in names)

        # 11. Web Key Upload saves passphrase.json cleanly
        pp = "aabbccdd" * 8
        up = client.post("/api/keys/upload", json={"passphrase": pp})
        assert up.status_code == 200
        assert (settings.keys_dir / "passphrase.json").is_file()

        # 12. Global logout kicks session
        client.post("/api/logout", json={"all": True})
        assert client.get("/api/status").status_code == 401


def test_avatar_dual_lookup_gallery_and_filters(tmp_path: Path) -> None:
    import json
    from fastapi.testclient import TestClient
    from wechat_vault.api.app import create_app
    from wechat_vault.config import Settings
    from wechat_vault.db.store import VaultStore

    data_dir = tmp_path / "data_api"
    settings = Settings.from_env(data_dir)
    settings.autosync_enabled = False
    settings.ensure_dirs()

    (settings.media_dir / "avatars").mkdir(parents=True, exist_ok=True)
    (settings.media_dir / "avatars" / "av1.jpg").write_bytes(b"\xff\xd8\xff\xe0AVATAR")
    (settings.media_dir / "avatar_index.json").write_text(
        json.dumps({"wxid_friend": "av1.jpg"}), encoding="utf-8"
    )

    store = VaultStore(settings.db_path)
    with store.write_conn() as conn:
        aid = store.ensure_account(conn, "wxid_me", wxid="wxid_me", alias="Me")
        c_dm = store.upsert_conversation(conn, aid, "wxid_friend", "老友", is_group=False)
        c_grp = store.upsert_conversation(conn, aid, "888@chatroom", "周末群", is_group=True)
        conn.executemany(
            "INSERT INTO messages(msg_uid, conv_id, account_id, seq, ts, sender, sender_username, "
            "is_self, type, content, media_path, media_full_path, extra_json, source, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [
                ("u1", c_dm, aid, 1, 1700000001, "老友", "wxid_friend", 0, "image", "[图片]", "/media/ab/t.jpg", "/media/orig/full.jpg", "", "db", 1),
                ("u2", c_dm, aid, 2, 1700000002, "Me", "wxid_me", 1, "file", "合同.pdf", "", "", '{"filename":"合同.pdf","size":4096,"ext":"pdf"}', "db", 1),
                ("u3", c_grp, aid, 1, 1700000003, "群友", "wxid_g1", 0, "text", "大家好", "", "", "", "db", 1),
            ],
        )
        store.recompute_conversation_stats(conn, c_dm)
        store.recompute_conversation_stats(conn, c_grp)

    app = create_app(settings, store=store)
    with TestClient(app, base_url="http://testserver", client=("127.0.0.1", 50000)) as client:
        client.post("/api/setup", json={"password": "strongpassword123"})

        # Avatar fallback by username even when display name differs
        av = client.get("/api/avatar?username=wxid_friend&name=%E8%80%81%E5%8F%8B")
        assert av.status_code == 200
        assert b"AVATAR" in av.content

        # Group / DM filter
        g_only = client.get("/api/conversations?group_filter=group").json()["items"]
        d_only = client.get("/api/conversations?group_filter=dm").json()["items"]
        assert [c["username"] for c in g_only] == ["888@chatroom"]
        assert [c["username"] for c in d_only] == ["wxid_friend"]

        # Message type filter
        imgs = client.get(f"/api/messages?conv_id={c_dm}&type=image").json()["items"]
        assert len(imgs) == 1 and imgs[0]["media_full_path"] == "/media/orig/full.jpg"

        # Media gallery (images & files)
        gal_img = client.get("/api/media/gallery?kind=image").json()["items"]
        gal_file = client.get("/api/media/gallery?kind=file").json()["items"]
        assert len(gal_img) == 1 and gal_img[0]["media_full_path"] == "/media/orig/full.jpg"
        assert len(gal_file) == 1 and gal_file[0]["extra"]["filename"] == "合同.pdf"


def test_security_fixes_xff_cidr_throttle_csv_and_upload_confinement(tmp_path: Path) -> None:
    import json
    from wechat_vault.api.app import client_ip
    from wechat_vault.api.auth import ip_in_any
    from wechat_vault.export.exporter import _csv_cell, safe_filename

    assert ip_in_any("192.168.1.10", ["not-a-cidr"]) is False
    assert ip_in_any("192.168.1.10", ["192.168.0.0/16"]) is True

    class _DummyClient:
        host = "172.17.0.2"

    class _DummyReq:
        client = _DummyClient()
        headers = {"x-forwarded-for": "198.51.100.99, 10.0.0.5"}

    settings_px = Settings.from_env(tmp_path / "data_px")
    settings_px.trust_proxy = True
    assert client_ip(_DummyReq(), settings_px) == "10.0.0.5"

    assert _csv_cell("=CMD()").startswith("'")
    assert _csv_cell("\t1+1").startswith("'")
    sf = safe_filename("ab\x00-\x1fcd")
    assert "\x00" not in sf and "\x1f" not in sf

    settings = Settings.from_env(tmp_path / "data")
    settings.trust_proxy = False
    settings.ensure_dirs()
    store = VaultStore(settings.db_path)
    app = create_app(settings, store=store)

    with TestClient(app, base_url="http://testserver", client=("127.0.0.1", 50000)) as client:
        client.post("/api/setup", json={"password": "strongpassword123"})

        # migrate-v1 confined to data_dir
        outside = tmp_path / "outside_v1.db"
        outside.write_bytes(b"SQLite format 3\x00")
        r_mig = client.post("/api/jobs/migrate-v1", json={"v1_db": str(outside)})
        assert r_mig.status_code == 403

        # sync/upload-file requires subdir/file & rejects null bytes
        r_single = client.post(
            "/api/sync/upload-file",
            data={"wxid": "wxid_x", "rel_path": "evil.db"},
            files={"file": ("evil.db", b"abc")},
        )
        assert r_single.status_code == 400
        r_null = client.post(
            "/api/sync/upload-file",
            data={"wxid": "wxid_x", "rel_path": "db_storage/a\x00b.db"},
            files={"file": ("ab.db", b"abc")},
        )
        assert r_null.status_code == 400

        # Keys upload preserves BOTH passphrase & keys and merges
        pp = "aa" * 32
        k1 = {"message/m0.db": {"enc_key": "bb" * 32, "salt": "11" * 16}}
        r_k1 = client.post("/api/keys/upload", json={"passphrase": pp, "keys": k1})
        assert r_k1.status_code == 200
        k2 = {"contact/c.db": {"enc_key": "cc" * 32, "salt": "22" * 16}}
        r_k2 = client.post("/api/keys/upload", json={"keys": k2})
        assert r_k2.status_code == 200
        saved_all = json.loads((settings.keys_dir / "all_keys.json").read_text("utf-8"))
        assert "message/m0.db" in saved_all["keys"] and "contact/c.db" in saved_all["keys"]
        assert (settings.keys_dir / "passphrase.json").is_file()

        # logout clears wv_session (Max-Age=0, does not re-issue) and LoginThrottle locks after 6 failures
        r_out = client.post("/api/logout", json={"all": False})
        assert r_out.status_code == 200
        assert 'wv_session=""' in (r_out.headers.get("set-cookie") or "")
        assert "Max-Age=0" in (r_out.headers.get("set-cookie") or "")
        for i in range(6):
            r_bad = client.post("/api/login", json={"password": "wrong-password"})
            if r_bad.status_code == 429:
                break
        assert client.post("/api/login", json={"password": "wrong-password"}).status_code == 429
