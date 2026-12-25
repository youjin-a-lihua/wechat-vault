"""Pipeline tests: incremental WAL-aware sync, video local_type=43, multi-shard voice, duplicate names, SSRF, raw archive."""

from __future__ import annotations

import hashlib
import sqlite3
import struct
import sys
import time
import types
from pathlib import Path

from Crypto.Cipher import AES

from wechat_vault.config import Settings
from wechat_vault.crypto.dat_v2 import FIXED_BLOCK, V2_MAGIC, aes_key_of, xor_table
from wechat_vault.crypto.sqlcipher import encrypt_test_db_sqlcipher4, save_key_material
from wechat_vault.db import queries as Q
from wechat_vault.db.store import VaultStore
from wechat_vault.pipeline.media import (
    scan_plain_media_meta,
    sync_all_media,
    validate_public_http_url,
)
from wechat_vault.pipeline.raw_archive import ingest_raw
from wechat_vault.pipeline.sync import (
    compute_db_fingerprint,
    parse_wechat_message,
    sync_all_accounts,
)

try:
    import zstandard as zstd
except ImportError:
    zstd = None


def _zcmp(s: str) -> bytes:
    assert zstd is not None
    return zstd.ZstdCompressor().compress(s.encode("utf-8"))


def _create_wechat_account_fixture(root: Path, wxid: str, passphrase: str) -> Path:
    acct_dir = root / f"{wxid}_abcd"
    db_storage = acct_dir / "db_storage"
    (db_storage / "contact").mkdir(parents=True)
    (db_storage / "session").mkdir(parents=True)
    (db_storage / "message").mkdir(parents=True)

    # 1. contact.db with TWO contacts sharing the EXACT SAME display name "张伟"
    c_plain = root / f"{wxid}_contact.db"
    cc = sqlite3.connect(str(c_plain))
    cc.execute("CREATE TABLE contact(username TEXT, remark TEXT, nick_name TEXT, alias TEXT)")
    cc.execute("INSERT INTO contact VALUES ('wxid_zw1', '张伟', 'ZW1', '')")
    cc.execute("INSERT INTO contact VALUES ('wxid_zw2', '张伟', 'ZW2', '')")
    cc.execute("INSERT INTO contact VALUES (?, '我自己', 'Me', '')", (wxid,))
    cc.commit()
    cc.close()
    encrypt_test_db_sqlcipher4(c_plain, db_storage / "contact" / "contact.db", passphrase)

    # 2. session.db
    s_plain = root / f"{wxid}_session.db"
    sc = sqlite3.connect(str(s_plain))
    sc.execute("CREATE TABLE SessionTable(username TEXT)")
    sc.execute("INSERT INTO SessionTable VALUES ('wxid_zw1')")
    sc.execute("INSERT INTO SessionTable VALUES ('wxid_zw2')")
    sc.commit()
    sc.close()
    encrypt_test_db_sqlcipher4(s_plain, db_storage / "session" / "session.db", passphrase)

    # 3. message_0.db with text, image, and video (local_type=43!) for both zw1 & zw2
    m_plain = root / f"{wxid}_msg0.db"
    mc = sqlite3.connect(str(m_plain))
    mc.execute("CREATE TABLE Name2Id(user_name TEXT)")
    mc.execute("INSERT INTO Name2Id(rowid, user_name) VALUES (1, ?)", (wxid,))
    mc.execute("INSERT INTO Name2Id(rowid, user_name) VALUES (2, 'wxid_zw1')")
    mc.execute("INSERT INTO Name2Id(rowid, user_name) VALUES (3, 'wxid_zw2')")

    ts_vid = 1760000100
    ts_img = 1760000200
    ts_voi = 1760000300

    for uname in ("wxid_zw1", "wxid_zw2"):
        h = hashlib.md5(uname.encode("utf-8")).hexdigest()
        tbl = f"Msg_{h}"
        mc.execute(
            f'CREATE TABLE "{tbl}" (local_id INTEGER PRIMARY KEY, local_type INTEGER, '
            "create_time INTEGER, real_sender_id INTEGER, message_content BLOB)"
        )
        sender_rid = 2 if uname == "wxid_zw1" else 3
        mc.execute(
            f'INSERT INTO "{tbl}" VALUES (1, 1, ?, ?, ?)',
            (1760000000, sender_rid, _zcmp(f"你好来自 {uname}")),
        )
        if uname == "wxid_zw1":
            # Video (local_type=43) with exact cdnthumblength=150
            mc.execute(
                f'INSERT INTO "{tbl}" VALUES (2, 43, ?, 2, ?)',
                (ts_vid, _zcmp('<msg><videomsg cdnthumblength="150" /></msg>')),
            )
            # Image (local_type=3)
            mc.execute(
                f'INSERT INTO "{tbl}" VALUES (3, 3, ?, 1, ?)',
                (ts_img, _zcmp('<msg><img length="1318" cdnthumblength="1318" /></msg>')),
            )
            # Voice (local_type=34)
            mc.execute(
                f'INSERT INTO "{tbl}" VALUES (4, 34, ?, 2, ?)',
                (ts_voi, _zcmp("<msg><voicemsg voicelength=\"3000\" /></msg>")),
            )

    mc.commit()
    mc.close()
    encrypt_test_db_sqlcipher4(m_plain, db_storage / "message" / "message_0.db", passphrase)

    # 4. Create video files in msg/video/2025-10/ (ts_vid 1760000100 -> 2025-10-09 UTC+8)
    import datetime as dt

    mo = dt.datetime.fromtimestamp(ts_vid, dt.timezone(dt.timedelta(hours=8))).strftime("%Y-%m")
    vdir = acct_dir / "msg" / "video" / mo
    vdir.mkdir(parents=True)
    (vdir / "clip1_thumb.jpg").write_bytes(b"T" * 150)
    (vdir / "clip1.mp4").write_bytes(b"\x00\x00\x00\x18ftypmp42" + b"M" * 64)

    # 5. Create V2 .dat image in msg/attach/<md5(wxid_zw1)>/<mo>/Img/
    zw1_hash = hashlib.md5(b"wxid_zw1").hexdigest()
    idir = acct_dir / "msg" / "attach" / zw1_hash / mo / "Img"
    idir.mkdir(parents=True)
    code = (0x22 << 8) | 0x44
    xor_k = code & 0xFF
    aes_k = aes_key_of(code, wxid)
    jpeg = b"\xff\xd8\xff\xe0" + (b"B" * 1312) + b"\xff\xd9"  # len = 1318
    ct = AES.new(aes_k, AES.MODE_ECB).encrypt(jpeg[:1024])
    tl = jpeg[1024:].translate(xor_table(xor_k))
    dat_blob = V2_MAGIC + struct.pack("<II", 1024, len(tl)) + b"\x00" + ct + FIXED_BLOCK + tl
    for k in range(3):
        (idir / f"pic_{k}_t.dat").write_bytes(dat_blob)
    (idir / "pic_0.dat").write_bytes(dat_blob)

    # 6. Create media_1.db (shard > 0!) with non-contiguous Name2Id rowid=42 for voice!
    med1_plain = root / f"{wxid}_media1.db"
    vc = sqlite3.connect(str(med1_plain))
    vc.execute("CREATE TABLE Name2Id(user_name TEXT)")
    vc.execute("INSERT INTO Name2Id(rowid, user_name) VALUES (42, 'wxid_zw1')")
    vc.execute("CREATE TABLE VoiceInfo(chat_name_id INTEGER, create_time INTEGER, voice_data BLOB)")
    vc.execute("INSERT INTO VoiceInfo VALUES (42, ?, ?)", (ts_voi, b"\x02#!SILK_V3" + (b"V" * 100)))
    vc.commit()
    vc.close()
    encrypt_test_db_sqlcipher4(med1_plain, db_storage / "message" / "media_1.db", passphrase)

    return acct_dir


def test_full_sync_video_voice_and_multi_account(tmp_path: Path, monkeypatch) -> None:
    data_dir = tmp_path / "data"
    wx_root = tmp_path / "xwechat_files"
    passphrase = "1122334455667788" * 4

    _create_wechat_account_fixture(wx_root, "wxid_acct1", passphrase)
    save_key_material(data_dir / "wx_backup", passphrase_hex=passphrase, wxid="wxid_acct1")

    # Also test WAL fingerprint detection
    fp1 = compute_db_fingerprint(wx_root)
    assert "message/message_0.db:" in fp1
    wal_file = wx_root / "wxid_acct1_abcd" / "db_storage" / "message" / "message_0.db-wal"
    wal_file.write_bytes(b"wal-bytes")
    fp2 = compute_db_fingerprint(wx_root)
    assert fp2 != fp1

    settings = Settings.from_env(data_dir)
    settings.wechat_files_dir = wx_root
    settings.ensure_dirs()
    store = VaultStore(settings.db_path)

    # Mock pilk module to test media_1.db + non-contiguous rowid=42 voice linking
    fake_pilk = types.ModuleType("pilk")
    fake_pilk.decode = lambda sp, dp: Path(dp).write_bytes(b"\x00\x01" * 100)
    monkeypatch.setitem(sys.modules, "pilk", fake_pilk)

    sres = sync_all_accounts(settings, store)
    assert sres["inserted"] == 5  # 4 in zw1 + 1 in zw2
    # Duplicate display name "张伟" MUST stay 2 separate conversations!
    convs = Q.list_conversations(store)["items"]
    assert len(convs) == 2
    assert {c["username"] for c in convs} == {"wxid_zw1", "wxid_zw2"}

    # Verify video (local_type=43), image, and multi-shard voice linking
    mres = sync_all_media(settings, store)
    acct_media = mres["accounts"][0]
    assert acct_media["images"]["linked"] == 1
    assert acct_media["videos"]["linked"] == 1
    assert acct_media["videos"]["playable"] == 1
    assert acct_media["voices"]["linked"] == 1

    # Verify DB paths
    zw1_conv = next(c for c in convs if c["username"] == "wxid_zw1")
    msgs = Q.get_messages(store, zw1_conv["id"])["items"]
    by_type = {m["type"]: m for m in msgs}
    assert by_type["video"]["media_path"] == "/media/video/clip1.mp4"
    assert by_type["image"]["media_path"].startswith("/media/")
    assert by_type["voice"]["media_path"].startswith("/media/voice/")

    # Second incremental decrypt must skip unchanged DBs
    sres2 = sync_all_accounts(settings, store)
    assert sres2["accounts"][0]["decrypt"]["skipped"] >= 4
    assert sres2["inserted"] == 0


def test_ssrf_url_validator_and_raw_archive_mtime(tmp_path: Path) -> None:
    assert validate_public_http_url("file:///etc/passwd") == ""
    assert validate_public_http_url("http://127.0.0.1:8790/api/status") == ""
    assert validate_public_http_url("http://192.168.1.1/admin") == ""
    assert validate_public_http_url("http://169.254.169.254/latest/meta-data/") == ""

    # Raw archive preserves original mtime BEFORE moving
    store = VaultStore(tmp_path / "v2.db")
    src = tmp_path / "raw_in"
    dst = tmp_path / "raw_snaps"
    src.mkdir()
    f = src / "Backup.db"
    f.write_bytes(b"backup-payload")
    import os

    os.utime(f, (1700000000, 1700000000))
    rep = ingest_raw(src, dst, store)
    assert rep["moved"] == 1
    with store.read_conn() as conn:
        row = conn.execute("SELECT mtime FROM raw_archives").fetchone()
    assert abs(row["mtime"] - 1700000000) < 2.0


def test_parse_wechat_message_subtypes_and_xml() -> None:
    # Quote (49 / sub=57)
    t, c, ex = parse_wechat_message(
        49,
        57,
        "<msg><appmsg><type>57</type><title>好主意！</title><refermsg><displayname>Alice</displayname><content>周末爬山</content><type>1</type></refermsg></appmsg></msg>",
    )
    assert t == "quote"
    assert c == "好主意！"
    assert ex["quote_sender"] == "Alice"
    assert ex["quote_content"] == "周末爬山"

    # File (49 / sub=6)
    t, c, ex = parse_wechat_message(
        49,
        6,
        "<msg><appmsg><type>6</type><title>季度报表.xlsx</title><appattach><totallen>204800</totallen><fileext>xlsx</fileext></appattach></appmsg></msg>",
    )
    assert t == "file"
    assert ex["filename"] == "季度报表.xlsx"
    assert ex["size"] == 204800
    assert ex["ext"] == "xlsx"

    # Link (49 / sub=5)
    t, c, ex = parse_wechat_message(
        49,
        5,
        "<msg><appmsg><type>5</type><title>技术周刊</title><des>架构演进实践</des><url>https://example.com/post</url><sourcedisplayname>公众号</sourcedisplayname></appmsg></msg>",
    )
    assert t == "link"
    assert ex["title"] == "技术周刊"
    assert ex["url"] == "https://example.com/post"

    # MiniProgram (33), Channels (51), Transfer (2000), Redpacket (2001)
    assert parse_wechat_message(49, 33, "<msg><appmsg><type>33</type><title>点餐</title><sourcedisplayname>瑞幸</sourcedisplayname></appmsg></msg>")[0] == "miniprogram"
    assert parse_wechat_message(49, 51, "<msg><appmsg><type>51</type><finderFeed><desc>科普短片</desc><nickname>实验室</nickname></finderFeed></appmsg></msg>")[0] == "channels"
    t_tr, _, ex_tr = parse_wechat_message(49, 2000, "<msg><appmsg><type>2000</type><wcpayinfo><feedesc>￥88.00</feedesc><pay_memo>饭钱</pay_memo></wcpayinfo></appmsg></msg>")
    assert t_tr == "transfer"
    assert "88.00" in ex_tr["amount"]
    assert parse_wechat_message(49, 2001, "<msg><appmsg><type>2001</type><wcpayinfo><sendertitle>恭喜发财</sendertitle></wcpayinfo></appmsg></msg>")[0] == "redpacket"

    # Location (48), Card (42), System (10000)
    t_loc, c_loc, ex_loc = parse_wechat_message(48, 0, '<msg><location x="39.9" y="116.4" label="北京市" poiname="天安门" /></msg>')
    assert t_loc == "location"
    assert ex_loc["poiname"] == "天安门"
    t_card, c_card, ex_card = parse_wechat_message(42, 0, '<msg username="wxid_k" nickname="小李" alias="xiaoli" />')
    assert t_card == "card"
    assert ex_card["nickname"] == "小李"
    t_sys, c_sys, _ = parse_wechat_message(10000, 0, '<sysmsg type="sysmsgtemplate"><content_template><plain>你已添加了对方</plain></content_template></sysmsg>')
    assert t_sys == "system"
    assert "你已添加了对方" in c_sys


def test_engine_wait_job_multicast_importer_and_cold_self_skip(tmp_path: Path) -> None:
    import asyncio
    import pytest
    from wechat_vault.pipeline.engine import VaultEngine
    from wechat_vault.pipeline.importer import _resolve_local_media
    from wechat_vault.pipeline.raw_archive import _mirror_tree, backup_cold

    # Multicast IPv4 blocked
    assert validate_public_http_url("http://224.0.0.1/test.png") == ""

    # Importer _resolve_local_media blocks traversal outside src_dir
    secret_img = tmp_path / "outside.png"
    secret_img.write_bytes(b"\x89PNG\r\n\x1a\n" + b"0" * 100)
    src_dir = tmp_path / "exp"
    media_dir = tmp_path / "media"
    src_dir.mkdir()
    media_dir.mkdir()
    msgs = [{"media": "../outside.png"}]
    _resolve_local_media(msgs, src_dir, media_dir)
    assert msgs[0]["media"] == ""

    # Cold backup rejects data_dir == cold_dir and skips nested cold_dir
    data_dir = tmp_path / "vault_data"
    settings = Settings.from_env(data_dir)
    settings.ensure_dirs()
    store = VaultStore(settings.db_path)
    settings.cold_dir = data_dir
    with pytest.raises(ValueError):
        backup_cold(store, settings)

    nested_cold = data_dir / "cold_sub"
    nested_cold.mkdir()
    with pytest.raises(ValueError):
        _mirror_tree(data_dir, nested_cold, db_name=settings.db_path.name)

    disjoint_cold = tmp_path / "cold_ok"
    mres = _mirror_tree(data_dir, disjoint_cold, db_name=settings.db_path.name)
    assert mres["errors"] == 0

    # VaultEngine.submit_job + wait_job waits until completion (no premature return)
    async def _run() -> None:
        eng = VaultEngine(settings, store)
        completed = {"done": False}

        def _work(cb):
            time.sleep(0.05)
            completed["done"] = True
            return {"ok": True}

        jid = await eng.submit_job("sync", _work)
        await eng.wait_job(jid)
        assert completed["done"] is True
        await eng.stop()

    asyncio.run(_run())
