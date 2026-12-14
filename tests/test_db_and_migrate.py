"""DB layer tests: FTS5 triggers, 2-char LIKE & 3-char FTS5 search, /api/locate index, v1 migration, online backup."""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path

from wechat_vault.db import queries as Q
from wechat_vault.db.maintenance import merge_accounts, repair_messages
from wechat_vault.db.migrate_v1 import migrate_v1_db
from wechat_vault.db.store import VaultStore


def _build_legacy_v1_db(path: Path) -> None:
    conn = sqlite3.connect(str(path))
    conn.executescript(
        """
        CREATE TABLE conv (
            conv_id TEXT PRIMARY KEY, account TEXT, title TEXT, username TEXT,
            is_group INTEGER, members TEXT, n_msg INTEGER, start_ts INTEGER, end_ts INTEGER
        );
        CREATE TABLE msg (
            msg_id TEXT PRIMARY KEY, conv_id TEXT, account TEXT, seq INTEGER,
            ts INTEGER, time_str TEXT, sender TEXT, is_self INTEGER, type TEXT,
            content TEXT, media TEXT, media_full TEXT, source_file TEXT, sender_username TEXT
        );
        """
    )
    conn.execute(
        "INSERT INTO conv VALUES ('wxid_a::wxid_bob', 'wxid_a', 'Bob', 'wxid_bob', 0, '[]', 5, 1700000000, 1700000400)"
    )
    # Mixed seqs intentionally: early JSON import seq=9999 vs newer DB msg seq=5
    rows = [
        ("json-1", "wxid_a::wxid_bob", "wxid_a", 9999, 1700000000, "", "Bob", 0, "text", "老快递单号 & 测试", "", "", "export.json", "wxid_bob"),
        ("db-1", "wxid_a::wxid_bob", "wxid_a", 5, 1700000100, "", "我", 1, "text", "去打羽毛球吗", "", "", "message_0.db", "wxid_a"),
        ("db-2", "wxid_a::wxid_bob", "wxid_a", 6, 1700000200, "", "Bob", 0, "text", '包含"引号"的测试消息', "", "", "message_0.db", "wxid_bob"),
        ("db-3", "wxid_a::wxid_bob", "wxid_a", 7, 1700000300, "", "Bob", 0, "image", "[图片]", "/media/ab/test.jpg", "/media/orig/ab/orig.jpg", "message_0.db", "wxid_bob"),
        ("db-4", "wxid_a::wxid_bob", "wxid_a", 8, 1700000400, "", "我", 1, "text", "收到，明天见", "", "", "message_0.db", "wxid_a"),
    ]
    conn.executemany("INSERT INTO msg VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
    conn.commit()
    conn.close()


def test_v1_migration_fts_locate_and_online_backup(tmp_path: Path) -> None:
    v1_db = tmp_path / "vault.db"
    _build_legacy_v1_db(v1_db)

    v2_db = tmp_path / "vault_v2.db"
    store = VaultStore(v2_db)

    rep = migrate_v1_db(v1_db, store)
    assert rep["v1_msgs"] == 5
    assert rep["migrated_msgs"] == 5
    assert rep["skipped_dups"] == 0

    # Idempotent second run
    rep2 = migrate_v1_db(v1_db, store)
    assert rep2["migrated_msgs"] == 0
    assert rep2["skipped_dups"] == 5

    convs = Q.list_conversations(store)["items"]
    assert len(convs) == 1
    cid = convs[0]["id"]
    assert convs[0]["msg_count"] == 5

    # 2-char Chinese search falls back to LIKE & hits '快递'
    r2 = Q.search_messages(store, q="快递")
    assert r2["total"] == 1
    assert "老快递单号" in r2["items"][0]["content"]

    # 3-char Chinese search uses FTS5 trigram & hits '羽毛球'
    r3 = Q.search_messages(store, q="羽毛球")
    assert r3["total"] == 1

    # Quote in FTS5 search must not raise OperationalError
    rq = Q.search_messages(store, q='包含"引号"')
    assert rq["total"] == 1

    # /api/locate index on mixed-seq conversation must follow chronological (ts, seq, id), NOT seq!
    loc_first = Q.locate_message(store, cid, ts=1700000000)
    assert loc_first["found"] is True
    assert loc_first["index"] == 0  # Even though seq=9999 > seq=5!

    loc_third = Q.locate_message(store, cid, ts=1700000200)
    assert loc_third["index"] == 2

    # Crash-consistent Online Backup
    bak = tmp_path / "cold" / "vault_v2.db"
    store.online_backup(bak)
    bak_conn = sqlite3.connect(str(bak))
    assert bak_conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0] == 5
    bak_conn.close()


def test_reentrant_write_conn_no_self_deadlock(tmp_path: Path) -> None:
    store = VaultStore(tmp_path / "vault_v2.db")
    with store.write_conn() as outer:
        outer.execute("INSERT OR REPLACE INTO meta(k, v) VALUES ('outer', '1')")
        # Nested write_conn on the same thread must reuse outer connection, never deadlock
        with store.write_conn() as inner:
            assert inner is outer
            inner.execute("INSERT OR REPLACE INTO meta(k, v) VALUES ('inner', '2')")
    with store.read_conn() as rconn:
        assert rconn.execute("SELECT v FROM meta WHERE k='outer'").fetchone()[0] == "1"
        assert rconn.execute("SELECT v FROM meta WHERE k='inner'").fetchone()[0] == "2"


def test_merge_accounts_and_repair_messages(tmp_path: Path) -> None:
    store = VaultStore(tmp_path / "vault_v2.db")
    with store.write_conn() as conn:
        aid_legacy = store.ensure_account(conn, "默认账号", wxid="", alias="默认账号")
        aid_real = store.ensure_account(conn, "wxid_real1", wxid="wxid_real1", alias="demo")

        cid_leg_grp = store.upsert_conversation(
            conn, aid_legacy, "999@chatroom", "老群聊", is_group=True
        )
        cid_leg_only = store.upsert_conversation(
            conn, aid_legacy, "wxid_only_old", "仅历史好友", is_group=False
        )
        cid_real_grp = store.upsert_conversation(
            conn, aid_real, "999@chatroom", "新群聊", is_group=True
        )

        # Overlapping quote message (legacy has media_path, real has extra_json) + raw XML rows
        conn.executemany(
            "INSERT INTO messages(msg_uid, conv_id, account_id, seq, ts, sender, sender_username, "
            "is_self, type, content, media_path, media_full_path, extra_json, source, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [
                ("leg-1", cid_leg_grp, aid_legacy, 1, 1700001000, "Alice", "wxid_alice", 0, "quote", "[引用消息] 同意出发", "/media/img/q.jpg", "", "", "legacy", 1),
                ("real-1", cid_real_grp, aid_real, 10, 1700001000, "Alice", "wxid_alice", 0, "quote", "同意出发", "", "", '{"quote_sender":"Bob","quote_content":"周六去爬山吗"}', "message_0.db", 1),
                ("leg-2", cid_leg_grp, aid_legacy, 2, 1700001100, "Bob", "wxid_bob", 0, "text", "老版本独有消息 羽毛球馆见", "", "", "", "legacy", 1),
                ("leg-only", cid_leg_only, aid_legacy, 1, 1700001200, "仅历史好友", "wxid_only_old", 0, "location", '<msg><location x="31.2" y="121.5" label="上海市中心" poiname="人民广场" /></msg>', "", "", "", "legacy", 1),
                ("real-card", cid_real_grp, aid_real, 11, 1700001300, "Alice", "wxid_alice", 0, "card", '<msg username="wxid_c1" nickname="张小龙" alias="allen" />', "", "", "", "message_0.db", 1),
                ("real-sys", cid_real_grp, aid_real, 12, 1700001400, "系统", "", 0, "system", '<sysmsg type="revokemsg"><revokemsg><replacemsg><![CDATA["Alice" 撤回了一条消息]]></replacemsg></revokemsg></sysmsg>', "", "", "", "message_0.db", 1),
            ],
        )
        store.recompute_conversation_stats(conn, cid_leg_grp)
        store.recompute_conversation_stats(conn, cid_leg_only)
        store.recompute_conversation_stats(conn, cid_real_grp)

    rep_merge = merge_accounts(store)
    assert rep_merge["merged"] is True
    assert rep_merge["target_account_id"] == aid_real
    assert rep_merge["dups_deleted"] == 1
    assert rep_merge["convs_merged"] == 1
    assert rep_merge["convs_reassigned"] == 1
    assert rep_merge["msgs_moved"] >= 2

    accts = Q.list_accounts(store)["items"]
    assert len(accts) == 1
    assert accts[0]["id"] == aid_real

    convs = Q.list_conversations(store)["items"]
    assert len(convs) == 2  # 999@chatroom merged + wxid_only_old moved
    grp = next(c for c in convs if c["username"] == "999@chatroom")
    grp_msgs = Q.get_messages(store, grp["id"])["items"]
    quote_msg = next(m for m in grp_msgs if m["type"] == "quote")
    assert quote_msg["media_path"] == "/media/img/q.jpg"
    assert quote_msg["extra"]["quote_sender"] == "Bob"

    # Repair raw XML rows
    rep_fix = repair_messages(store)
    assert rep_fix["xml_cleaned"] >= 3

    only_conv = next(c for c in convs if c["username"] == "wxid_only_old")
    loc_msg = Q.get_messages(store, only_conv["id"])["items"][0]
    assert loc_msg["extra"]["poiname"] == "人民广场"
    assert "<msg>" not in loc_msg["content"]

    grp_msgs_after = Q.get_messages(store, grp["id"])["items"]
    card_msg = next(m for m in grp_msgs_after if m["type"] == "card")
    sys_msg = next(m for m in grp_msgs_after if m["type"] == "system")
    assert card_msg["extra"]["nickname"] == "张小龙"
    assert "撤回了一条消息" in sys_msg["content"]

    # FTS5 search still works after bulk trigger rebuild
    assert Q.search_messages(store, q="羽毛球馆")["total"] == 1
    with store.write_conn() as conn:
        ic = conn.execute(
            "INSERT INTO messages_fts(messages_fts) VALUES('integrity-check')"
        ).fetchall()
        assert ic is not None

    # Quote messages are indexed into FTS5 & non-FTS type filters work via LIKE
    assert Q.search_messages(store, q="羽毛球")["total"] == 1
    assert Q.search_messages(store, q="撤回了一条", types=["system"])["total"] == 1


def test_group_dedup_keeps_distinct_senders_and_non_default_account_guard(tmp_path: Path) -> None:
    store = VaultStore(tmp_path / "grp.db")
    with store.write_conn() as conn:
        a1 = store.ensure_account(conn, "legacy_old", alias="旧账号")
        a2 = store.ensure_account(conn, "wxid_real_1", wxid="wxid_real_1", alias="新号")
        c1 = store.upsert_conversation(conn, a1, "111@chatroom", "同事群", is_group=True)
        c2 = store.upsert_conversation(conn, a2, "111@chatroom", "同事群", is_group=True)
        conn.executemany(
            "INSERT INTO messages(msg_uid, conv_id, account_id, seq, ts, sender, sender_username, "
            "is_self, type, content, media_path, media_full_path, extra_json, source, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [
                ("l1", c1, a1, 1, 1700005000, "张三", "wxid_z", 0, "text", "收到", "", "", "", "legacy", 1),
                ("d1", c2, a2, 2, 1700005000, "李四", "wxid_l", 0, "text", "收到", "", "", "", "message_0.db", 1),
            ],
        )
        # Non-default account must NOT be silently adopted by unrelated wxid
        a3 = store.ensure_account(conn, "wxid_other", wxid="wxid_other", alias="Other")
        c3 = store.upsert_conversation(conn, a3, "wxid_someone", "Someone", is_group=False)
        assert c3 > 0
        adopted = store.adopt_or_ensure_account(conn, "wxid_brand_new", {"CompletelyNew"}, alias="New")
        assert adopted != a3

    res = merge_accounts(store, source_account_id=a1, target_account_id=a2)
    assert res["dups_deleted"] == 0
    assert len(Q.get_messages(store, c2)["items"]) == 2
    with store.write_conn() as conn:
        conn.execute("INSERT INTO messages_fts(messages_fts) VALUES('integrity-check')")
