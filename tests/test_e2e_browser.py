"""Playwright real-browser E2E acceptance tests for WeChat Vault v2.0."""

from __future__ import annotations

import socket
import threading
import time
from pathlib import Path

import pytest
import uvicorn
from playwright.sync_api import sync_playwright

from wechat_vault.api.app import create_app
from wechat_vault.config import Settings
from wechat_vault.db.store import VaultStore


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _seed_e2e_store(tmp_path: Path) -> tuple[Settings, VaultStore]:
    data_dir = tmp_path / "e2e_data"
    settings = Settings.from_env(data_dir)
    settings.autosync_enabled = False
    settings.ensure_dirs()

    img = settings.media_dir / "aa" / "pic.jpg"
    img.parent.mkdir(parents=True, exist_ok=True)
    img.write_bytes(b"\xff\xd8\xff\xe0E2EJPEG\xff\xd9")

    store = VaultStore(settings.db_path)
    with store.write_conn() as conn:
        aid = store.ensure_account(conn, "wxid_e2e", wxid="wxid_e2e", alias="测试账号")
        cid1 = store.upsert_conversation(conn, aid, "wxid_friend1", "测试好友")
        cid2 = store.upsert_conversation(conn, aid, "123@chatroom", "周末羽毛球群", is_group=True)

        # Create 260 messages across two distinct dates so pagination, calendar locate & jumpToday all work
        base_old = 1700000000  # 2023-11-15 in UTC+8
        base_new = 1705000000  # 2024-01-12 in UTC+8
        batch = []
        for i in range(130):
            batch.append(
                (f"old-{i}", cid1, aid, i, base_old + i * 10, "测试好友", "wxid_friend1", 0, "text", f"早期消息 {i}", "", "", "e2e", 1)
            )
        batch.append(
            ("special-1", cid1, aid, 130, base_old + 2000, "测试好友", "wxid_friend1", 0, "text", "快递单号 & 查询结果", "", "", "e2e", 1)
        )
        batch.append(
            ("special-img", cid1, aid, 131, base_old + 2010, "我", "wxid_e2e", 1, "image", "[图片]", "/media/aa/pic.jpg", "", "e2e", 1)
        )
        for i in range(130):
            batch.append(
                (f"new-{i}", cid1, aid, 200 + i, base_new + i * 10, "我", "wxid_e2e", 1, "text", f"最新消息 {i}", "", "", "e2e", 1)
            )
        batch.append(
            ("grp-1", cid2, aid, 1, base_new + 5000, "球友", "wxid_q", 0, "text", "周六打羽毛球吗", "", "", "e2e", 1)
        )

        conn.executemany(
            "INSERT INTO messages(msg_uid, conv_id, account_id, seq, ts, sender, sender_username, "
            "is_self, type, content, media_path, media_full_path, source, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            batch,
        )
        store.recompute_conversation_stats(conn, cid1)
        store.recompute_conversation_stats(conn, cid2)

    return settings, store


def test_playwright_e2e_full_flow(tmp_path: Path) -> None:
    settings, store = _seed_e2e_store(tmp_path)
    app = create_app(settings, store=store)
    port = _free_port()

    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    # Wait until server is listening
    base_url = f"http://127.0.0.1:{port}"
    deadline = time.time() + 10
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                break
        except OSError:
            time.sleep(0.1)

    page_errors: list[str] = []
    console_errors: list[str] = []
    avatar_404s: list[str] = []

    try:
        with sync_playwright() as p:
            browser = None
            last_exc: Exception | None = None
            for channel in (None, "msedge", "chrome"):
                try:
                    kwargs = {"headless": True}
                    if channel is not None:
                        kwargs["channel"] = channel
                    browser = p.chromium.launch(**kwargs)
                    break
                except Exception as exc:  # pragma: no cover
                    last_exc = exc
            if browser is None:  # pragma: no cover
                pytest.skip(f"Chromium unavailable: {last_exc}")
            context = browser.new_context(accept_downloads=True)
            page = context.new_page()

            page.on("pageerror", lambda err: page_errors.append(str(err)))
            page.on(
                "console",
                lambda msg: console_errors.append(msg.text)
                if msg.type == "error"
                else None,
            )
            page.on(
                "response",
                lambda res: avatar_404s.append(res.url)
                if "/api/avatar?" in res.url and res.status == 404
                else None,
            )

            # 1. Setup wizard -> set password -> redirect to /
            page.goto(base_url, wait_until="networkidle")
            assert "/login" in page.url
            page.fill("#pw1", "vaultpass2026")
            page.fill("#pw2", "vaultpass2026")
            page.click("#setupBtn")
            page.wait_for_url(f"{base_url}/", timeout=10000)
            page.wait_for_selector(".conv-item", timeout=10000)

            assert len(avatar_404s) == 0, f"Unexpected avatar 404s: {avatar_404s}"

            # 2. Switch sort tabs (recent / count / name)
            page.click('.tab[data-sort="count"]')
            page.wait_for_timeout(200)
            page.click('.tab[data-sort="name"]')
            page.wait_for_timeout(200)
            page.click('.tab[data-sort="recent"]')
            page.wait_for_timeout(200)

            # 3. Open conversation & verify latest messages rendered
            page.locator(".conv-item", has_text="测试好友").click()
            page.wait_for_selector(".msg", timeout=5000)
            assert "最新消息 129" in page.locator("#msgList").inner_text()

            # 4. Calendar jump to old date & return via 最新消息
            page.click("#btnFindDate")
            page.wait_for_selector("#calPrev", timeout=5000)
            # Navigate back 2 months from 2024-01 to 2023-11
            page.click("#calPrev")
            page.click("#calPrev")
            page.locator(".cal-cell.has").first.click()
            page.wait_for_timeout(400)
            assert "早期消息" in page.locator("#msgList").inner_text()
            assert page.locator("#jumpToday").is_visible()
            page.click("#jumpToday")
            page.wait_for_timeout(400)
            assert "最新消息 129" in page.locator("#msgList").inner_text()

            # 5. Global search with 2-char word & '&' entity-safe highlight
            page.click("#btnGlobalSearch")
            page.fill("#globalSearchInput", "快递")
            page.wait_for_selector(".res-item", timeout=5000)
            res_text_html = page.locator(".res-text").first.inner_html()
            assert '<span class="hit">快递</span>' in res_text_html
            assert "&amp;" in res_text_html  # entity intact, not corrupted!
            page.click("#gSearchClose")

            # 6. Export panel -> offline ZIP download
            page.click("#btnExportAll")
            page.wait_for_selector("#exportPanel", state="visible")
            with page.expect_download() as dl_info:
                page.locator('#exportBody .exp-btn[data-fmt="zip"]').click()
            dl = dl_info.value
            assert dl.suggested_filename.endswith(".zip")
            page.click("#exportClose")

            # 7. Admin Drawer -> health summary, upload passphrase & JSON, trigger async sync
            page.click("#btnArchive")
            page.wait_for_selector("#btnUploadKey", timeout=5000)
            page.fill("#keyPasteInput", '{"passphrase": "' + ("0123456789abcdef" * 4) + '"}')
            page.click("#btnUploadKey")
            page.wait_for_function(
                "() => document.querySelector('#keyUploadMsg')?.textContent?.includes('校验通过')",
                timeout=5000,
            )
            page.click("#btnSyncNow")
            page.wait_for_selector(".job-progress", timeout=5000)
            page.click("#archiveClose")

            # 8. Dark theme toggle & mobile gallery viewport check
            page.click("#btnTheme")
            assert page.get_attribute("html", "data-theme") == "dark"

            page.set_viewport_size({"width": 390, "height": 844})
            page.click('#mobileNav .mnav-item[data-target="navChat"]')
            page.wait_for_timeout(150)
            page.click('#mobileNav .mnav-item[data-target="btnGallery"]')
            page.wait_for_selector("#galleryView", state="visible", timeout=5000)
            assert page.locator("#galleryView").is_visible()

            browser.close()
    finally:
        server.should_exit = True
        thread.join(timeout=3)

    assert page_errors == [], f"Uncaught page errors: {page_errors}"
    assert console_errors == [], f"Console errors: {console_errors}"
