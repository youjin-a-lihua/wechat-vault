"""Unified CLI entrypoint for WeChat Vault v2.0 (`wv`)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .config import Settings, setup_logging


def _cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from .api.app import create_app

    settings = Settings.from_env(args.data_dir)
    if args.host:
        settings.host = args.host
    if args.port:
        settings.port = args.port
    settings.ensure_dirs()
    setup_logging(settings)

    app = create_app(settings)
    uvicorn.run(
        app,
        host=settings.host,
        port=settings.port,
        log_level=settings.log_level.lower(),
    )
    return 0


def _cmd_migrate_v1(args: argparse.Namespace) -> int:
    from .db.migrate_v1 import migrate_v1_db
    from .db.store import VaultStore

    settings = Settings.from_env(args.data_dir)
    settings.ensure_dirs()
    setup_logging(settings)
    store = VaultStore(settings.db_path)
    res = migrate_v1_db(Path(args.v1_db), store)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def _cmd_sync(args: argparse.Namespace) -> int:
    from .db.store import VaultStore
    from .pipeline.media import sync_all_media
    from .pipeline.sync import sync_all_accounts

    settings = Settings.from_env(args.data_dir)
    settings.ensure_dirs()
    setup_logging(settings)
    store = VaultStore(settings.db_path)
    s_res = sync_all_accounts(settings, store, force_decrypt=args.force)
    m_res = sync_all_media(settings, store, force=args.force) if args.media else {}
    print(json.dumps({"sync": s_res, "media": m_res}, ensure_ascii=False, indent=2))
    return 0


def _cmd_import(args: argparse.Namespace) -> int:
    from .db.store import VaultStore
    from .pipeline.importer import scan_inbox

    settings = Settings.from_env(args.data_dir)
    settings.ensure_dirs()
    setup_logging(settings)
    store = VaultStore(settings.db_path)
    src = Path(args.source) if args.source else settings.inbox_dir
    res = scan_inbox(src, store, tz_offset=settings.tz_offset, media_dir=settings.media_dir)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def _cmd_backup(args: argparse.Namespace) -> int:
    from .db.store import VaultStore
    from .pipeline.raw_archive import backup_cold

    settings = Settings.from_env(args.data_dir)
    if args.cold_dir:
        settings.cold_dir = Path(args.cold_dir).expanduser().resolve()
    settings.ensure_dirs()
    setup_logging(settings)
    store = VaultStore(settings.db_path)
    res = backup_cold(store, settings)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def _cmd_keymate(args: argparse.Namespace) -> int:
    from .keymate.cli import main as keymate_main

    return keymate_main(args.keymate_args)


def _cmd_key_daemon(args: argparse.Namespace) -> int:
    import logging
    from .crypto.key_daemon import run_key_daemon

    settings = Settings.from_env(args.data_dir)
    if not logging.getLogger().handlers:
        logging.basicConfig(
            level=getattr(logging, settings.log_level, logging.INFO),
            format="%(asctime)s %(levelname).1s %(name)s | %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
    return run_key_daemon(settings, interval=args.interval, once=args.once)


def _cmd_merge_accounts(args: argparse.Namespace) -> int:
    from .db.maintenance import merge_accounts
    from .db.store import VaultStore

    settings = Settings.from_env(args.data_dir)
    settings.ensure_dirs()
    setup_logging(settings)
    store = VaultStore(settings.db_path)
    res = merge_accounts(
        store,
        source_account_id=args.source_id,
        target_account_id=args.target_id,
        dry_run=args.dry_run,
    )
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def _cmd_hash_password(args: argparse.Namespace) -> int:
    import getpass
    from .api.auth import hash_password

    pw = args.password
    if not pw:
        pw = getpass.getpass("Enter password (min 8 chars): ")
    if len(pw) < 8:
        print("Error: password must be at least 8 characters", flush=True)
        return 1
    print(hash_password(pw, sep=":"))
    return 0


def _cmd_repair_data(args: argparse.Namespace) -> int:
    from .db.maintenance import repair_messages
    from .db.store import VaultStore

    settings = Settings.from_env(args.data_dir)
    settings.ensure_dirs()
    setup_logging(settings)
    store = VaultStore(settings.db_path)
    plain = Path(args.plain_dir) if args.plain_dir else settings.plain_dbs_dir
    res = repair_messages(store, plain_root=plain)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="wv", description="WeChat Vault v2.0 CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_srv = sub.add_parser("serve", help="Start unified WeChat Vault server & engine")
    p_srv.add_argument("--data-dir", default=None, help="Override WV_DATA_DIR")
    p_srv.add_argument("--host", default=None, help="Bind host (default from env)")
    p_srv.add_argument("--port", type=int, default=None, help="Bind port (default 8790)")

    p_mig = sub.add_parser("migrate-v1", help="Losslessly import legacy v1 vault.db")
    p_mig.add_argument("--v1-db", required=True, help="Path to v1 vault.db (opened read-only)")
    p_mig.add_argument("--data-dir", default=None, help="Target v2 WV_DATA_DIR")

    p_sync = sub.add_parser("sync", help="Run WeChat DB decryption + sync once")
    p_sync.add_argument("--data-dir", default=None)
    p_sync.add_argument("--no-media", dest="media", action="store_false")
    p_sync.add_argument("--force", action="store_true")

    p_imp = sub.add_parser("import", help="Scan inbox directory for exported chats")
    p_imp.add_argument("--data-dir", default=None)
    p_imp.add_argument("--source", default=None)

    p_bak = sub.add_parser("backup", help="Run crash-consistent cold backup")
    p_bak.add_argument("--data-dir", default=None)
    p_bak.add_argument("--cold-dir", default=None)

    p_km = sub.add_parser("keymate", help="Windows keymate helper")
    p_km.add_argument("keymate_args", nargs=argparse.REMAINDER)

    p_kd = sub.add_parser("key-daemon", help="Auto capture WeChat DB keys from memory")
    p_kd.add_argument("--data-dir", default=None, help="Override WV_DATA_DIR")
    p_kd.add_argument("--interval", type=float, default=10.0, help="Polling interval (seconds)")
    p_kd.add_argument("--once", action="store_true", help="Run a single scan cycle and exit")

    p_ma = sub.add_parser("merge-accounts", help="Merge legacy unlinked account into real wxid account")
    p_ma.add_argument("--data-dir", default=None)
    p_ma.add_argument("--source-id", type=int, default=None)
    p_ma.add_argument("--target-id", type=int, default=None)
    p_ma.add_argument("--dry-run", action="store_true", help="Simulate merge without mutating DB")

    p_hp = sub.add_parser("hash-password", help="Generate Compose-safe PBKDF2 hash (no '$')")
    p_hp.add_argument("--password", default="", help="Password to hash (prompts interactively if omitted)")

    p_rp = sub.add_parser("repair-data", help="Clean raw XML & backfill quote/file/link metadata")
    p_rp.add_argument("--data-dir", default=None)
    p_rp.add_argument("--plain-dir", default=None)

    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    dispatch = {
        "serve": _cmd_serve,
        "migrate-v1": _cmd_migrate_v1,
        "sync": _cmd_sync,
        "import": _cmd_import,
        "backup": _cmd_backup,
        "keymate": _cmd_keymate,
        "key-daemon": _cmd_key_daemon,
        "merge-accounts": _cmd_merge_accounts,
        "repair-data": _cmd_repair_data,
        "hash-password": _cmd_hash_password,
    }
    return dispatch[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
