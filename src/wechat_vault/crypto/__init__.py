"""Cryptographic and media decoding primitives for WeChat Vault v2.0."""

from .sqlcipher import (
    decrypt_db_stream,
    decrypt_page0,
    derive_aes_key,
    derive_mac_key,
    judge_db,
    load_key_material,
    looks_like_sqlite_page0,
    normalize_key_payload,
    probe_db_dir,
    save_key_material,
)

__all__ = [
    "decrypt_db_stream",
    "decrypt_page0",
    "derive_aes_key",
    "derive_mac_key",
    "judge_db",
    "load_key_material",
    "looks_like_sqlite_page0",
    "normalize_key_payload",
    "probe_db_dir",
    "save_key_material",
]
