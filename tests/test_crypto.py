"""Crypto tests: SQLCipher 4 streaming decrypt + HMAC tamper detection + Decrypt Judge + DAT V2."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import struct
from pathlib import Path

from Crypto.Cipher import AES

from wechat_vault.crypto.dat_v2 import (
    FIXED_BLOCK,
    V2_MAGIC,
    aes_key_of,
    calibrate_v2_keys,
    decode_legacy_xor_or_plain,
    decode_v2,
    is_metadata_dat,
    xor_table,
)
from wechat_vault.crypto.sqlcipher import (
    decrypt_db_stream,
    derive_aes_key,
    encrypt_test_db_sqlcipher4,
    judge_db,
    normalize_key_payload,
    probe_db_dir,
)


def _make_sample_sqlite(path: Path) -> None:
    conn = sqlite3.connect(str(path))
    conn.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, val TEXT)")
    conn.execute("INSERT INTO t(val) VALUES ('hello-sqlcipher4')")
    conn.commit()
    conn.close()


def test_sqlcipher4_roundtrip_and_hmac_tamper(tmp_path: Path) -> None:
    plain_src = tmp_path / "plain.db"
    enc_db = tmp_path / "enc.db"
    dec_db = tmp_path / "dec.db"
    _make_sample_sqlite(plain_src)

    passphrase = "0123456789abcdef" * 4
    salt = encrypt_test_db_sqlcipher4(plain_src, enc_db, passphrase)

    assert judge_db(enc_db, passphrase_hex=passphrase, full=True) is True
    assert judge_db(enc_db, passphrase_hex=("ff" * 32), full=False) is False

    enc_key = derive_aes_key(passphrase, salt).hex()
    assert judge_db(enc_db, enc_key_hex=enc_key, full=True) is True

    assert decrypt_db_stream(enc_db, dec_db, passphrase_hex=passphrase, verify_hmac=True) is True
    conn = sqlite3.connect(str(dec_db))
    assert conn.execute("SELECT val FROM t").fetchone()[0] == "hello-sqlcipher4"
    conn.close()

    # Tamper a byte in encrypted page body -> HMAC must reject and leave existing dec_db intact
    tampered = bytearray(enc_db.read_bytes())
    tampered[200] ^= 0xFF
    tampered_db = tmp_path / "tampered.db"
    tampered_db.write_bytes(bytes(tampered))
    dec_tampered = tmp_path / "dec_tampered.db"
    assert decrypt_db_stream(tampered_db, dec_tampered, passphrase_hex=passphrase, verify_hmac=True) is False
    assert not dec_tampered.exists()


def test_key_normalization_and_probe(tmp_path: Path) -> None:
    db_dir = tmp_path / "db_storage" / "message"
    db_dir.mkdir(parents=True)
    plain = tmp_path / "p.db"
    _make_sample_sqlite(plain)
    passphrase = "abcdef0123456789" * 4
    enc = db_dir / "message_0.db"
    salt = encrypt_test_db_sqlcipher4(plain, enc, passphrase)

    aes_hex = derive_aes_key(passphrase, salt).hex()
    legacy_96 = normalize_key_payload({"keys": {"message/message_0.db": aes_hex + salt.hex()}})
    assert legacy_96["keys"]["message/message_0.db"]["enc_key"] == aes_hex
    assert legacy_96["keys"]["message/message_0.db"]["salt"] == salt.hex()

    res = probe_db_dir(tmp_path / "db_storage", passphrase_hex=passphrase, full=True)
    assert res["ok"] == ["message/message_0.db"]
    assert res["failed"] == []


def test_dat_v2_key_calibration_and_decode(tmp_path: Path) -> None:
    wxid = "wxid_demo123"
    code = (0x1234 << 8) | 0x5A
    xor_k = code & 0xFF
    aes_k = aes_key_of(code, wxid)

    # Synthetic valid JPEG payload (SOI + APP0 + body + EOI)
    jpeg = b"\xff\xd8\xff\xe0" + (b"A" * 1300) + b"\xff\xd9"
    aes_sz = 1024
    head_ct = AES.new(aes_k, AES.MODE_ECB).encrypt(jpeg[:aes_sz])
    tail_xor = jpeg[aes_sz:].translate(xor_table(xor_k))
    blob = V2_MAGIC + struct.pack("<II", aes_sz, len(tail_xor)) + b"\x00" + head_ct + FIXED_BLOCK + tail_xor

    attach = tmp_path / "attach" / "deadbeef" / "2026-10" / "Img"
    attach.mkdir(parents=True)
    for i in range(4):
        (attach / f"img_{i}_t.dat").write_bytes(blob)

    cal = calibrate_v2_keys(tmp_path / "attach", [wxid], workers=1)
    assert cal["code"] == code
    assert cal["xor_key"] == xor_k
    assert cal["aes_key"].encode("ascii") == aes_k

    plain, ext = decode_v2(blob, aes_k, xor_k)
    assert ext == "jpg"
    assert plain == jpeg

    # Legacy XOR + metadata filter
    xor_legacy = jpeg.translate(xor_table(0x33))
    res_legacy = decode_legacy_xor_or_plain(xor_legacy)
    assert res_legacy == (jpeg, "jpg")
    assert is_metadata_dat("roam_device_info.dat") is True
    assert is_metadata_dat("abc123_t.dat") is False


def test_crypto_probe_string_extras_merge_keys_and_no_tmp_leak(tmp_path: Path) -> None:
    from wechat_vault.crypto.sqlcipher import save_key_material

    db_dir = tmp_path / "db_storage" / "message"
    db_dir.mkdir(parents=True)
    plain = tmp_path / "p2.db"
    _make_sample_sqlite(plain)
    passphrase = "1234567890abcdef" * 4
    enc = db_dir / "message_0.db"
    salt = encrypt_test_db_sqlcipher4(plain, enc, passphrase)
    enc_hex = derive_aes_key(passphrase, salt).hex()

    # probe_db_dir handles extras=[str] (from 4-drive experiment crash)
    res = probe_db_dir(tmp_path / "db_storage", extras=[enc_hex], full=True)
    assert res["ok"] == ["message/message_0.db"]

    # decrypt_db_stream falls back to enc_key_hex when wrong passphrase given, and never leaks .tmp
    out_ok = tmp_path / "ok.db"
    assert decrypt_db_stream(enc, out_ok, passphrase_hex="00" * 32, enc_key_hex=enc_hex) is True
    assert out_ok.is_file()

    out_bad = tmp_path / "bad.db"
    assert decrypt_db_stream(enc, out_bad, passphrase_hex="ff" * 32, enc_key_hex="") is False
    assert not out_bad.exists()
    assert not list(tmp_path.glob("*.tmp"))

    # save_key_material preserves existing entries by default (merge_keys=True)
    keys_dir = tmp_path / "keys"
    save_key_material(keys_dir, keys={"a.db": {"enc_key": "aa" * 32, "salt": "11" * 16}})
    save_key_material(keys_dir, keys={"b.db": {"enc_key": "bb" * 32, "salt": "22" * 16}})
    kdata = json.loads((keys_dir / "all_keys.json").read_text("utf-8"))["keys"]
    assert set(kdata.keys()) == {"a.db", "b.db"}
