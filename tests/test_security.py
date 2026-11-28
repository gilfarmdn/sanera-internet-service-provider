import ipaddress
import time
import uuid

import jwt
import pytest

from app.connect.routeros import READ_ONLY_PATHS, RouterClient, RouterTarget
from app.connect.validate import check_router_address
from app.core.crypto import InvalidToken, decrypt_secret, encrypt_secret, generate_key
from app.core.security import (DUMMY_HASH, Principal, create_token, decode_token, hash_password,
                               verify_password)

SECRET = "x" * 40
NETS = (ipaddress.ip_network("10.8.0.0/16"),)


def test_password_hash_roundtrip():
    h = hash_password("rahasia-panjang-1")
    assert h.startswith("scrypt$") and "rahasia" not in h
    assert verify_password("rahasia-panjang-1", h)
    assert not verify_password("salah-password", h)


def test_password_min_length():
    with pytest.raises(ValueError):
        hash_password("pendek")


def test_dummy_hash_costs_same_time_and_fails():
    h = hash_password("rahasia-panjang-1")
    t = time.perf_counter(); verify_password("abc", h); real = time.perf_counter() - t
    t = time.perf_counter(); ok = verify_password("abc", DUMMY_HASH); dummy = time.perf_counter() - t
    assert ok is False
    assert dummy > real * 0.5   # benar-benar menjalankan scrypt, bukan langsung keluar


def test_token_roundtrip_and_tamper():
    p = Principal(uuid.uuid4(), uuid.uuid4(), "owner")
    tok = create_token(p, SECRET, 5)
    assert decode_token(tok, SECRET) == p
    with pytest.raises(jwt.InvalidTokenError):
        decode_token(tok, "y" * 40)
    forged = jwt.encode({"sub": str(p.user_id), "tid": str(uuid.uuid4()), "role": "owner",
                         "exp": int(time.time()) + 60}, "kunci-lain-yang-panjang-sekali-xxxxx", algorithm="HS256")
    with pytest.raises(jwt.InvalidTokenError):
        decode_token(forged, SECRET)
    none_alg = jwt.encode({"sub": "a"}, None, algorithm="none")
    with pytest.raises(jwt.InvalidTokenError):
        decode_token(none_alg, SECRET)


def test_token_expired():
    p = Principal(uuid.uuid4(), uuid.uuid4(), "cs")
    tok = create_token(p, SECRET, -1)
    with pytest.raises(jwt.ExpiredSignatureError):
        decode_token(tok, SECRET)


def test_credential_encryption_and_rotation():
    old, new = generate_key(), generate_key()
    enc = encrypt_secret("pw-router", old)
    assert "pw-router" not in enc
    assert decrypt_secret(enc, f"{new},{old}") == "pw-router"   # kunci lama masih bisa dibaca
    with pytest.raises(InvalidToken):
        decrypt_secret(enc, new)


def test_router_address_rules():
    assert check_router_address("10.8.1.5", 8728, NETS) == "10.8.1.5"
    for host, port in [("8.8.8.8", 8728), ("127.0.0.1", 8728), ("router.example.com", 8728),
                       ("10.9.0.1", 8728), ("10.8.0.2", 5432), ("169.254.169.254", 80)]:
        with pytest.raises(ValueError):
            check_router_address(host, port, NETS)


def test_router_client_rejects_non_read_paths():
    c = RouterClient(RouterTarget("10.8.0.2", 8728, "ro", "x"))
    c._api = object()
    with pytest.raises(PermissionError):
        c.read("system", "reboot")
    with pytest.raises(PermissionError):
        c.read("user")
    assert ("system", "resource") in READ_ONLY_PATHS
