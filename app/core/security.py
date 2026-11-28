"""Hash password (scrypt, pustaka standar) dan token akses (JWT HS256)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import time
import uuid
from dataclasses import dataclass

import jwt

_N, _R, _P, _DKLEN = 2**15, 8, 1, 32
_MAXMEM = 64 * 1024 * 1024


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def hash_password(password: str) -> str:
    if len(password) < 10:
        raise ValueError("Password minimal 10 karakter")
    salt = os.urandom(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=_N, r=_R, p=_P, dklen=_DKLEN, maxmem=_MAXMEM)
    return f"scrypt${_N}${_R}${_P}${_b64(salt)}${_b64(dk)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt_b64, hash_b64 = stored.split("$")
        if algo != "scrypt":
            return False
        expected = base64.b64decode(hash_b64)
        dk = hashlib.scrypt(
            password.encode(), salt=base64.b64decode(salt_b64),
            n=int(n), r=int(r), p=int(p), dklen=len(expected), maxmem=_MAXMEM,
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(dk, expected)


# Hash tiruan agar waktu respons login sama walau email tidak terdaftar
DUMMY_HASH = "scrypt$32768$8$1$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="


@dataclass(frozen=True)
class Principal:
    user_id: uuid.UUID
    tenant_id: uuid.UUID
    role: str


def create_token(p: Principal, secret: str, ttl_minutes: int) -> str:
    now = int(time.time())
    claims = {
        "sub": str(p.user_id),
        "tid": str(p.tenant_id),
        "role": p.role,
        "iat": now,
        "exp": now + ttl_minutes * 60,
    }
    return jwt.encode(claims, secret, algorithm="HS256")


def decode_token(token: str, secret: str) -> Principal:
    """Melempar jwt.InvalidTokenError jika token tidak sah atau kedaluwarsa."""
    claims = jwt.decode(token, secret, algorithms=["HS256"], options={"require": ["sub", "tid", "role", "exp"]})
    return Principal(uuid.UUID(claims["sub"]), uuid.UUID(claims["tid"]), claims["role"])
