"""Enkripsi kredensial router (Fernet: AES-128-CBC + HMAC-SHA256).

CREDENTIAL_KEYS bisa berisi beberapa kunci dipisah koma. Kunci pertama dipakai untuk
mengenkripsi; semua kunci dicoba saat mendekripsi. Ini memungkinkan rotasi kunci:
tambahkan kunci baru di depan, enkripsi ulang data, lalu hapus kunci lama.
"""

from __future__ import annotations

from cryptography.fernet import Fernet, InvalidToken, MultiFernet

__all__ = ["encrypt_secret", "decrypt_secret", "generate_key", "InvalidToken"]


def _fernet(keys: str) -> MultiFernet:
    parts = [k.strip() for k in keys.split(",") if k.strip()]
    if not parts:
        raise ValueError("CREDENTIAL_KEYS kosong")
    return MultiFernet([Fernet(k.encode()) for k in parts])


def _keys(keys: str | None) -> str:
    if keys is not None:
        return keys
    from app.core.config import get_settings

    return get_settings().credential_keys


def encrypt_secret(plain: str, keys: str | None = None) -> str:
    return _fernet(_keys(keys)).encrypt(plain.encode()).decode()


def decrypt_secret(token: str, keys: str | None = None) -> str:
    return _fernet(_keys(keys)).decrypt(token.encode()).decode()


def generate_key() -> str:
    return Fernet.generate_key().decode()
