"""Koneksi database. Semua akses data tenant WAJIB lewat tenant_tx().

tenant_tx() membuka transaksi dan memasang app.tenant_id secara lokal (hanya berlaku
di transaksi itu), sehingga Row-Level Security di PostgreSQL membatasi setiap query
ke tenant tersebut. Koneksi yang dikembalikan ke pool tidak membawa tenant lama.
"""

from __future__ import annotations

import uuid
from contextlib import contextmanager
from typing import Iterator

from psycopg import Connection
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

_pool: ConnectionPool | None = None


def init_pool(database_url: str, max_size: int = 20) -> None:
    global _pool
    _pool = ConnectionPool(
        database_url,
        min_size=1,
        max_size=max_size,
        kwargs={"row_factory": dict_row, "autocommit": True},
        open=True,
    )


def close_pool() -> None:
    global _pool
    if _pool is not None:
        _pool.close()
        _pool = None


def _get_pool() -> ConnectionPool:
    if _pool is None:
        raise RuntimeError("Pool database belum diinisialisasi")
    return _pool


@contextmanager
def tenant_tx(tenant_id: uuid.UUID) -> Iterator[Connection]:
    with _get_pool().connection() as conn:
        with conn.transaction():
            conn.execute("SELECT set_config('app.tenant_id', %s, true)", (str(tenant_id),))
            yield conn


@contextmanager
def system_tx() -> Iterator[Connection]:
    """Transaksi tanpa tenant. Tabel tenant tidak terlihat; hanya untuk fungsi
    SECURITY DEFINER seperti auth_lookup() dan collector_targets()."""
    with _get_pool().connection() as conn:
        with conn.transaction():
            yield conn
