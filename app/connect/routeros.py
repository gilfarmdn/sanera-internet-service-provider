"""Klien RouterOS API yang HANYA bisa membaca.

Lapisan pengaman kedua (yang pertama: user router di grup read-only). Klien ini hanya
mengizinkan path di READ_ONLY_PATHS dan hanya melakukan iterasi (perintah print);
tidak ada add, set, remove, atau perintah lain yang diekspos.
Koneksi memakai API port 8728 di dalam terowongan WireGuard, jadi tidak lewat internet terbuka.
"""

from __future__ import annotations

from dataclasses import dataclass

READ_ONLY_PATHS: frozenset[tuple[str, ...]] = frozenset({
    ("system", "resource"),
    ("system", "health"),
    ("system", "identity"),
    ("system", "routerboard"),
    ("interface",),
    ("ppp", "active"),
    ("ip", "hotspot", "active"),
    ("queue", "simple"),
    ("log",),
})


class RouterError(Exception):
    """Router tidak bisa dihubungi atau error lain."""


class RouterAuthError(RouterError):
    """Username/password salah atau user tidak punya hak API."""


@dataclass
class RouterTarget:
    host: str
    port: int
    username: str
    password: str


class RouterClient:
    def __init__(self, target: RouterTarget, timeout: float = 10.0):
        self._t = target
        self._timeout = timeout
        self._api = None

    def __enter__(self) -> "RouterClient":
        from librouteros import connect
        from librouteros.exceptions import TrapError

        try:
            self._api = connect(
                host=self._t.host,
                port=self._t.port,
                username=self._t.username,
                password=self._t.password,
                timeout=self._timeout,
            )
        except TrapError as e:
            raise RouterAuthError(str(e)) from e
        except Exception as e:  # socket.timeout, ConnectionRefusedError, dll.
            raise RouterError(f"{type(e).__name__}: {e}") from e
        return self

    def __exit__(self, *exc) -> None:
        if self._api is not None:
            try:
                self._api.close()
            except Exception:
                pass
            self._api = None

    def read(self, *path: str) -> list[dict]:
        if path not in READ_ONLY_PATHS:
            raise PermissionError(f"Path /{'/'.join(path)} tidak ada di daftar baca")
        if self._api is None:
            raise RuntimeError("Belum tersambung")
        try:
            return [dict(row) for row in self._api.path(*path)]
        except Exception as e:
            raise RouterError(f"Gagal membaca /{'/'.join(path)}: {e}") from e
