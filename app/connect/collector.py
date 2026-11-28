"""Kolektor: setiap POLL_INTERVAL_S membaca semua router aktif secara paralel dan
menyimpan metriknya. Penyimpanan dipisah ke kelas Store supaya kolektor bisa diuji
tanpa database dan router sungguhan."""

from __future__ import annotations

import logging
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Callable, Protocol

from app.connect.parse import Counter, interface_rows, parse_health, parse_resource
from app.connect.routeros import RouterAuthError, RouterClient, RouterError, RouterTarget
from app.core.crypto import InvalidToken, decrypt_secret

log = logging.getLogger("sanera.collector")


class Store(Protocol):
    def targets(self) -> list[dict]: ...
    def save_poll(self, target: dict, ts: datetime, resource: dict, health: dict,
                  identity: str | None, interfaces: list[dict]) -> None: ...
    def mark_failed(self, target: dict, status: str, error: str) -> None: ...


class Collector:
    def __init__(self, store: Store, *, workers: int = 20, timeout: float = 10.0,
                 client_factory: Callable[[RouterTarget, float], RouterClient] = RouterClient,
                 decrypt: Callable[[str], str] = decrypt_secret):
        self._store = store
        self._workers = workers
        self._timeout = timeout
        self._client_factory = client_factory
        self._decrypt = decrypt
        self._prev: dict[str, dict[str, Counter]] = {}
        self._lock = threading.Lock()

    def run_once(self) -> dict[str, int]:
        targets = self._store.targets()
        if not targets:
            return {"ok": 0, "failed": 0}
        with ThreadPoolExecutor(max_workers=min(self._workers, len(targets))) as ex:
            results = list(ex.map(self.poll_device, targets))
        summary = {"ok": results.count(True), "failed": results.count(False)}
        log.info("polling selesai: %s", summary)
        return summary

    def poll_device(self, t: dict) -> bool:
        key = str(t["device_id"])
        ts = datetime.now(timezone.utc)
        try:
            password = self._decrypt(t["password_enc"])
        except InvalidToken:
            self._store.mark_failed(t, "auth_failed", "Kredensial tidak bisa didekripsi (kunci berubah?)")
            return False
        target = RouterTarget(t["host"], t["api_port"], t["username"], password)
        try:
            with self._client_factory(target, self._timeout) as c:
                resource = parse_resource(c.read("system", "resource")[0])
                try:
                    health = parse_health(c.read("system", "health"))
                except RouterError:  # CHR dan sebagian board tidak punya sensor
                    health = {"temperature_c": None, "voltage_v": None}
                ident_rows = c.read("system", "identity")
                identity = ident_rows[0].get("name") if ident_rows else None
                iface_raw = c.read("interface")
        except RouterAuthError as e:
            self._store.mark_failed(t, "auth_failed", str(e)[:500])
            return False
        except (RouterError, IndexError) as e:
            self._store.mark_failed(t, "unreachable", str(e)[:500])
            return False

        with self._lock:
            prev = self._prev.get(key, {})
        interfaces, new_prev = interface_rows(iface_raw, ts, prev)
        with self._lock:
            self._prev[key] = new_prev

        try:
            self._store.save_poll(t, ts, resource, health, identity, interfaces)
        except Exception:
            log.exception("gagal menyimpan metrik device %s", key)
            return False
        return True


class PgStore:
    """Implementasi Store di PostgreSQL. Setiap tulis memakai tenant_tx → dijaga RLS."""

    def targets(self) -> list[dict]:
        from app.core import db

        with db.system_tx() as conn:
            return conn.execute("SELECT * FROM collector_targets()").fetchall()

    def save_poll(self, t, ts, resource, health, identity, interfaces) -> None:
        from app.core import db

        tid, did = t["tenant_id"], t["device_id"]
        with db.tenant_tx(tid) as conn:
            conn.execute(
                """INSERT INTO device_metrics
                   (tenant_id, device_id, ts, cpu_load, free_memory, total_memory, uptime_s, temperature_c, voltage_v)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                (tid, did, ts, resource["cpu_load"], resource["free_memory"], resource["total_memory"],
                 resource["uptime_s"], health["temperature_c"], health["voltage_v"]),
            )
            if interfaces:
                with conn.cursor() as cur:
                    cur.executemany(
                        """INSERT INTO interface_metrics
                           (tenant_id, device_id, ts, name, running, rx_bps, tx_bps, rx_bytes, tx_bytes, link_downs)
                           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                        [(tid, did, ts, i["name"], i["running"], i["rx_bps"], i["tx_bps"],
                          i["rx_bytes"], i["tx_bytes"], i["link_downs"]) for i in interfaces],
                    )
            conn.execute(
                """UPDATE devices SET status = 'up', last_seen_at = %s, last_error = NULL,
                          identity = %s, routeros_version = %s, board_name = %s
                   WHERE id = %s""",
                (ts, identity, resource["version"], resource["board_name"], did),
            )

    def mark_failed(self, t, status, error) -> None:
        from app.core import db

        with db.tenant_tx(t["tenant_id"]) as conn:
            conn.execute(
                "UPDATE devices SET status = %s, last_error = %s WHERE id = %s",
                (status, error, t["device_id"]),
            )


def purge_old_metrics(days: int) -> None:
    from app.core import db

    with db.system_tx() as conn:
        conn.execute("SELECT purge_old_metrics(%s)", (days,))
    log.info("retensi: metrik lebih dari %s hari dihapus", days)
