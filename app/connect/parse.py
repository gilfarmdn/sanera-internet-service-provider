"""Mengubah jawaban RouterOS API (v6 dan v7) menjadi angka yang rapi. Murni, mudah diuji."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Iterable

_UPTIME_RE = re.compile(r"(\d+)([wdhms])")
_UNIT_S = {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}


def to_int(v: Any) -> int | None:
    if v is None or v == "":
        return None
    if isinstance(v, bool):
        return int(v)
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return None


def to_float(v: Any) -> float | None:
    if v is None or v == "":
        return None
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def to_bool(v: Any) -> bool | None:
    if isinstance(v, bool):
        return v
    if v in ("true", "yes"):
        return True
    if v in ("false", "no"):
        return False
    return None


def parse_uptime(v: Any) -> int | None:
    """'1w2d03:04:05' (v7 lama) atau '1w2d3h4m5s' → detik."""
    if v is None:
        return None
    if isinstance(v, int):
        return v
    s = str(v)
    total = 0
    m = re.search(r"(\d+):(\d+):(\d+)$", s)
    if m:
        total += int(m[1]) * 3600 + int(m[2]) * 60 + int(m[3])
        s = s[: m.start()]
    parts = _UPTIME_RE.findall(s)
    if not parts and not m:
        return None
    total += sum(int(n) * _UNIT_S[u] for n, u in parts)
    return total


def parse_resource(row: dict) -> dict:
    return {
        "cpu_load": to_int(row.get("cpu-load")),
        "free_memory": to_int(row.get("free-memory")),
        "total_memory": to_int(row.get("total-memory")),
        "uptime_s": parse_uptime(row.get("uptime")),
        "version": row.get("version"),
        "board_name": row.get("board-name"),
    }


def parse_health(rows: Iterable[dict]) -> dict:
    """v7: banyak baris {name, value}. v6: satu baris dengan kolom temperature/voltage."""
    temp = volt = None
    for row in rows:
        if "name" in row and "value" in row:
            name = str(row["name"])
            if name in ("temperature", "cpu-temperature", "board-temperature1") and temp is None:
                temp = to_float(row["value"])
            elif name == "voltage" and volt is None:
                volt = to_float(row["value"])
        else:
            if temp is None:
                temp = to_float(row.get("temperature") or row.get("cpu-temperature"))
            if volt is None:
                volt = to_float(row.get("voltage"))
    return {"temperature_c": temp, "voltage_v": volt}


@dataclass(frozen=True)
class Counter:
    ts: datetime
    rx: int
    tx: int


def interface_rows(rows: Iterable[dict], ts: datetime,
                   prev: dict[str, Counter]) -> tuple[list[dict], dict[str, Counter]]:
    """Hitung bit per detik dari selisih counter byte dengan polling sebelumnya.

    Mengembalikan (baris untuk disimpan, counter baru). Rate None pada polling pertama
    atau bila counter turun (router reboot / counter direset).
    """
    out: list[dict] = []
    new_prev: dict[str, Counter] = {}
    for row in rows:
        if to_bool(row.get("disabled")):
            continue
        name = row.get("name")
        rx, tx = to_int(row.get("rx-byte")), to_int(row.get("tx-byte"))
        if not name or rx is None or tx is None:
            continue
        rx_bps = tx_bps = None
        old = prev.get(name)
        if old is not None:
            dt = (ts - old.ts).total_seconds()
            if dt > 0 and rx >= old.rx and tx >= old.tx:
                rx_bps = int((rx - old.rx) * 8 / dt)
                tx_bps = int((tx - old.tx) * 8 / dt)
        new_prev[name] = Counter(ts, rx, tx)
        out.append({
            "name": name,
            "running": to_bool(row.get("running")),
            "rx_bps": rx_bps,
            "tx_bps": tx_bps,
            "rx_bytes": rx,
            "tx_bytes": tx,
            "link_downs": to_int(row.get("link-downs")),
        })
    return out, new_prev
