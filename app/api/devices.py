from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from psycopg import errors as pg_errors
from pydantic import BaseModel, Field, SecretStr

from app.api.deps import current_principal, require_roles, tenant_conn
from app.connect.parse import parse_resource
from app.connect.routeros import RouterAuthError, RouterClient, RouterError, RouterTarget
from app.connect.validate import check_router_address
from app.core.audit import audit
from app.core.config import get_settings
from app.core.crypto import decrypt_secret, encrypt_secret
from app.core.security import Principal

router = APIRouter(prefix="/devices", tags=["devices"])

# password_enc sengaja tidak pernah ada di daftar kolom yang dikirim ke API
PUBLIC_COLS = """id, site_id, name, host(host) AS host, api_port, username, identity,
                 routeros_version, board_name, status, last_seen_at, last_error, is_active, created_at"""


class DeviceIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    host: str = Field(max_length=45)
    api_port: int = Field(default=8728, ge=1, le=65535)
    username: str = Field(min_length=1, max_length=64)
    password: SecretStr = Field(max_length=128)
    site_id: uuid.UUID | None = None


def _get_device(conn, device_id: uuid.UUID) -> dict:
    row = conn.execute(f"SELECT {PUBLIC_COLS} FROM devices WHERE id = %s", (device_id,)).fetchone()
    if not row:  # termasuk perangkat milik tenant lain: RLS menyembunyikannya
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Perangkat tidak ditemukan")
    return row


@router.get("")
def list_devices(_: Principal = Depends(current_principal), conn=Depends(tenant_conn)):
    return conn.execute(f"SELECT {PUBLIC_COLS} FROM devices ORDER BY name").fetchall()


@router.post("", status_code=201)
def create_device(body: DeviceIn, p: Principal = Depends(require_roles("owner", "admin")),
                  conn=Depends(tenant_conn)):
    try:
        host = check_router_address(body.host, body.api_port, get_settings().allowed_router_networks)
    except ValueError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(e))
    try:
        row = conn.execute(
            f"""INSERT INTO devices (tenant_id, site_id, name, host, api_port, username, password_enc)
                VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING {PUBLIC_COLS}""",
            (p.tenant_id, body.site_id, body.name, host, body.api_port, body.username,
             encrypt_secret(body.password.get_secret_value())),
        ).fetchone()
    except pg_errors.UniqueViolation:
        raise HTTPException(status.HTTP_409_CONFLICT, "Router dengan IP dan port ini sudah terdaftar")
    except pg_errors.ForeignKeyViolation:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Site tidak ditemukan")
    audit(conn, p.tenant_id, p.user_id, "device.create", str(row["id"]), {"host": host, "name": body.name})
    return row


@router.get("/{device_id}")
def get_device(device_id: uuid.UUID, _: Principal = Depends(current_principal), conn=Depends(tenant_conn)):
    return _get_device(conn, device_id)


@router.delete("/{device_id}", status_code=204)
def delete_device(device_id: uuid.UUID, p: Principal = Depends(require_roles("owner", "admin")),
                  conn=Depends(tenant_conn)):
    dev = _get_device(conn, device_id)
    conn.execute("DELETE FROM devices WHERE id = %s", (device_id,))
    audit(conn, p.tenant_id, p.user_id, "device.delete", str(device_id), {"host": dev["host"]})


@router.post("/{device_id}/test")
def test_device(device_id: uuid.UUID, p: Principal = Depends(require_roles("owner", "admin", "teknisi")),
                conn=Depends(tenant_conn)):
    """Coba sambung ke router sekarang dan tampilkan identitasnya."""
    _get_device(conn, device_id)
    secret = conn.execute(
        "SELECT host(host) AS host, api_port, username, password_enc FROM devices WHERE id = %s", (device_id,)
    ).fetchone()
    target = RouterTarget(secret["host"], secret["api_port"], secret["username"],
                          decrypt_secret(secret["password_enc"]))
    try:
        with RouterClient(target, get_settings().router_timeout_s) as c:
            res = parse_resource(c.read("system", "resource")[0])
            ident = c.read("system", "identity")
    except RouterAuthError as e:
        conn.execute("UPDATE devices SET status='auth_failed', last_error=%s WHERE id=%s", (str(e)[:500], device_id))
        return {"ok": False, "status": "auth_failed", "error": str(e)}
    except RouterError as e:
        conn.execute("UPDATE devices SET status='unreachable', last_error=%s WHERE id=%s", (str(e)[:500], device_id))
        return {"ok": False, "status": "unreachable", "error": str(e)}
    identity = ident[0].get("name") if ident else None
    conn.execute(
        """UPDATE devices SET status='up', last_seen_at=%s, last_error=NULL, identity=%s,
                  routeros_version=%s, board_name=%s WHERE id=%s""",
        (datetime.now(timezone.utc), identity, res["version"], res["board_name"], device_id),
    )
    return {"ok": True, "identity": identity, "version": res["version"], "board": res["board_name"],
            "cpu_load": res["cpu_load"], "uptime_s": res["uptime_s"]}


@router.get("/{device_id}/metrics")
def device_metrics(device_id: uuid.UUID, hours: int = Query(24, ge=1, le=720),
                   _: Principal = Depends(current_principal), conn=Depends(tenant_conn)):
    _get_device(conn, device_id)
    return conn.execute(
        """SELECT ts, cpu_load, free_memory, total_memory, uptime_s, temperature_c, voltage_v
           FROM device_metrics WHERE device_id = %s AND ts > now() - make_interval(hours => %s)
           ORDER BY ts""",
        (device_id, hours),
    ).fetchall()


@router.get("/{device_id}/interfaces")
def device_interfaces(device_id: uuid.UUID, _: Principal = Depends(current_principal),
                      conn=Depends(tenant_conn)):
    """Kondisi terakhir setiap interface."""
    _get_device(conn, device_id)
    return conn.execute(
        """SELECT DISTINCT ON (name) name, ts, running, rx_bps, tx_bps, link_downs
           FROM interface_metrics WHERE device_id = %s AND ts > now() - interval '1 hour'
           ORDER BY name, ts DESC""",
        (device_id,),
    ).fetchall()


@router.get("/{device_id}/interfaces/{name}/traffic")
def interface_traffic(device_id: uuid.UUID, name: str, hours: int = Query(24, ge=1, le=720),
                      _: Principal = Depends(current_principal), conn=Depends(tenant_conn)):
    _get_device(conn, device_id)
    return conn.execute(
        """SELECT ts, rx_bps, tx_bps, running FROM interface_metrics
           WHERE device_id = %s AND name = %s AND ts > now() - make_interval(hours => %s) ORDER BY ts""",
        (device_id, name, hours),
    ).fetchall()
