from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from app.api.deps import current_principal, require_roles, tenant_conn
from app.core.audit import audit
from app.core.security import Principal

router = APIRouter(prefix="/sites", tags=["sites"])


class SiteIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    address: str = Field(default="", max_length=500)


@router.get("")
def list_sites(_: Principal = Depends(current_principal), conn=Depends(tenant_conn)):
    return conn.execute("SELECT id, name, address, created_at FROM sites ORDER BY name").fetchall()


@router.post("", status_code=201)
def create_site(body: SiteIn, p: Principal = Depends(require_roles("owner", "admin")),
                conn=Depends(tenant_conn)):
    row = conn.execute(
        "INSERT INTO sites (tenant_id, name, address) VALUES (%s, %s, %s) RETURNING id, name, address",
        (p.tenant_id, body.name, body.address),
    ).fetchone()
    audit(conn, p.tenant_id, p.user_id, "site.create", str(row["id"]), {"name": body.name})
    return row
