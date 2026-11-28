from __future__ import annotations

import uuid

from psycopg.types.json import Jsonb


def audit(conn, tenant_id: uuid.UUID, user_id: uuid.UUID | None, action: str,
          target: str | None = None, detail: dict | None = None) -> None:
    conn.execute(
        "INSERT INTO audit_log (tenant_id, user_id, action, target, detail) VALUES (%s, %s, %s, %s, %s)",
        (tenant_id, user_id, action, target, Jsonb(detail or {})),
    )
