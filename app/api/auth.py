from __future__ import annotations

import threading
import time
from collections import defaultdict, deque

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from app.api.deps import current_principal, tenant_conn
from app.core import db
from app.core.audit import audit
from app.core.config import get_settings
from app.core.security import DUMMY_HASH, Principal, create_token, verify_password

router = APIRouter(prefix="/auth", tags=["auth"])


class LoginLimiter:
    """Maksimal `limit` percobaan gagal per (IP, email) dalam `window` detik."""

    def __init__(self, limit: int = 5, window: int = 900):
        self.limit, self.window = limit, window
        self._fails: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def _prune(self, q: deque, now: float) -> None:
        while q and now - q[0] > self.window:
            q.popleft()

    def blocked(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            q = self._fails[key]
            self._prune(q, now)
            return len(q) >= self.limit

    def fail(self, key: str) -> None:
        with self._lock:
            self._fails[key].append(time.monotonic())

    def reset(self, key: str) -> None:
        with self._lock:
            self._fails.pop(key, None)


limiter = LoginLimiter()


class LoginIn(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(max_length=256)


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    role: str


@router.post("/login", response_model=TokenOut)
def login(body: LoginIn, request: Request):
    ip = request.client.host if request.client else "?"
    key = f"{ip}|{body.email.lower()}"
    if limiter.blocked(key):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Terlalu banyak percobaan, coba lagi 15 menit")

    with db.system_tx() as conn:
        row = conn.execute("SELECT * FROM auth_lookup(%s)", (body.email,)).fetchone()

    ok = verify_password(body.password, row["password_hash"] if row else DUMMY_HASH)
    if not row or not ok:
        limiter.fail(key)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Email atau password salah")

    limiter.reset(key)
    p = Principal(row["user_id"], row["tenant_id"], row["role"])
    with db.tenant_tx(p.tenant_id) as conn:
        audit(conn, p.tenant_id, p.user_id, "login", detail={"ip": ip})
    s = get_settings()
    return TokenOut(access_token=create_token(p, s.jwt_secret, s.token_ttl_minutes), role=p.role)


@router.get("/me")
def me(p: Principal = Depends(current_principal), conn=Depends(tenant_conn)):
    user = conn.execute(
        "SELECT id, email, full_name, role FROM users WHERE id = %s", (p.user_id,)
    ).fetchone()
    tenant = conn.execute("SELECT id, name FROM tenants").fetchone()
    if not user:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "User tidak ditemukan")
    return {"user": user, "tenant": tenant}
