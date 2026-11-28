from __future__ import annotations

from typing import Iterator

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.core import db
from app.core.config import get_settings
from app.core.security import Principal, decode_token

_bearer = HTTPBearer(auto_error=False)


def current_principal(cred: HTTPAuthorizationCredentials | None = Depends(_bearer)) -> Principal:
    if cred is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Perlu login",
                            headers={"WWW-Authenticate": "Bearer"})
    try:
        return decode_token(cred.credentials, get_settings().jwt_secret)
    except (jwt.InvalidTokenError, ValueError):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Token tidak sah atau kedaluwarsa",
                            headers={"WWW-Authenticate": "Bearer"})


def require_roles(*roles: str):
    def checker(p: Principal = Depends(current_principal)) -> Principal:
        if p.role not in roles:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Peran Anda tidak boleh melakukan ini")
        return p
    return checker


def tenant_conn(p: Principal = Depends(current_principal)) -> Iterator:
    """Koneksi yang sudah terkunci ke tenant milik user yang login."""
    with db.tenant_tx(p.tenant_id) as conn:
        yield conn
