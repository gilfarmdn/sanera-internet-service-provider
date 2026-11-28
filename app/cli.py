"""Perintah admin server (jalankan lewat: docker compose run --rm admin <perintah>).

  gen-key                                         kunci baru untuk CREDENTIAL_KEYS
  create-tenant --name "ISP Maju" --email owner@ispmaju.id --full-name "Budi"
  reset-password --email owner@ispmaju.id         ganti password user yang lupa
  list-tenants                                    daftar tenant dan user-nya

Perintah ini memakai ADMIN_DATABASE_URL (role pemilik database), karena mengelola tenant
adalah tugas operator Sanera, bukan tugas user aplikasi.
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys


def _ask_password(label: str = "Password") -> str:
    from app.core.security import hash_password

    pw = getpass.getpass(f"{label} (min. 10 karakter): ")
    if pw != getpass.getpass("Ulangi password: "):
        sys.exit("Gagal: password tidak sama.")
    try:
        return hash_password(pw)
    except ValueError as e:
        sys.exit(f"Gagal: {e}.")


def _connect():
    import psycopg

    url = os.environ.get("ADMIN_DATABASE_URL")
    if not url:
        sys.exit("Gagal: ADMIN_DATABASE_URL wajib diisi.")
    try:
        return psycopg.connect(url)
    except psycopg.OperationalError as e:
        sys.exit(f"Gagal tersambung ke database: {e}")


def cmd_gen_key(_args) -> None:
    from app.core.crypto import generate_key

    print(generate_key())


def cmd_create_tenant(args) -> None:
    from psycopg import errors

    email = args.email.strip().lower()
    pw_hash = _ask_password("Password owner")
    try:
        with _connect() as conn:  # satu transaksi: semua tersimpan atau tidak sama sekali
            tid = conn.execute("INSERT INTO tenants (name) VALUES (%s) RETURNING id", (args.name,)).fetchone()[0]
            uid = conn.execute(
                "INSERT INTO users (tenant_id, email, full_name, password_hash, role) "
                "VALUES (%s, %s, %s, %s, 'owner') RETURNING id",
                (tid, email, args.full_name, pw_hash),
            ).fetchone()[0]
            conn.execute(
                "INSERT INTO audit_log (tenant_id, user_id, action, detail) VALUES (%s, %s, 'tenant.create', '{}')",
                (tid, uid),
            )
    except errors.UniqueViolation:
        sys.exit(f"Gagal: email {email} sudah terdaftar. Tidak ada data yang dibuat.\n"
                 f"Lupa password? Jalankan: reset-password --email {email}")
    except errors.UndefinedTable:
        sys.exit("Gagal: tabel database belum dibuat. Lihat bagian 'Database kosong' di README.")
    print(f"Tenant dibuat: {tid}\nOwner: {email}")


def cmd_reset_password(args) -> None:
    email = args.email.strip().lower()
    with _connect() as conn:
        row = conn.execute("SELECT id, tenant_id FROM users WHERE lower(email) = %s", (email,)).fetchone()
        if not row:
            sys.exit(f"Gagal: email {email} tidak ditemukan.")
        pw_hash = _ask_password("Password baru")
        conn.execute("UPDATE users SET password_hash = %s WHERE id = %s", (pw_hash, row[0]))
        conn.execute(
            "INSERT INTO audit_log (tenant_id, user_id, action, detail) VALUES (%s, %s, 'user.reset_password', '{}')",
            (row[1], row[0]),
        )
    print(f"Password {email} sudah diganti.")


def cmd_list_tenants(_args) -> None:
    with _connect() as conn:
        rows = conn.execute(
            "SELECT t.name, u.email, u.role, u.is_active FROM tenants t "
            "LEFT JOIN users u ON u.tenant_id = t.id ORDER BY t.created_at, u.created_at"
        ).fetchall()
    if not rows:
        print("Belum ada tenant.")
    for name, email, role, active in rows:
        print(f"{name:<30} {email or '-':<35} {role or '-':<8} {'aktif' if active else 'nonaktif'}")


def main() -> None:
    parser = argparse.ArgumentParser(prog="sanera")
    sub = parser.add_subparsers(required=True)
    sub.add_parser("gen-key").set_defaults(func=cmd_gen_key)
    p = sub.add_parser("create-tenant")
    p.add_argument("--name", required=True)
    p.add_argument("--email", required=True)
    p.add_argument("--full-name", default="")
    p.set_defaults(func=cmd_create_tenant)
    p = sub.add_parser("reset-password")
    p.add_argument("--email", required=True)
    p.set_defaults(func=cmd_reset_password)
    sub.add_parser("list-tenants").set_defaults(func=cmd_list_tenants)
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
